//! The real HTTP transport for Polytunnel: ureq with the operating system's TLS stack and
//! trust store. Shared by the app (logins) and the daemon (tunnel setup, HIP, logout).

mod pinned;
pub mod proxy;
pub mod trace;
pub mod x509;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use polytunnel_core::http::{HttpError, Method, Request, Response, Transport};
use polytunnel_core::ipc::{ProxyServer, TlsSettings, TunnelOptions};
use polytunnel_core::pin::CertFingerprint;
use ureq::Agent;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, LazyBuffers, NextTimeout,
    TcpConnector, Transport as UreqTransportTrait,
};

pub use pinned::{
    check_pin, client_identity, fingerprint, pem_certificates, server_certificate, tls_connector,
    tls_connector_with, tls_name, untrusted_certificate_info,
};
pub use x509::CertInfo;

/// Response bodies larger than this are refused (VPN login answers are a few KB).
const MAX_BODY: u64 = 4 * 1024 * 1024;

pub struct UreqTransport {
    agent: Agent,
    /// Replaces the protocol's `User-Agent`.
    user_agent: Option<String>,
}

/// How to reach one VPN server, beyond plain HTTPS checked by the system.
#[derive(Debug, Clone, Default)]
pub struct Reach {
    /// Accept exactly this certificate.
    pub pin: Option<CertFingerprint>,
    pub tls: TlsSettings,
    pub proxy: Option<ProxyServer>,
    /// The proxy's addresses, when already looked up.
    pub proxy_addrs: Vec<SocketAddr>,
    /// A host name and the addresses to use for it instead of asking DNS.
    pub server: Option<(String, Vec<IpAddr>)>,
    pub user_agent: Option<String>,
}

impl Reach {
    /// The pin and the service request's options. `host` is the server the options' fixed
    /// address stands for.
    pub fn new(pin: Option<CertFingerprint>, options: &TunnelOptions, host: &str) -> Reach {
        Reach {
            pin,
            tls: options.tls.clone(),
            proxy: options.proxy.clone(),
            proxy_addrs: Vec::new(),
            server: options.server_ip.map(|ip| (host.to_string(), vec![ip])),
            user_agent: options.user_agent.clone(),
        }
    }
}

impl UreqTransport {
    /// HTTPS checked by the system's TLS stack and trust store.
    pub fn new() -> Self {
        Self::configured(None, None)
    }

    /// With a pin, HTTPS that accepts exactly that certificate (see [`pinned`]); without
    /// one, the same as [`UreqTransport::new`].
    pub fn with_server_cert(pin: Option<CertFingerprint>) -> Self {
        Self::configured(pin, None)
    }

    /// `server`: a host name and the addresses to use for it instead of asking DNS. The
    /// service resolves the VPN server once, before a tunnel points DNS at servers that may
    /// only be reachable through it, and keeps talking to that same server.
    pub fn configured(pin: Option<CertFingerprint>, server: Option<(String, Vec<IpAddr>)>) -> Self {
        Self::reach(&Reach {
            pin,
            server,
            ..Reach::default()
        })
    }

    /// HTTPS as `reach` says: through its proxy, with its pin and TLS settings.
    pub fn reach(reach: &Reach) -> Self {
        let fixed = reach.server.clone().filter(|(_, addrs)| !addrs.is_empty());
        let resolver = FixedResolver {
            fixed: fixed.clone(),
            // The proxy looks the server up (on networks where only it can).
            proxied: reach.proxy.is_some(),
            system: DefaultResolver::default(),
        };
        let custom_tls = reach.pin.is_some() || !reach.tls.is_plain();
        let tls = || pinned::CustomTls {
            pin: reach.pin,
            tls: reach.tls.clone(),
        };
        let agent = match &reach.proxy {
            Some(proxy) => Agent::with_parts(
                config(),
                ProxyTcp {
                    proxy: proxy.clone(),
                    addrs: reach.proxy_addrs.clone(),
                    fixed,
                }
                .chain(tls()),
                resolver,
            ),
            None if custom_tls => {
                Agent::with_parts(config(), TcpConnector::default().chain(tls()), resolver)
            }
            None => Agent::with_parts(config(), DefaultConnector::new(), resolver),
        };
        UreqTransport {
            agent,
            user_agent: reach.user_agent.clone(),
        }
    }
}

/// The TCP step of a ureq connector chain through a proxy ([`proxy::connect`]).
#[derive(Debug)]
struct ProxyTcp {
    proxy: ProxyServer,
    addrs: Vec<SocketAddr>,
    /// The server's fixed address: the proxy is asked for it instead of the name.
    fixed: Option<(String, Vec<IpAddr>)>,
}

impl Connector<()> for ProxyTcp {
    type Out = ProxiedTcp;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let host = details
            .uri
            .host()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = details.uri.port_u16().unwrap_or(443);
        let target = match &self.fixed {
            Some((name, addrs)) if name.eq_ignore_ascii_case(&host) && !addrs.is_empty() => {
                addrs[0].to_string()
            }
            _ => host,
        };
        let stream = proxy::connect(
            &self.proxy,
            &self.addrs,
            &target,
            port,
            Duration::from_secs(15),
        )
        .map_err(ureq::Error::Io)?;
        let config = &details.config;
        let buffers = LazyBuffers::new(config.input_buffer_size(), config.output_buffer_size());
        Ok(Some(ProxiedTcp { stream, buffers }))
    }
}

/// A TCP connection through a proxy, for ureq.
#[derive(Debug)]
struct ProxiedTcp {
    stream: std::net::TcpStream,
    buffers: LazyBuffers,
}

impl UreqTransportTrait for ProxiedTcp {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        use std::io::Write;
        self.stream
            .set_write_timeout(timeout.not_zero().map(|t| *t))?;
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        use std::io::Read;
        self.stream
            .set_read_timeout(timeout.not_zero().map(|t| *t))?;
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        // Open while nothing (not even the end) is waiting to be read.
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0u8; 1];
        let open = matches!(
            self.stream.peek(&mut byte),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        );
        open && self.stream.set_nonblocking(false).is_ok()
    }
}

/// Answers one host name with fixed addresses and asks the system for any other; through a
/// proxy, asks nobody (the proxy connects by name).
struct FixedResolver {
    fixed: Option<(String, Vec<IpAddr>)>,
    proxied: bool,
    system: DefaultResolver,
}

impl fmt::Debug for FixedResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedResolver")
            .field("fixed", &self.fixed)
            .finish()
    }
}

impl Resolver for FixedResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if self.proxied {
            let mut out = self.empty();
            let port = uri.port_u16().unwrap_or(443);
            out.push(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port));
            return Ok(out);
        }
        if let Some((host, addrs)) = &self.fixed {
            let asked = uri
                .host()
                .unwrap_or_default()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if asked.eq_ignore_ascii_case(host) {
                let port = uri.port_u16().unwrap_or(443);
                let mut out = self.empty();
                for ip in addrs.iter().take(16) {
                    out.push(SocketAddr::new(*ip, port));
                }
                return Ok(out);
            }
        }
        self.system.resolve(uri, config, timeout)
    }
}

fn config() -> Config {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    Agent::config_builder()
        .tls_config(tls)
        // Protocol code interprets every status itself.
        .http_status_as_error(false)
        // ...and must see redirects instead of following them.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(60)))
        // The app and the service run with different environments, and the tunnel itself
        // never uses a proxy: no proxy from environment variables either.
        .proxy(None)
        .build()
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for UreqTransport {
    fn send(&self, request: &Request) -> Result<Response, HttpError> {
        if !request.url.starts_with("https://") {
            return Err(HttpError(format!(
                "refusing a non-HTTPS request: {request:?}"
            )));
        }
        let error = |e: ureq::Error| HttpError(e.to_string());
        let headers = headers_with_agent(&request.headers, self.user_agent.as_deref());
        let result = match request.method {
            Method::Get => {
                let mut builder = self.agent.get(&request.url);
                for (name, value) in &headers {
                    builder = builder.header(name.as_str(), value.as_str());
                }
                builder.call()
            }
            Method::Post => {
                let mut builder = self.agent.post(&request.url);
                for (name, value) in &headers {
                    builder = builder.header(name.as_str(), value.as_str());
                }
                builder.send(request.body.as_deref().unwrap_or_default())
            }
        };
        let mut response = result.map_err(error)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            // Kept even if a value has bytes outside visible ASCII (a cookie must never be
            // dropped because of one odd character).
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(error)?;
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// `headers` with `User-Agent` replaced by (or set to) `agent`, when there is one.
fn headers_with_agent(headers: &[(String, String)], agent: Option<&str>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| agent.is_none() || !name.eq_ignore_ascii_case("user-agent"))
        .cloned()
        .collect();
    if let Some(agent) = agent {
        out.push(("User-Agent".into(), agent.to_string()));
    }
    out
}

/// The host of an `https://host[:port]/...` URL, lower-cased.
fn https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Downloads a file over HTTPS (at most `max` bytes), following redirects only to hosts in
/// `allowed_hosts` (and only over HTTPS).
pub fn download(url: &str, allowed_hosts: &[&str], max: u64) -> Result<Vec<u8>, HttpError> {
    let agent = UreqTransport::new().agent;
    let mut url = url.to_string();
    for _ in 0..6 {
        let host =
            https_host(&url).ok_or_else(|| HttpError(format!("not an HTTPS address: {url}")))?;
        if !allowed_hosts.contains(&host.as_str()) {
            return Err(HttpError(format!("refusing to download from {host}")));
        }
        let mut response = agent
            .get(&url)
            .header("User-Agent", "Polytunnel")
            .call()
            .map_err(|e| HttpError(e.to_string()))?;
        match response.status().as_u16() {
            301 | 302 | 303 | 307 | 308 => {
                url = response
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| HttpError("a redirect without a location".into()))?
                    .to_string();
            }
            200 => {
                return response
                    .body_mut()
                    .with_config()
                    .limit(max)
                    .read_to_vec()
                    .map_err(|e| HttpError(e.to_string()));
            }
            status => return Err(HttpError(format!("the server answered {status}"))),
        }
    }
    Err(HttpError("too many redirects".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_agent_replaces_the_protocols_own() {
        let headers = vec![
            ("user-agent".to_string(), "PAN GlobalProtect".to_string()),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        assert_eq!(headers_with_agent(&headers, None), headers);
        assert_eq!(
            headers_with_agent(&headers, Some("Mozilla/5.0")),
            [
                ("Accept".to_string(), "*/*".to_string()),
                ("User-Agent".to_string(), "Mozilla/5.0".to_string())
            ]
        );
    }

    #[test]
    fn hosts_of_https_addresses() {
        assert_eq!(
            https_host("https://GitHub.com/a/b").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            https_host("https://example.com:8443/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(https_host("http://github.com/"), None);
        assert_eq!(https_host("https://user@github.com/"), None);
        assert!(download("http://github.com/x", &["github.com"], 10).is_err());
        assert!(download("https://example.com/x", &["github.com"], 10).is_err());
    }
}
