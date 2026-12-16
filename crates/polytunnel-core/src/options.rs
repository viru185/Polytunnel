//! Connection settings every profile type shares: the profile form's saved-password,
//! authenticator, certificate, network and identity settings. Each one is unset by default,
//! and unset means "use the app-wide default" (or, where there is none, what the server
//! decides).
//!
//! In `profiles.toml` they sit in the profile's own `options` table:
//!
//! ```toml
//! [profile.office]
//! type = "fortinet-ssl"
//! server = "vpn.example.net:10443"
//!
//! [profile.office.options]
//! save-password = true
//! udp = false
//! reconnect-for = 900
//! routes = ["10.0.0.0/8"]
//! ```
//!
//! Secrets (the saved password, the authenticator's secret, a certificate's password) never
//! go here: the app keeps them in the operating system's keychain.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::profile::valid_host;

/// The per-profile settings. Every field is optional; see the module documentation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ConnectionOptions {
    /// Keep the password in the operating system's keychain after a successful sign-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub save_password: bool,
    /// Fill in one-time codes from this authenticator (its secret is in the keychain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<OtpToken>,
    /// A sign-in (client) certificate: a PKCS#12 file (`.p12`, `.pfx`), or a PEM file with
    /// the certificate and its unencrypted PKCS#8 key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<String>,
    /// A PEM file with the organization's root certificate(s), trusted besides the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// Trust only `ca-file`, not the system's root certificates.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ca_only: bool,
    /// Allow TLS 1.0 and 1.1, for very old servers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_tls: bool,
    /// Use UDP (ESP or DTLS) when the server offers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    /// The tunnel's MTU; unset: what the server says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Carry IPv6 through the tunnel when the server offers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    /// How the VPN server is reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyMode>,
    /// The proxy for `proxy = "manual"`: `http://host:port` or `socks5://host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// Send only these networks (`a.b.c.d/len`, IPv6 too) through the VPN instead of the
    /// server's list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    /// Keep these networks outside the VPN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_routes: Vec<String>,
    /// Keep trying to reconnect for this many seconds after the connection drops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_for: Option<u32>,
    /// The HTTP `User-Agent` to send instead of the protocol's usual one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// The computer name to report instead of this computer's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Connect to this address instead of looking the server's name up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ip: Option<IpAddr>,
    /// The name to send in TLS (SNI) and to check the certificate against, instead of the
    /// server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

impl ConnectionOptions {
    pub fn is_empty(&self) -> bool {
        *self == ConnectionOptions::default()
    }

    /// Rejects values no connection could use (the form checks these before saving).
    pub fn check(&self) -> Result<(), String> {
        if let Some(mtu) = self.mtu {
            check_mtu(mtu)?;
        }
        if let Some(seconds) = self.reconnect_for {
            check_reconnect(seconds)?;
        }
        if self.proxy == Some(ProxyMode::Manual) {
            let url = self.proxy_url.as_deref().unwrap_or_default();
            ProxyUrl::parse(url)?;
        }
        for (list, what) in [(&self.routes, "network"), (&self.exclude_routes, "network")] {
            if list.len() > MAX_ROUTES {
                return Err(format!("At most {MAX_ROUTES} networks."));
            }
            for net in list {
                parse_network(net)
                    .ok_or_else(|| format!("'{net}' is not a {what} (a.b.c.d/len)."))?;
            }
        }
        if let Some(agent) = &self.user_agent {
            check_text(agent, 256, "The client name")?;
        }
        if let Some(name) = &self.hostname {
            check_text(name, 64, "The computer name")?;
        }
        if let Some(sni) = &self.sni
            && (!valid_host(sni) || sni.parse::<IpAddr>().is_ok())
        {
            return Err(format!("'{sni}' is not a server name."));
        }
        if let Some(otp) = &self.otp {
            otp.check()?;
        }
        Ok(())
    }
}

/// Most networks a profile may list in `routes` or `exclude-routes`.
pub const MAX_ROUTES: usize = 64;

/// The MTUs a tunnel accepts.
pub fn check_mtu(mtu: u16) -> Result<(), String> {
    if (576..=9000).contains(&mtu) {
        Ok(())
    } else {
        Err("Use a packet size from 576 to 9000.".into())
    }
}

/// Longest time to keep reconnecting: a day.
pub const MAX_RECONNECT: u32 = 24 * 3600;

pub fn check_reconnect(seconds: u32) -> Result<(), String> {
    if (10..=MAX_RECONNECT).contains(&seconds) {
        Ok(())
    } else {
        Err("Keep reconnecting for 10 seconds to 24 hours.".into())
    }
}

fn check_text(value: &str, max: usize, what: &str) -> Result<(), String> {
    if !value.is_empty() && value.len() <= max && value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        Ok(())
    } else {
        Err(format!(
            "{what} must be plain text of at most {max} characters."
        ))
    }
}

/// `a.b.c.d/len` or `v6::/len` (a bare address is a host): the address and prefix length.
pub fn parse_network(text: &str) -> Option<(IpAddr, u8)> {
    let text = text.trim();
    let (addr, len) = match text.split_once('/') {
        Some((addr, len)) => (addr.trim(), Some(len.trim())),
        None => (text, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let len = match len {
        Some(len) => len.parse::<u8>().ok().filter(|l| *l <= max)?,
        None => max,
    };
    Some((addr, len))
}

/// Splits what someone typed into a list of networks: commas, spaces or new lines between.
pub fn split_networks(text: &str) -> Vec<String> {
    text.split([',', ' ', '\n', '\r', '\t', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// How a VPN server is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyMode {
    /// Directly.
    None,
    /// Through the proxy the operating system is set to use (no automatic configuration
    /// scripts).
    #[default]
    System,
    /// Through the proxy in `proxy-url`.
    Manual,
}

/// A proxy's kind and address, from `http://host:port` or `socks5://host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyKind {
    /// HTTP `CONNECT`.
    Http,
    Socks5,
}

impl ProxyUrl {
    /// `http://host:port`, `socks5://host:port`, `socks5h://...`, or a bare `host:port`
    /// (HTTP). No user name or path.
    pub fn parse(text: &str) -> Result<ProxyUrl, String> {
        let text = text.trim();
        let bad =
            || format!("'{text}' is not a proxy address (http://host:port or socks5://host:port).");
        let (kind, rest) = match text.split_once("://") {
            Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
                "http" => (ProxyKind::Http, rest),
                "socks5" | "socks5h" | "socks" => (ProxyKind::Socks5, rest),
                _ => return Err(bad()),
            },
            None => (ProxyKind::Http, text),
        };
        let rest = rest.trim_end_matches('/');
        if rest.contains(['@', '/', '?', '#']) {
            return Err(bad());
        }
        let (host, port) = match rest.strip_prefix('[') {
            Some(v6) => {
                let (host, after) = v6.split_once(']').ok_or_else(bad)?;
                (host, after.strip_prefix(':').ok_or_else(bad)?)
            }
            None => rest.rsplit_once(':').ok_or_else(bad)?,
        };
        let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or_else(bad)?;
        if !valid_host(host) {
            return Err(bad());
        }
        Ok(ProxyUrl {
            kind,
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

impl std::fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = match self.kind {
            ProxyKind::Http => "http",
            ProxyKind::Socks5 => "socks5",
        };
        if self.host.contains(':') {
            write!(f, "{scheme}://[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{scheme}://{}:{}", self.host, self.port)
        }
    }
}

/// An authenticator (RFC 6238 time-based or RFC 4226 counter-based one-time codes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OtpToken {
    #[serde(default)]
    pub kind: OtpKind,
    /// 6 to 8.
    #[serde(default = "default_digits")]
    pub digits: u8,
    /// Time-based: seconds per code.
    #[serde(default = "default_period")]
    pub period: u32,
    #[serde(default)]
    pub algorithm: OtpAlgorithm,
    /// Counter-based: the counter of the next code.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub counter: u64,
}

fn default_digits() -> u8 {
    6
}

fn default_period() -> u32 {
    30
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Default for OtpToken {
    fn default() -> Self {
        OtpToken {
            kind: OtpKind::Totp,
            digits: 6,
            period: 30,
            algorithm: OtpAlgorithm::Sha1,
            counter: 0,
        }
    }
}

impl OtpToken {
    pub fn check(&self) -> Result<(), String> {
        if !(6..=8).contains(&self.digits) {
            return Err("Authenticator codes have 6 to 8 digits.".into());
        }
        if !(10..=300).contains(&self.period) {
            return Err("Authenticator codes change every 10 to 300 seconds.".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OtpKind {
    /// A new code every `period` seconds.
    #[default]
    Totp,
    /// A new code each time (a counter).
    Hotp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_addresses() {
        let p = ProxyUrl::parse("http://Proxy.example.com:8080").unwrap();
        assert_eq!(
            (p.kind, p.host.as_str(), p.port),
            (ProxyKind::Http, "proxy.example.com", 8080)
        );
        assert_eq!(p.to_string(), "http://proxy.example.com:8080");
        let s = ProxyUrl::parse("socks5://192.0.2.4:1080/").unwrap();
        assert_eq!((s.kind, s.port), (ProxyKind::Socks5, 1080));
        let bare = ProxyUrl::parse("proxy.example.com:3128").unwrap();
        assert_eq!(bare.kind, ProxyKind::Http);
        let v6 = ProxyUrl::parse("http://[2001:db8::5]:8080").unwrap();
        assert_eq!(v6.host, "2001:db8::5");
        assert_eq!(v6.to_string(), "http://[2001:db8::5]:8080");
        for bad in [
            "",
            "proxy.example.com",
            "ftp://proxy.example.com:21",
            "http://user:pw@proxy.example.com:8080",
            "http://proxy.example.com:0",
            "http://proxy.example.com:8080/path",
            "http://-x:8080",
        ] {
            assert!(ProxyUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn networks() {
        assert_eq!(
            parse_network(" 10.0.0.0/8 "),
            Some(("10.0.0.0".parse().unwrap(), 8))
        );
        assert_eq!(
            parse_network("198.51.100.7"),
            Some(("198.51.100.7".parse().unwrap(), 32))
        );
        assert_eq!(
            parse_network("2001:db8::/32"),
            Some(("2001:db8::".parse().unwrap(), 32))
        );
        assert_eq!(parse_network("10.0.0.0/33"), None);
        assert_eq!(parse_network("example.com/8"), None);
        assert_eq!(
            split_networks("10.0.0.0/8, 172.16.0.0/12\n192.168.0.0/16"),
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        );
    }

    #[test]
    fn checks() {
        assert!(ConnectionOptions::default().check().is_ok());
        let bad = [
            ConnectionOptions {
                mtu: Some(100),
                ..Default::default()
            },
            ConnectionOptions {
                reconnect_for: Some(MAX_RECONNECT + 1),
                ..Default::default()
            },
            ConnectionOptions {
                proxy: Some(ProxyMode::Manual),
                ..Default::default()
            },
            ConnectionOptions {
                routes: vec!["nonsense".into()],
                ..Default::default()
            },
            ConnectionOptions {
                user_agent: Some("line\nbreak".into()),
                ..Default::default()
            },
            ConnectionOptions {
                sni: Some("192.0.2.1".into()),
                ..Default::default()
            },
            ConnectionOptions {
                otp: Some(OtpToken {
                    digits: 9,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        for options in bad {
            assert!(options.check().is_err(), "{options:?}");
        }
        let good = ConnectionOptions {
            mtu: Some(1300),
            reconnect_for: Some(900),
            proxy: Some(ProxyMode::Manual),
            proxy_url: Some("socks5://proxy.example.com:1080".into()),
            routes: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            sni: Some("vpn.example.com".into()),
            ..Default::default()
        };
        assert!(good.check().is_ok());
    }
}
