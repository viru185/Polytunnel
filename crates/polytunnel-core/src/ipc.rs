//! The protocol between the user-side app and the privileged daemon.
//!
//! Frames are a 4-byte big-endian length followed by that many bytes of JSON, at most
//! [`MAX_FRAME`]. Every message is a typed enum with `deny_unknown_fields`; the daemon
//! validates connect requests before acting on them and never receives paths, command lines
//! or anything else it could be tricked into running.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::Secret;
use crate::options::{MAX_RECONNECT, MAX_ROUTES, ProxyKind, check_mtu, parse_network};
use crate::profile::{
    ClientOs, EapMethodName, IpsecTransport, LocalIdType, ModeConfigStyle, ServerAuthStyle,
    normalize_server, parse_ipv4_network, valid_host,
};

pub const PROTOCOL_VERSION: u32 = 8;

/// Largest frame accepted in either direction (a connect request may carry a CA bundle and
/// a client certificate).
pub const MAX_FRAME: usize = 256 * 1024;

/// Windows named pipe: `\\.\pipe\polytunnel`.
pub const PIPE_NAME: &str = "polytunnel";

/// Unix socket path.
#[cfg(target_os = "macos")]
pub const SOCKET_PATH: &str = "/var/run/polytunnel.sock";
#[cfg(not(target_os = "macos"))]
pub const SOCKET_PATH: &str = "/run/polytunnel/daemon.sock";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    Hello {
        version: u32,
    },
    // Empty struct variants (not unit variants) so unknown fields are rejected too.
    Status {},
    Connect {
        connect: Connect,
        /// Record this connection's exchanges in the service's troubleshooting trace.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        trace: bool,
    },
    Disconnect {},
    /// Answers a [`Status::NeedsInput`] prompt (one value per field).
    Answer {
        id: u32,
        values: Vec<Secret>,
    },
    /// Reads the kill switch, or changes it first.
    KillSwitch {
        set: Option<KillSwitchSettings>,
    },
    /// Looks for a newer release (signed manifest), and installs it when `install`.
    Update {
        install: bool,
    },
}

/// When traffic outside the tunnel is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KillSwitchMode {
    #[default]
    Off,
    /// While a tunnel is up.
    Connected,
    /// Always, even while disconnected (lockdown): only the Polytunnel programs, the last
    /// VPN servers and (optionally) the LAN get through then.
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchSettings {
    pub mode: KillSwitchMode,
    /// Let the local network through.
    pub allow_lan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Connect {
    GlobalProtect(Box<GpConnect>),
    FortinetSsl(Box<FortiConnect>),
    AnyConnect(Box<AnyConnectConnect>),
    FortinetIpsec(Box<IpsecConnect>),
    F5(Box<F5Connect>),
    Pulse(Box<PulseConnect>),
    Juniper(Box<JuniperConnect>),
    Array(Box<ArrayConnect>),
}

/// Facts about the client the gateway expects with every request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFacts {
    pub os: ClientOs,
    pub os_version: String,
    pub computer: String,
    pub host_id: String,
    pub app_version: Option<String>,
}

/// A logged-in GlobalProtect gateway session to bring up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpConnect {
    /// Profile name or label, for status display.
    pub profile: String,
    /// `https://host[:port]` of the gateway.
    pub gateway: String,
    pub authcookie: Secret,
    pub user: String,
    pub portal: String,
    pub domain: String,
    pub preferred_ip: Option<String>,
    pub preferred_ipv6: Option<String>,
    pub client: ClientFacts,
    /// Try ESP (UDP) before falling back to the TLS tunnel.
    pub allow_esp: bool,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A logged-in FortiGate SSL VPN session to bring up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FortiConnect {
    pub profile: String,
    /// `https://host[:port]` of the FortiGate.
    pub server: String,
    /// The `SVPNCOOKIE` value.
    pub cookie: Secret,
    /// The profile's trusted certificate, if it names one (see the profile's `server-cert`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<crate::pin::CertFingerprint>,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A signed-in Cisco AnyConnect (or ocserv) session to bring up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyConnectConnect {
    pub profile: String,
    /// `https://host[:port]` of the server that signed in.
    pub server: String,
    /// The session token, sent as the `webvpn` cookie.
    pub cookie: Secret,
    /// The profile's trusted certificate for this server, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<crate::pin::CertFingerprint>,
    /// This computer's name (`X-CSTP-Hostname`).
    pub computer: String,
    /// The user agent the sign-in used; the tunnel sends the same.
    pub user_agent: String,
    /// Use DTLS (UDP) when the server offers it, with TLS as the fallback.
    pub allow_dtls: bool,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A signed-in F5 BIG-IP session to bring up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct F5Connect {
    pub profile: String,
    /// `https://host[:port]` of the server that signed in.
    pub server: String,
    /// The session's cookies (`MRHSession=…; F5_ST=…`).
    pub cookie: Secret,
    /// The profile's trusted certificate for this server, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<crate::pin::CertFingerprint>,
    /// The network access resource to connect (unset: the first the server lists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// This computer's name, which the tunnel request carries.
    pub computer: String,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A signed-in Pulse Connect Secure session to bring up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PulseConnect {
    pub profile: String,
    /// `https://host[:port]` of the server that signed in.
    pub server: String,
    /// The sign-in URL's path (`/`, or a realm's own sign-in URL).
    pub path: String,
    /// The session cookie (`DSID`).
    pub cookie: Secret,
    /// The profile's trusted certificate for this server, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<crate::pin::CertFingerprint>,
    /// This computer's name (`clientHostName`).
    pub computer: String,
    /// The user agent the sign-in used; the tunnel sends the same.
    pub user_agent: String,
    /// Use ESP (UDP) when the server offers it, with TLS as the fallback.
    pub allow_esp: bool,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A signed-in Juniper Network Connect session to bring up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JuniperConnect {
    pub profile: String,
    /// `https://host[:port]` of the server that signed in.
    pub server: String,
    /// The session's cookies (`DSID=...`), as the `Cookie` header sends them.
    pub cookies: Secret,
    /// The profile's trusted certificate for this server, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<crate::pin::CertFingerprint>,
    /// This computer's name (sent when the tunnel starts).
    pub computer: String,
    /// The user agent the sign-in used; the tunnel sends the same.
    pub user_agent: String,
    /// Use ESP (UDP) when the server offers it, with TLS as the fallback.
    pub allow_esp: bool,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A signed-in Array Networks session to bring up (experimental).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArrayConnect {
    pub profile: String,
    /// `https://host[:port]` of the server that signed in.
    pub server: String,
    /// The session's cookies (`ANsession...=...`), as the `Cookie` header sends them.
    pub cookies: Secret,
    /// The profile's trusted certificate for this server, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<crate::pin::CertFingerprint>,
    /// This computer's name (sent when the tunnel starts).
    pub computer: String,
    /// The user agent the sign-in used; the tunnel sends the same.
    pub user_agent: String,
    #[serde(default)]
    pub options: TunnelOptions,
}

/// A FortiGate dial-up IPsec tunnel to negotiate (the daemon runs IKE itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecConnect {
    pub profile: String,
    /// Host name or IPv4 address of the FortiGate.
    pub server: String,
    /// More gateways, tried in order when the ones before do not answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    pub psk: Secret,
    /// Username and password for XAuth (IKEv1) or EAP (IKEv2); `None` when not used.
    pub xauth: Option<XauthLogin>,
    pub local_id: Option<String>,
    pub local_id_type: LocalIdType,
    /// Phase-1 proposals, `aes256-sha256-modp2048` style.
    pub ike_proposals: Vec<String>,
    /// Phase-2 proposals, `aes256-sha256` or `aes256gcm16` style.
    pub esp_proposals: Vec<String>,
    pub pfs_group: Option<u16>,
    pub ike_lifetime: u32,
    pub esp_lifetime: u32,
    pub esp_lifetime_kb: Option<u32>,
    pub mode_config: ModeConfigStyle,
    /// `a.b.c.d/len`; `None` for everything.
    pub remote_network: Option<String>,
    /// Seconds; 0 is off.
    pub dpd: u32,
    /// Seconds; 0 is off.
    pub nat_keepalive: u32,
    /// Sent to the gateway as the application version.
    pub client_version: String,
    /// 1 or 2.
    pub ike_version: u8,
    /// IKEv2: EAP sign-in with the username and password.
    pub eap: Option<EapMethodName>,
    pub server_auth: ServerAuthStyle,
    /// IKEv2 with a certificate: CA certificates (PEM) to trust besides the system's.
    pub ca_pem: Option<String>,
    /// The name the gateway's certificate must carry; `None`: the server.
    pub remote_id: Option<String>,
    pub transport: IpsecTransport,
    pub tcp_port: u16,
    /// Only `mtu`, `reconnect-for` and the routes apply to IPsec.
    #[serde(default)]
    pub options: TunnelOptions,
}

/// Largest CA bundle a connect request may carry.
pub const MAX_CA_PEM: usize = 32 * 1024;

/// Largest client certificate (with its key) a connect request may carry, as sent.
pub const MAX_IDENTITY: usize = 48 * 1024;

/// The profile's connection settings the service applies, already resolved by the app
/// (app-wide defaults filled in, files read, the system proxy looked up).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct TunnelOptions {
    /// The tunnel's MTU instead of the server's.
    pub mtu: Option<u16>,
    /// Leave IPv6 out of the tunnel even when the server offers it.
    pub no_ipv6: bool,
    /// Seconds to keep reconnecting after a drop (unset: the service's default).
    pub reconnect_for: Option<u32>,
    /// Only these networks through the tunnel, instead of the server's list.
    pub routes: Vec<String>,
    /// Networks kept outside the tunnel, besides the server's.
    pub exclude_routes: Vec<String>,
    /// Reach the server through this proxy.
    pub proxy: Option<ProxyServer>,
    pub tls: TlsSettings,
    /// Connect to this address instead of looking the server's name up.
    pub server_ip: Option<std::net::IpAddr>,
    /// The HTTP `User-Agent` to send instead of the protocol's own.
    pub user_agent: Option<String>,
}

/// A proxy to reach a VPN server through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProxyServer {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    /// For a proxy that asks for a password (HTTP Basic, or SOCKS5 user name and password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<ProxyLogin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyLogin {
    pub username: String,
    pub password: Secret,
}

/// How TLS to the VPN server is checked, and what the client presents.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct TlsSettings {
    /// Root certificates (PEM) to trust besides the system's.
    pub ca_pem: Option<String>,
    /// Trust only `ca-pem`, not the system's roots.
    pub ca_only: bool,
    /// A client certificate to present.
    pub identity: Option<ClientIdentity>,
    /// Allow TLS 1.0 and 1.1.
    pub legacy: bool,
    /// The name sent in SNI and checked in the certificate instead of the server's.
    pub sni: Option<String>,
}

impl TlsSettings {
    /// Nothing differs from the system's usual checks.
    pub fn is_plain(&self) -> bool {
        *self == TlsSettings::default()
    }
}

/// A client certificate and its private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ClientIdentity {
    /// A PKCS#12 file, base64, and its password.
    Pkcs12 { data: Secret, password: Secret },
    /// A PEM certificate (chain) and an unencrypted PKCS#8 PEM key.
    Pem { cert: String, key: Secret },
}

/// PEM text: printable ASCII and line breaks only.
fn pem_text(text: &str, max: usize) -> bool {
    text.len() <= max
        && text
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b) || b"\r\n\t".contains(&b))
}

impl TunnelOptions {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(mtu) = self.mtu {
            check(check_mtu(mtu).is_ok(), "MTU")?;
        }
        if let Some(seconds) = self.reconnect_for {
            check((10..=MAX_RECONNECT).contains(&seconds), "reconnect time")?;
        }
        for list in [&self.routes, &self.exclude_routes] {
            check(
                list.len() <= MAX_ROUTES && list.iter().all(|n| parse_network(n).is_some()),
                "routes",
            )?;
        }
        if let Some(proxy) = &self.proxy {
            check(valid_host(&proxy.host) && proxy.port != 0, "proxy")?;
            if let Some(login) = &proxy.login {
                check(
                    printable(&login.username, 255)
                        && !login.username.is_empty()
                        && no_controls(login.password.expose(), 255),
                    "proxy login",
                )?;
            }
        }
        if let Some(agent) = &self.user_agent {
            check(!agent.is_empty() && printable(agent, 256), "user agent")?;
        }
        let tls = &self.tls;
        if let Some(pem) = &tls.ca_pem {
            check(pem_text(pem, MAX_CA_PEM), "CA certificate")?;
        }
        check(!tls.ca_only || tls.ca_pem.is_some(), "CA certificate")?;
        if let Some(sni) = &tls.sni {
            check(valid_host(sni), "TLS server name")?;
        }
        match &tls.identity {
            Some(ClientIdentity::Pkcs12 { data, password }) => check(
                !data.is_empty()
                    && data.expose().len() <= MAX_IDENTITY
                    && data
                        .expose()
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                    && no_controls(password.expose(), 1024),
                "client certificate",
            )?,
            Some(ClientIdentity::Pem { cert, key }) => check(
                pem_text(cert, MAX_IDENTITY) && pem_text(key.expose(), MAX_IDENTITY),
                "client certificate",
            )?,
            None => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XauthLogin {
    pub username: String,
    pub password: Secret,
}

/// Something the daemon needs from the user while connecting (a one-time code, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    pub id: u32,
    pub message: Option<String>,
    pub fields: Vec<PromptField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptField {
    pub label: String,
    /// Typed without echo.
    pub secret: bool,
}

/// DH groups Polytunnel's IKE supports.
pub const IKE_GROUPS: [u16; 7] = [2, 5, 14, 15, 16, 19, 20];

/// The proposal-string name of an IKE group: 14 is `modp2048`.
pub fn ike_group_name(id: u16) -> Option<&'static str> {
    Some(match id {
        2 => "modp1024",
        5 => "modp1536",
        14 => "modp2048",
        15 => "modp3072",
        16 => "modp4096",
        19 => "ecp256",
        20 => "ecp384",
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Response {
    Hello {
        version: u32,
        daemon_version: String,
    },
    Status {
        status: Status,
    },
    Accepted {},
    Error {
        message: String,
    },
    KillSwitch {
        settings: KillSwitchSettings,
        /// Whether blocking rules are in force right now.
        active: bool,
        /// Why the rules could not be applied, if they could not.
        problem: Option<String>,
    },
    Update {
        /// The running service's version.
        current: String,
        /// The latest release's version, when it could be checked.
        latest: Option<String>,
        /// An installation has started (the service restarts when it is done).
        installing: bool,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Status {
    Idle {},
    Connecting {
        profile: String,
    },
    /// Connecting, and waiting for the user: answer with [`Request::Answer`].
    NeedsInput {
        profile: String,
        prompt: Prompt,
    },
    Connected {
        profile: String,
        server: String,
        addresses: Vec<String>,
        /// `tls`, `esp` or `ppp`.
        transport: String,
        since_unix: u64,
        /// What the server says about this connection, when it restricts it (e.g. a
        /// GlobalProtect gateway's HIP verdict: "VPN Access Denied ...").
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notice: Option<String>,
        /// The address the tunnel runs to (the server resolved), when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway: Option<String>,
        /// Bytes received from and sent into the tunnel (IP packets) since it came up.
        #[serde(default)]
        bytes_in: u64,
        #[serde(default)]
        bytes_out: u64,
    },
    /// The tunnel dropped and is being brought back; the network stays set up meanwhile.
    Reconnecting {
        profile: String,
        server: String,
        /// 1 for the first try.
        attempt: u32,
        /// When the connection first came up (kept across reconnects).
        since_unix: u64,
    },
    Disconnecting {
        profile: String,
    },
    Failed {
        profile: String,
        message: String,
        /// When it failed.
        #[serde(default)]
        since_unix: u64,
    },
}

/// Writes one frame.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, message: &T) -> io::Result<()> {
    let body = serde_json::to_vec(message).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    writer.write_all(&(body.len() as u32).to_be_bytes())?;
    writer.write_all(&body)?;
    writer.flush()
}

/// Reads one frame; oversized or malformed frames are errors.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<T> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Printable ASCII only: no control characters or line breaks.
fn printable(value: &str, max: usize) -> bool {
    value.len() <= max && value.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Any text without control characters (passwords and codes may be non-ASCII).
fn no_controls(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(char::is_control)
}

/// Checks the values of a [`Request::Answer`].
pub fn validate_answer(values: &[Secret]) -> Result<(), String> {
    check(
        values.len() <= 8 && values.iter().all(|v| no_controls(v.expose(), 256)),
        "answer",
    )
}

fn check(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("invalid {what}"))
    }
}

/// A `https://host[:port]` that is already in normalized form.
fn check_server(server: &str, what: &str) -> Result<(), String> {
    let normalized = normalize_server(server).map_err(|e| format!("invalid {what}: {e}"))?;
    check(normalized == server, what)?;
    let host = server
        .trim_start_matches("https://")
        .trim_start_matches('[')
        .split([']', ':'])
        .next()
        .unwrap_or_default();
    check(
        valid_host(host) || host.parse::<std::net::IpAddr>().is_ok(),
        what,
    )
}

impl Connect {
    /// Rejects anything the daemon must not act on.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Connect::GlobalProtect(gp) => {
                check(printable(&gp.profile, 128), "profile name")?;
                check_server(&gp.gateway, "gateway")?;
                check(
                    !gp.authcookie.is_empty() && printable(gp.authcookie.expose(), 4096),
                    "authcookie",
                )?;
                for (value, what) in [
                    (&gp.user, "user"),
                    (&gp.portal, "portal"),
                    (&gp.domain, "domain"),
                    (&gp.client.os_version, "OS version"),
                    (&gp.client.computer, "computer name"),
                    (&gp.client.host_id, "host id"),
                ] {
                    check(printable(value, 256), what)?;
                }
                for ip in [&gp.preferred_ip, &gp.preferred_ipv6].into_iter().flatten() {
                    check(ip.parse::<std::net::IpAddr>().is_ok(), "preferred address")?;
                }
                if let Some(v) = &gp.client.app_version {
                    check(printable(v, 32), "app version")?;
                }
                gp.options.validate()
            }
            Connect::FortinetSsl(forti) => {
                check(printable(&forti.profile, 128), "profile name")?;
                check_server(&forti.server, "server")?;
                check(
                    !forti.cookie.is_empty() && printable(forti.cookie.expose(), 4096),
                    "cookie",
                )?;
                forti.options.validate()
            }
            Connect::FortinetIpsec(c) => c.validate(),
            Connect::AnyConnect(ac) => {
                check(printable(&ac.profile, 128), "profile name")?;
                check_server(&ac.server, "server")?;
                check(
                    !ac.cookie.is_empty() && printable(ac.cookie.expose(), 4096),
                    "cookie",
                )?;
                check(printable(&ac.computer, 256), "computer name")?;
                check(
                    !ac.user_agent.is_empty() && printable(&ac.user_agent, 256),
                    "user agent",
                )?;
                ac.options.validate()
            }
            Connect::F5(f5) => {
                check(printable(&f5.profile, 128), "profile name")?;
                check_server(&f5.server, "server")?;
                check(
                    !f5.cookie.is_empty() && printable(f5.cookie.expose(), 4096),
                    "cookie",
                )?;
                if let Some(resource) = &f5.resource {
                    check(
                        !resource.trim().is_empty() && printable(resource, 256),
                        "resource",
                    )?;
                }
                check(no_controls(&f5.computer, 256), "computer name")?;
                f5.options.validate()
            }
            Connect::Pulse(p) => {
                check(printable(&p.profile, 128), "profile name")?;
                check_server(&p.server, "server")?;
                check(
                    p.path.starts_with('/') && !p.path.contains(' ') && printable(&p.path, 1024),
                    "sign-in path",
                )?;
                check(
                    !p.cookie.is_empty() && printable(p.cookie.expose(), 4096),
                    "cookie",
                )?;
                check(printable(&p.computer, 256), "computer name")?;
                check(
                    !p.user_agent.is_empty() && printable(&p.user_agent, 256),
                    "user agent",
                )?;
                p.options.validate()
            }
            Connect::Juniper(jn) => {
                check(printable(&jn.profile, 128), "profile name")?;
                check_server(&jn.server, "server")?;
                check(
                    !jn.cookies.is_empty() && printable(jn.cookies.expose(), 8192),
                    "cookies",
                )?;
                check(printable(&jn.computer, 256), "computer name")?;
                check(
                    !jn.user_agent.is_empty() && printable(&jn.user_agent, 256),
                    "user agent",
                )?;
                jn.options.validate()
            }
            Connect::Array(ar) => {
                check(printable(&ar.profile, 128), "profile name")?;
                check_server(&ar.server, "server")?;
                check(
                    !ar.cookies.is_empty() && printable(ar.cookies.expose(), 8192),
                    "cookies",
                )?;
                check(printable(&ar.computer, 256), "computer name")?;
                check(
                    !ar.user_agent.is_empty() && printable(&ar.user_agent, 256),
                    "user agent",
                )?;
                ar.options.validate()
            }
        }
    }

    pub fn profile(&self) -> &str {
        match self {
            Connect::GlobalProtect(gp) => &gp.profile,
            Connect::FortinetSsl(f) => &f.profile,
            Connect::FortinetIpsec(c) => &c.profile,
            Connect::AnyConnect(c) => &c.profile,
            Connect::F5(c) => &c.profile,
            Connect::Pulse(c) => &c.profile,
            Connect::Juniper(c) => &c.profile,
            Connect::Array(c) => &c.profile,
        }
    }
}

impl IpsecConnect {
    /// Every gateway, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        let mut list = vec![self.server.clone()];
        for server in &self.backup_servers {
            if !list.iter().any(|s| s.eq_ignore_ascii_case(server)) {
                list.push(server.clone());
            }
        }
        list
    }

    fn validate(&self) -> Result<(), String> {
        check(printable(&self.profile, 128), "profile name")?;
        check(valid_host(&self.server), "server")?;
        check(self.backup_servers.len() <= 16, "number of gateways")?;
        for server in &self.backup_servers {
            check(valid_host(server), "backup gateway")?;
        }
        check(matches!(self.ike_version, 1 | 2), "IKE version")?;
        if self.ike_version == 1 {
            check(
                self.eap.is_none()
                    && self.server_auth == ServerAuthStyle::Psk
                    && self.transport == IpsecTransport::Udp,
                "IKEv1 settings (EAP, certificates and TCP need IKEv2)",
            )?;
        }
        // Only EAP sign-in with a certificate gateway needs no pre-shared key.
        let psk_used = !(self.eap.is_some() && self.server_auth == ServerAuthStyle::Certificate);
        check(
            (!psk_used || !self.psk.is_empty()) && no_controls(self.psk.expose(), 256),
            "pre-shared key",
        )?;
        if self.eap.is_some() {
            check(self.xauth.is_some(), "EAP username and password")?;
        }
        if let Some(pem) = &self.ca_pem {
            check(
                pem.len() <= MAX_CA_PEM
                    && pem
                        .bytes()
                        .all(|b| (0x20..0x7f).contains(&b) || b"\r\n\t".contains(&b)),
                "CA certificate",
            )?;
        }
        if let Some(id) = &self.remote_id {
            check(valid_host(id), "remote ID")?;
        }
        check(self.tcp_port != 0, "TCP port")?;
        if let Some(x) = &self.xauth {
            check(printable(&x.username, 256), "username")?;
            check(no_controls(x.password.expose(), 256), "password")?;
        }
        if let Some(id) = &self.local_id {
            check(!id.is_empty() && printable(id, 256), "local ID")?;
            if self.local_id_type == LocalIdType::Ipv4 {
                check(id.parse::<std::net::Ipv4Addr>().is_ok(), "local ID")?;
            }
        }
        let proposal = |p: &String| {
            !p.is_empty()
                && p.len() <= 40
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        for (list, what) in [
            (&self.ike_proposals, "IKE proposals"),
            (&self.esp_proposals, "ESP proposals"),
        ] {
            check(
                !list.is_empty() && list.len() <= 16 && list.iter().all(proposal),
                what,
            )?;
        }
        if let Some(g) = self.pfs_group {
            check(IKE_GROUPS.contains(&g), "PFS group")?;
        }
        check((120..=172_800).contains(&self.ike_lifetime), "IKE lifetime")?;
        check((60..=172_800).contains(&self.esp_lifetime), "ESP lifetime")?;
        if let Some(kb) = self.esp_lifetime_kb {
            check(kb >= 1024, "ESP lifetime (KB)")?;
        }
        if let Some(net) = &self.remote_network {
            check(parse_ipv4_network(net).is_some(), "remote network")?;
        }
        check(
            self.dpd == 0 || (5..=3600).contains(&self.dpd),
            "DPD interval",
        )?;
        check(self.nat_keepalive <= 300, "NAT keepalive")?;
        check(printable(&self.client_version, 64), "client version")?;
        self.options.validate()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn gp() -> GpConnect {
        GpConnect {
            profile: "work".into(),
            gateway: "https://gw.example.com".into(),
            authcookie: Secret::new("FAKE0123"),
            user: "user@example.com".into(),
            portal: "portal".into(),
            domain: "example.com".into(),
            preferred_ip: Some("10.0.0.5".into()),
            preferred_ipv6: None,
            client: ClientFacts {
                os: ClientOs::Windows,
                os_version: "Microsoft Windows 11 Pro , 64-bit".into(),
                computer: "WORKSTATION-1".into(),
                host_id: "00000000-0000-4000-8000-000000000001".into(),
                app_version: None,
            },
            allow_esp: true,
            options: TunnelOptions::default(),
        }
    }

    #[test]
    fn frames_round_trip() {
        let request = Request::Connect {
            connect: Connect::GlobalProtect(Box::new(gp())),
            trace: true,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &request).unwrap();
        assert_eq!(
            u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize,
            buf.len() - 4
        );
        let back: Request = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(back, request);
    }

    #[test]
    fn oversized_unknown_and_truncated_frames_are_rejected() {
        let mut huge = (MAX_FRAME as u32 + 1).to_be_bytes().to_vec();
        huge.extend(vec![b' '; 16]);
        assert!(read_frame::<_, Request>(&mut Cursor::new(huge)).is_err());

        let body = br#"{"type":"status","extra":1}"#;
        let mut framed = (body.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(body);
        assert!(read_frame::<_, Request>(&mut Cursor::new(framed)).is_err());

        let mut short = 10u32.to_be_bytes().to_vec();
        short.extend_from_slice(b"{}");
        assert!(read_frame::<_, Request>(&mut Cursor::new(short)).is_err());
    }

    #[test]
    fn connect_requests_are_validated() {
        assert_eq!(Connect::GlobalProtect(Box::new(gp())).validate(), Ok(()));
        let bad = |edit: fn(&mut GpConnect)| {
            let mut c = gp();
            edit(&mut c);
            Connect::GlobalProtect(Box::new(c)).validate().is_err()
        };
        assert!(bad(|c| c.gateway = "-oProxyCommand".into()));
        assert!(bad(|c| c.gateway = "https://gw.example.com/path".into()));
        assert!(bad(|c| c.gateway = "http://gw.example.com".into()));
        assert!(bad(|c| c.authcookie = Secret::new("a\r\nInjected: 1")));
        assert!(bad(|c| c.authcookie = Secret::new("")));
        assert!(bad(|c| c.authcookie = Secret::new("x".repeat(5000))));
        assert!(bad(|c| c.user = "line\nbreak".into()));
        assert!(bad(|c| c.preferred_ip = Some("not-an-ip".into())));
        let forti = Connect::FortinetSsl(Box::new(FortiConnect {
            profile: "office".into(),
            server: "https://vpn.example.net:10443".into(),
            cookie: Secret::new("FAKE+cookie=="),
            server_cert: Some("0123456789abcdef".repeat(4).parse().unwrap()),
            options: TunnelOptions::default(),
        }));
        assert_eq!(forti.validate(), Ok(()));
        // A malformed fingerprint never gets past the frame decoder.
        let json = serde_json::to_string(&forti)
            .unwrap()
            .replace("sha256:0123", "sha256:zz23");
        assert!(serde_json::from_str::<Connect>(&json).is_err());
    }

    #[test]
    fn anyconnect_requests_are_checked() {
        let good = AnyConnectConnect {
            profile: "lab".into(),
            server: "https://vpn.example.com:8443".into(),
            cookie: Secret::new("FAKE@token@01"),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "Open AnyConnect VPN Agent Polytunnel 0.0.0".into(),
            allow_dtls: true,
            options: TunnelOptions::default(),
        };
        let check = |change: fn(&mut AnyConnectConnect)| {
            let mut c = good.clone();
            change(&mut c);
            Connect::AnyConnect(Box::new(c)).validate()
        };
        assert_eq!(check(|_| {}), Ok(()));
        assert!(check(|c| c.server = "https://vpn.example.com/staff".into()).is_err());
        assert!(check(|c| c.cookie = Secret::new("")).is_err());
        assert!(check(|c| c.user_agent = "bad\r\nX-Injected: 1".into()).is_err());
        assert!(check(|c| c.computer = "line\nbreak".into()).is_err());
        let json = serde_json::to_string(&Connect::AnyConnect(Box::new(good.clone()))).unwrap();
        assert_eq!(
            serde_json::from_str::<Connect>(&json).unwrap(),
            Connect::AnyConnect(Box::new(good))
        );
    }

    #[test]
    fn f5_requests_are_checked() {
        let good = F5Connect {
            profile: "branch".into(),
            server: "https://vpn.example.com".into(),
            cookie: Secret::new("MRHSession=FAKE01; F5_ST=1z1z1z1700000000z3600"),
            server_cert: None,
            resource: Some("/Common/staff_vpn".into()),
            computer: "laptop".into(),
            options: TunnelOptions::default(),
        };
        let check = |change: fn(&mut F5Connect)| {
            let mut c = good.clone();
            change(&mut c);
            Connect::F5(Box::new(c)).validate()
        };
        assert_eq!(check(|_| {}), Ok(()));
        assert_eq!(check(|c| c.resource = None), Ok(()));
        assert!(check(|c| c.server = "https://vpn.example.com/path".into()).is_err());
        assert!(check(|c| c.cookie = Secret::new("")).is_err());
        assert!(check(|c| c.cookie = Secret::new("a\r\nX-Injected: 1")).is_err());
        assert!(check(|c| c.resource = Some(" ".into())).is_err());
        assert!(check(|c| c.computer = "line\nbreak".into()).is_err());
        let json = serde_json::to_string(&Connect::F5(Box::new(good.clone()))).unwrap();
        assert!(json.contains(r#""protocol":"f5""#), "{json}");
        assert_eq!(
            serde_json::from_str::<Connect>(&json).unwrap(),
            Connect::F5(Box::new(good))
        );
    }

    #[test]
    fn pulse_requests_are_checked() {
        let good = PulseConnect {
            profile: "office".into(),
            server: "https://vpn.example.com:8443".into(),
            path: "/staff".into(),
            cookie: Secret::new("FAKE-dsid-0001"),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "Pulse-Secure/0.0 (Polytunnel 0.0.0)".into(),
            allow_esp: true,
            options: TunnelOptions::default(),
        };
        let check = |change: fn(&mut PulseConnect)| {
            let mut c = good.clone();
            change(&mut c);
            Connect::Pulse(Box::new(c)).validate()
        };
        assert_eq!(check(|_| {}), Ok(()));
        assert!(check(|c| c.server = "https://vpn.example.com/staff".into()).is_err());
        assert!(check(|c| c.path = "staff".into()).is_err());
        assert!(check(|c| c.path = "/a b".into()).is_err());
        assert!(check(|c| c.path = "/a\r\nX: 1".into()).is_err());
        assert!(check(|c| c.cookie = Secret::new("")).is_err());
        assert!(check(|c| c.user_agent = "bad\r\nX-Injected: 1".into()).is_err());
        let json = serde_json::to_string(&Connect::Pulse(Box::new(good.clone()))).unwrap();
        assert!(json.contains("\"protocol\":\"pulse\""), "{json}");
        assert_eq!(
            serde_json::from_str::<Connect>(&json).unwrap(),
            Connect::Pulse(Box::new(good))
        );
    }

    #[test]
    fn juniper_requests_are_checked() {
        let good = JuniperConnect {
            profile: "campus".into(),
            server: "https://vpn.example.com:8443".into(),
            cookies: Secret::new("DSID=FAKE0123; DSFirstAccess=1"),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "Mozilla/5.0 (compatible; Polytunnel 0.0.0)".into(),
            allow_esp: true,
            options: TunnelOptions::default(),
        };
        let check = |change: fn(&mut JuniperConnect)| {
            let mut c = good.clone();
            change(&mut c);
            Connect::Juniper(Box::new(c)).validate()
        };
        assert_eq!(check(|_| {}), Ok(()));
        assert!(check(|c| c.server = "https://vpn.example.com/staff".into()).is_err());
        assert!(check(|c| c.cookies = Secret::new("")).is_err());
        assert!(check(|c| c.cookies = Secret::new("DSID=1\r\nX: y")).is_err());
        assert!(check(|c| c.user_agent = "bad\r\nX-Injected: 1".into()).is_err());
        assert!(check(|c| c.computer = "line\nbreak".into()).is_err());
        let json = serde_json::to_string(&Connect::Juniper(Box::new(good.clone()))).unwrap();
        assert_eq!(
            serde_json::from_str::<Connect>(&json).unwrap(),
            Connect::Juniper(Box::new(good))
        );
    }

    #[test]
    fn array_requests_are_checked() {
        let good = ArrayConnect {
            profile: "branch".into(),
            server: "https://vpn.example.com:8443".into(),
            cookies: Secret::new("ANsession01=FAKE"),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "Mozilla/5.0 (compatible; Polytunnel 0.0.0)".into(),
            options: TunnelOptions::default(),
        };
        let check = |change: fn(&mut ArrayConnect)| {
            let mut c = good.clone();
            change(&mut c);
            Connect::Array(Box::new(c)).validate()
        };
        assert_eq!(check(|_| {}), Ok(()));
        assert!(check(|c| c.server = "vpn.example.com".into()).is_err());
        assert!(check(|c| c.cookies = Secret::new("")).is_err());
        assert!(check(|c| c.cookies = Secret::new("a=1\r\nX: y")).is_err());
        assert!(check(|c| c.user_agent = String::new()).is_err());
        let json = serde_json::to_string(&Connect::Array(Box::new(good.clone()))).unwrap();
        assert_eq!(
            serde_json::from_str::<Connect>(&json).unwrap(),
            Connect::Array(Box::new(good))
        );
    }

    #[test]
    fn tunnel_options_are_validated() {
        let good = TunnelOptions {
            mtu: Some(1300),
            no_ipv6: true,
            reconnect_for: Some(600),
            routes: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            exclude_routes: vec!["10.9.0.0/16".into()],
            proxy: Some(ProxyServer {
                kind: ProxyKind::Socks5,
                host: "proxy.example.com".into(),
                port: 1080,
                login: Some(ProxyLogin {
                    username: "a.user".into(),
                    password: Secret::new("x"),
                }),
            }),
            tls: TlsSettings {
                ca_pem: Some(
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into(),
                ),
                ca_only: true,
                identity: Some(ClientIdentity::Pkcs12 {
                    data: Secret::new("MIIK+/=="),
                    password: Secret::new("pw"),
                }),
                legacy: true,
                sni: Some("vpn.example.com".into()),
            },
            server_ip: Some("192.0.2.1".parse().unwrap()),
            user_agent: Some("Mozilla/5.0".into()),
        };
        assert_eq!(good.validate(), Ok(()));
        let mut c = gp();
        c.options = good.clone();
        let json = serde_json::to_string(&Request::Connect {
            connect: Connect::GlobalProtect(Box::new(c.clone())),
            trace: false,
        })
        .unwrap();
        assert!(json.contains("\"no-ipv6\":true"), "{json}");
        assert_eq!(Connect::GlobalProtect(Box::new(c)).validate(), Ok(()));
        let bad = |edit: fn(&mut TunnelOptions)| {
            let mut o = good.clone();
            edit(&mut o);
            o.validate().is_err()
        };
        assert!(bad(|o| o.mtu = Some(100)));
        assert!(bad(|o| o.reconnect_for = Some(1)));
        assert!(bad(|o| o.routes.push("10.0.0.0/40".into())));
        assert!(bad(|o| o.routes = vec!["10.0.0.0/8".into(); MAX_ROUTES + 1]));
        assert!(bad(|o| o.proxy.as_mut().unwrap().host = "-x".into()));
        assert!(bad(|o| o.user_agent = Some("a\r\nX: 1".into())));
        assert!(bad(|o| o.tls.ca_pem = None));
        assert!(bad(|o| o.tls.sni = Some("bad name".into())));
        assert!(bad(|o| o.tls.identity = Some(ClientIdentity::Pkcs12 {
            data: Secret::new("not base64!"),
            password: Secret::new(""),
        })));
        assert!(bad(|o| o.tls.ca_pem = Some("A".repeat(MAX_CA_PEM + 1))));
        // Old requests without options still decode.
        let mut old = serde_json::to_value(gp()).unwrap();
        old.as_object_mut().unwrap().remove("options");
        assert_eq!(serde_json::from_value::<GpConnect>(old).unwrap(), gp());
    }

    fn ipsec() -> IpsecConnect {
        IpsecConnect {
            profile: "office".into(),
            server: "vpn.example.net".into(),
            backup_servers: vec!["198.51.100.8".into()],
            psk: Secret::new(["shared", "key"].join("-")),
            xauth: Some(XauthLogin {
                username: "user".into(),
                password: Secret::new(["p", "\u{e4}", "ss"].concat()),
            }),
            local_id: Some("laptop".into()),
            local_id_type: LocalIdType::Fqdn,
            ike_proposals: vec!["aes256-sha256-modp2048".into()],
            esp_proposals: vec!["aes256-sha256".into(), "aes128gcm16".into()],
            pfs_group: Some(14),
            ike_lifetime: 86_400,
            esp_lifetime: 43_200,
            esp_lifetime_kb: None,
            mode_config: ModeConfigStyle::Pull,
            remote_network: None,
            dpd: 20,
            nat_keepalive: 5,
            client_version: "Polytunnel 0.1.0".into(),
            ike_version: 1,
            eap: None,
            server_auth: ServerAuthStyle::Psk,
            ca_pem: None,
            remote_id: None,
            transport: IpsecTransport::Udp,
            tcp_port: 443,
            options: TunnelOptions::default(),
        }
    }

    #[test]
    fn ipsec_requests_are_validated() {
        let ok = |c: IpsecConnect| Connect::FortinetIpsec(Box::new(c)).validate();
        assert_eq!(ok(ipsec()), Ok(()));
        let bad = |edit: fn(&mut IpsecConnect)| {
            let mut c = ipsec();
            edit(&mut c);
            ok(c).is_err()
        };
        assert!(bad(|c| c.server = "https://vpn.example.net".into()));
        assert!(bad(|c| c.server = "-o".into()));
        assert!(bad(
            |c| c.backup_servers = vec!["vpn.example.net:443".into()]
        ));
        assert!(bad(|c| c.backup_servers = vec!["198.51.100.9".into(); 17]));
        assert_eq!(ipsec().servers(), ["vpn.example.net", "198.51.100.8"]);
        assert!(bad(|c| c.psk = Secret::new("")));
        assert!(bad(|c| c.psk = Secret::new("line\nbreak")));
        assert!(bad(|c| c.ike_proposals = vec!["aes256; rm".into()]));
        assert!(bad(|c| c.esp_proposals.clear()));
        assert!(bad(|c| c.pfs_group = Some(1)));
        assert!(bad(|c| c.ike_lifetime = 10));
        assert!(bad(|c| c.remote_network = Some("10.0.0.0".into())));
        assert!(bad(|c| c.dpd = 2));
        assert!(bad(|c| c.local_id_type = LocalIdType::Ipv4));
        assert!(bad(|c| c.ike_version = 3));
        assert!(
            bad(|c| c.transport = IpsecTransport::Tcp),
            "TCP needs IKEv2"
        );
        assert!(
            bad(|c| c.eap = Some(EapMethodName::Mschapv2)),
            "EAP needs IKEv2"
        );
        // IKEv2: EAP with a certificate gateway needs no pre-shared key.
        let mut v2 = ipsec();
        v2.ike_version = 2;
        v2.eap = Some(EapMethodName::Mschapv2);
        v2.server_auth = ServerAuthStyle::Certificate;
        v2.psk = Secret::new("");
        v2.transport = IpsecTransport::Tcp;
        v2.ca_pem = Some("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into());
        v2.remote_id = Some("vpn.example.net".into());
        assert_eq!(ok(v2.clone()), Ok(()));
        let mut no_login = v2.clone();
        no_login.xauth = None;
        assert!(ok(no_login).is_err());
        let mut psk_gateway = v2.clone();
        psk_gateway.server_auth = ServerAuthStyle::Psk;
        assert!(ok(psk_gateway).is_err(), "a PSK gateway needs the key");
        let mut big = v2;
        big.ca_pem = Some("A".repeat(MAX_CA_PEM + 1));
        assert!(ok(big).is_err());
        assert_eq!(validate_answer(&[Secret::new("123456")]), Ok(()));
        assert!(validate_answer(&[Secret::new("12\r\n")]).is_err());
    }

    #[test]
    fn prompts_round_trip() {
        let status = Status::NeedsInput {
            profile: "office".into(),
            prompt: Prompt {
                id: 3,
                message: Some("Enter your token code".into()),
                fields: vec![PromptField {
                    label: "Passcode".into(),
                    secret: true,
                }],
            },
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.starts_with(r#"{"state":"needs-input""#), "{json}");
        assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), status);
        let answer = Request::Answer {
            id: 3,
            values: vec![Secret::new("246810")],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &answer).unwrap();
        assert_eq!(
            read_frame::<_, Request>(&mut Cursor::new(buf)).unwrap(),
            answer
        );
    }

    #[test]
    fn status_serializes_with_a_state_tag() {
        let json = serde_json::to_string(&Response::Status {
            status: Status::Connecting {
                profile: "work".into(),
            },
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"type":"status","status":{"state":"connecting","profile":"work"}}"#
        );
    }
}
