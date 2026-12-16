//! Connection profiles, stored in `profiles.toml` in the user's config directory.
//!
//! ```toml
//! [profile.work]
//! type = "global-protect"
//! portal = "vpn.example.com"
//!
//! [profile.office]
//! type = "fortinet-ssl"
//! server = "vpn.example.net:10443"
//! username = "user"
//!
//! [profile.office-ipsec]
//! type = "fortinet-ipsec"
//! server = "vpn.example.net"
//! dh-group = 14
//! ```
//!
//! Each profile may also have an `options` table with the settings every type shares (see
//! [`crate::options`]).
//!
//! Secrets are never stored here: saved passwords and authenticator secrets live in the
//! operating system's keychain.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::options::ConnectionOptions;
use crate::pin::CertFingerprint;

/// The operating system reported to a VPN server. Polytunnel reports the real one unless a
/// profile explicitly overrides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientOs {
    Windows,
    Mac,
    Linux,
}

impl ClientOs {
    /// The OS this binary runs on.
    pub fn current() -> Self {
        if cfg!(windows) {
            ClientOs::Windows
        } else if cfg!(target_os = "macos") {
            ClientOs::Mac
        } else {
            ClientOs::Linux
        }
    }

    /// The value GlobalProtect expects in `clientos`.
    pub fn gp_name(self) -> &'static str {
        match self {
            ClientOs::Windows => "Windows",
            ClientOs::Mac => "Mac",
            ClientOs::Linux => "Linux",
        }
    }

    /// The matching openconnect `--os` value.
    pub fn openconnect_name(self) -> &'static str {
        match self {
            ClientOs::Windows => "win",
            ClientOs::Mac => "mac-intel",
            ClientOs::Linux => "linux",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Profile {
    GlobalProtect(GlobalProtectProfile),
    FortinetSsl(FortinetSslProfile),
    FortinetIpsec(FortinetIpsecProfile),
    /// Cisco AnyConnect, and the OpenConnect server (ocserv).
    #[serde(rename = "anyconnect")]
    AnyConnect(AnyConnectProfile),
    /// Zscaler Internet Access through the company's PAC file: no tunnel, the user's system
    /// proxy points at it while connected.
    Zscaler(ZscalerProfile),
    /// F5 BIG-IP SSL VPN (Access Policy Manager's network access).
    #[serde(rename = "f5")]
    F5(F5Profile),
    /// Pulse Connect Secure (Ivanti Connect Secure).
    #[serde(rename = "pulse")]
    Pulse(PulseProfile),
    /// Juniper Network Connect (Juniper SSL VPN).
    #[serde(rename = "juniper")]
    Juniper(JuniperProfile),
    /// Array Networks AG SSL VPN (experimental).
    #[serde(rename = "array")]
    Array(ArrayProfile),
}

impl Profile {
    /// The profile's shared connection settings.
    pub fn options(&self) -> &ConnectionOptions {
        match self {
            Profile::GlobalProtect(p) => &p.options,
            Profile::FortinetSsl(p) => &p.options,
            Profile::FortinetIpsec(p) => &p.options,
            Profile::AnyConnect(p) => &p.options,
            Profile::Zscaler(p) => &p.options,
            Profile::F5(p) => &p.options,
            Profile::Pulse(p) => &p.options,
            Profile::Juniper(p) => &p.options,
            Profile::Array(p) => &p.options,
        }
    }

    pub fn options_mut(&mut self) -> &mut ConnectionOptions {
        match self {
            Profile::GlobalProtect(p) => &mut p.options,
            Profile::FortinetSsl(p) => &mut p.options,
            Profile::FortinetIpsec(p) => &mut p.options,
            Profile::AnyConnect(p) => &mut p.options,
            Profile::Zscaler(p) => &mut p.options,
            Profile::F5(p) => &mut p.options,
            Profile::Pulse(p) => &mut p.options,
            Profile::Juniper(p) => &mut p.options,
            Profile::Array(p) => &mut p.options,
        }
    }

    /// The username the profile signs in with, if it names one.
    /// Sets the username (sign-in remembers it with a saved password).
    pub fn set_username(&mut self, username: String) {
        let slot = match self {
            Profile::GlobalProtect(p) => &mut p.username,
            Profile::FortinetSsl(p) => &mut p.username,
            Profile::FortinetIpsec(p) => &mut p.username,
            Profile::AnyConnect(p) => &mut p.username,
            // Zscaler signs in on the company's own page, never through Polytunnel.
            Profile::Zscaler(_) => return,
            Profile::F5(p) => &mut p.username,
            Profile::Pulse(p) => &mut p.username,
            Profile::Juniper(p) => &mut p.username,
            Profile::Array(p) => &mut p.username,
        };
        *slot = Some(username);
    }

    pub fn username(&self) -> Option<&str> {
        match self {
            Profile::GlobalProtect(p) => p.username.as_deref(),
            Profile::FortinetSsl(p) => p.username.as_deref(),
            Profile::FortinetIpsec(p) => p.username.as_deref(),
            Profile::AnyConnect(p) => p.username.as_deref(),
            Profile::Zscaler(_) => None,
            Profile::F5(p) => p.username.as_deref(),
            Profile::Pulse(p) => p.username.as_deref(),
            Profile::Juniper(p) => p.username.as_deref(),
            Profile::Array(p) => p.username.as_deref(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Profile::GlobalProtect(_) => "GlobalProtect",
            Profile::FortinetSsl(_) => "Fortinet SSL VPN",
            Profile::FortinetIpsec(_) => "Fortinet IPsec",
            Profile::AnyConnect(_) => "Cisco AnyConnect",
            Profile::Zscaler(_) => "Zscaler Internet Access",
            Profile::F5(_) => "F5 BIG-IP",
            Profile::Pulse(_) => "Pulse Connect Secure",
            Profile::Juniper(_) => "Juniper Network Connect",
            Profile::Array(_) => "Array Networks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct GlobalProtectProfile {
    /// Portal address: `vpn.example.com`, `vpn.example.com:8443` or an `https://` URL.
    pub portal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Gateway to use (name or address). Empty: pick the best one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Override the reported OS (default: the real one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_os: Option<ClientOs>,
    /// Report this GlobalProtect app version (`clientgpversion`). Unset by default: some
    /// portals require it, but sending it means claiming to be that app version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    /// Gateway to prefer when it answers; otherwise the best one is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_gateway: Option<String>,
    /// How priority and speed are combined when picking the best gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_selection: Option<GatewayPolicy>,
    /// How gateway response times are measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeMethod>,
    /// Sign in in Polytunnel's own login window instead of the default browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_login: Option<bool>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

/// How priority and speed are combined when picking the best GlobalProtect gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatewayPolicy {
    /// Highest/High/Medium compete on speed; Low/Lowest only as a fallback (the documented
    /// behaviour of current GlobalProtect apps).
    #[default]
    Pools,
    /// Strictly by priority, then by speed.
    StrictTiers,
}

/// How gateway response times are measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeMethod {
    /// TLS handshake time (the GlobalProtect default).
    #[default]
    Tls,
    /// TCP handshake time.
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FortinetSslProfile {
    /// Server address: `vpn.example.com`, `vpn.example.com:10443` or an `https://` URL.
    pub server: String,
    /// More gateways (same forms as `server`), tried in order when the ones before cannot be
    /// reached, like FortiClient's list of remote gateways.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// Trust exactly this certificate (its SHA-256) on every gateway, for a FortiGate whose
    /// certificate the system does not trust, such as its factory certificate. Unset: the
    /// system decides (or `trusted-certs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<CertFingerprint>,
    /// Certificates trusted for single gateways, by `host:port` (see [`gateway_key`]): what
    /// "Always trust" saves. A gateway's own entry wins over `server-cert`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_certs: BTreeMap<String, CertFingerprint>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl FortinetSslProfile {
    /// Every gateway, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }

    /// The certificate trusted on one gateway (`host:port`, see [`gateway_key`]): its own
    /// entry in `trusted-certs`, else `server-cert`. `None`: the system decides.
    pub fn trusted_cert(&self, gateway: &str) -> Option<CertFingerprint> {
        trusted_in(&self.trusted_certs, self.server_cert, gateway)
    }
}

/// A Cisco AnyConnect (or ocserv) server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AnyConnectProfile {
    /// Server address: `vpn.example.com`, `vpn.example.com:8443` or an `https://` URL, which
    /// may end with a group's path (`https://vpn.example.com/staff`).
    pub server: String,
    /// More servers (same forms as `server`), tried in order when the ones before cannot be
    /// reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The group (tunnel group) to sign in to. Unset: the server's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Trust exactly this certificate (its SHA-256) on every server. Unset: the system
    /// decides (or `trusted-certs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<CertFingerprint>,
    /// Certificates trusted for single servers, by `host:port`: what "Always trust" saves.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_certs: BTreeMap<String, CertFingerprint>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl AnyConnectProfile {
    /// Every server, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }

    /// The certificate trusted on one server (`host:port`): its own entry in
    /// `trusted-certs`, else `server-cert`. `None`: the system decides.
    pub fn trusted_cert(&self, gateway: &str) -> Option<CertFingerprint> {
        trusted_in(&self.trusted_certs, self.server_cert, gateway)
    }
}

/// An F5 BIG-IP server (Access Policy Manager's network access, "SSL VPN").
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct F5Profile {
    /// Server address: `vpn.example.com`, `vpn.example.com:8443` or an `https://` URL.
    pub server: String,
    /// More servers (same forms as `server`), tried in order when the ones before cannot be
    /// reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The domain to choose on the sign-in page (its list). Unset: the server's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// The network access resource to connect, by name or caption. Unset: the first one the
    /// server lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Trust exactly this certificate (its SHA-256) on every server. Unset: the system
    /// decides (or `trusted-certs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<CertFingerprint>,
    /// Certificates trusted for single servers, by `host:port`: what "Always trust" saves.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_certs: BTreeMap<String, CertFingerprint>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl F5Profile {
    /// Every server, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }

    /// The certificate trusted on one server (`host:port`): its own entry in
    /// `trusted-certs`, else `server-cert`. `None`: the system decides.
    pub fn trusted_cert(&self, gateway: &str) -> Option<CertFingerprint> {
        trusted_in(&self.trusted_certs, self.server_cert, gateway)
    }
}

/// A Pulse Connect Secure (Ivanti Connect Secure) server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PulseProfile {
    /// Server address: `vpn.example.com`, `vpn.example.com:8443` or an `https://` URL, which
    /// may end with a sign-in URL's path (`https://vpn.example.com/staff`).
    pub server: String,
    /// More servers (same forms as `server`), tried in order when the ones before cannot be
    /// reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The realm to choose when the server offers several (or asks for one). Unset: asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// The role to choose when the server offers several. Unset: asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Trust exactly this certificate (its SHA-256) on every server. Unset: the system
    /// decides (or `trusted-certs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<CertFingerprint>,
    /// Certificates trusted for single servers, by `host:port`: what "Always trust" saves.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_certs: BTreeMap<String, CertFingerprint>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl PulseProfile {
    /// Every server, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }

    /// The certificate trusted on one server (`host:port`): its own entry in
    /// `trusted-certs`, else `server-cert`. `None`: the system decides.
    pub fn trusted_cert(&self, gateway: &str) -> Option<CertFingerprint> {
        trusted_in(&self.trusted_certs, self.server_cert, gateway)
    }
}

/// A Juniper SSL VPN server (Network Connect).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct JuniperProfile {
    /// Server address: `vpn.example.com`, `vpn.example.com:8443` or an `https://` URL, which
    /// may be the server's own sign-in URL (`https://vpn.example.com/staff`).
    pub server: String,
    /// More servers (same forms as `server`), tried in order when the ones before cannot be
    /// reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The realm to choose on the sign-in page. Unset: the page's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// The role to choose when the server offers several. Unset: asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Trust exactly this certificate (its SHA-256) on every server. Unset: the system
    /// decides (or `trusted-certs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<CertFingerprint>,
    /// Certificates trusted for single servers, by `host:port`: what "Always trust" saves.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_certs: BTreeMap<String, CertFingerprint>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl JuniperProfile {
    /// Every server, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }

    /// The certificate trusted on one server (`host:port`): its own entry in
    /// `trusted-certs`, else `server-cert`. `None`: the system decides.
    pub fn trusted_cert(&self, gateway: &str) -> Option<CertFingerprint> {
        trusted_in(&self.trusted_certs, self.server_cert, gateway)
    }
}

/// An Array Networks AG SSL VPN server (experimental).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ArrayProfile {
    /// Server address: `vpn.example.com`, `vpn.example.com:8443` or an `https://` URL.
    pub server: String,
    /// More servers (same forms as `server`), tried in order when the ones before cannot be
    /// reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The sign-in method (as the server names it). Unset: the server's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Trust exactly this certificate (its SHA-256) on every server. Unset: the system
    /// decides (or `trusted-certs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert: Option<CertFingerprint>,
    /// Certificates trusted for single servers, by `host:port`: what "Always trust" saves.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_certs: BTreeMap<String, CertFingerprint>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl ArrayProfile {
    /// Every server, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }

    /// The certificate trusted on one server (`host:port`): its own entry in
    /// `trusted-certs`, else `server-cert`. `None`: the system decides.
    pub fn trusted_cert(&self, gateway: &str) -> Option<CertFingerprint> {
        trusted_in(&self.trusted_certs, self.server_cert, gateway)
    }
}

fn trusted_in(
    certs: &BTreeMap<String, CertFingerprint>,
    fallback: Option<CertFingerprint>,
    gateway: &str,
) -> Option<CertFingerprint> {
    certs
        .get(gateway)
        .or_else(|| {
            certs
                .iter()
                .find(|(key, _)| key.trim().eq_ignore_ascii_case(gateway))
                .map(|(_, pin)| pin)
        })
        .copied()
        .or(fallback)
}

/// The `trusted-certs` key of a gateway address (any form [`normalize_server`] takes):
/// `host:port`, with the port always written (`vpn.example.com:443`, `[2001:db8::1]:443`).
pub fn gateway_key(server: &str) -> Result<String, ProfileError> {
    let base = normalize_server(server)?;
    let authority = base.trim_start_matches("https://");
    let has_port = match authority.rfind(']') {
        Some(end) => authority[end..].contains(':'),
        None => authority.contains(':'),
    };
    Ok(if has_port {
        authority.to_string()
    } else {
        format!("{authority}:443")
    })
}

/// The host name (or address, without brackets) of a server as profiles write it:
/// `https://host:port/path`, `host:port` or `host`.
pub fn host_of(server: &str) -> String {
    let rest = server.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority
            .rsplit_once(':')
            .filter(|(h, p)| !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()))
            .map_or(authority, |(h, _)| h),
    };
    host.to_ascii_lowercase()
}

/// `first` and then `more`, trimmed, without blanks or repeats.
fn gateway_list(first: &str, more: &[String]) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    for server in std::iter::once(first).chain(more.iter().map(String::as_str)) {
        let server = server.trim();
        if !server.is_empty() && !list.iter().any(|s| s.eq_ignore_ascii_case(server)) {
            list.push(server.to_string());
        }
    }
    list
}

/// A FortiGate dial-up IPsec tunnel (IKEv1 aggressive mode, pre-shared key, XAuth,
/// mode-config), as FortiClient configures it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FortinetIpsecProfile {
    /// The FortiGate's host name or IPv4 address (IKE uses UDP 500 and 4500).
    pub server: String,
    /// More gateways (host names or IPv4 addresses), tried in order when the ones before do
    /// not answer, like FortiClient's list of remote gateways.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// FortiClient's "Local ID" (the FortiGate's peer ID). Unset: our IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id_type: Option<LocalIdType>,
    /// Diffie-Hellman group for phase 1: 2, 5, 14 (default), 15, 16, 19 or 20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dh_group: Option<u16>,
    /// Phase-1 proposals such as `aes256-sha256` (default: FortiGate's dial-up set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ike_proposals: Option<Vec<String>>,
    /// Phase-2 proposals such as `aes256-sha256` or `aes256gcm16`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_proposals: Option<Vec<String>>,
    /// PFS group for phase 2; 0 turns PFS off. Default: the phase-1 group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pfs_group: Option<u16>,
    /// Phase-1 lifetime in seconds (default 86400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ike_lifetime: Option<u32>,
    /// Phase-2 lifetime in seconds (default 43200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_lifetime: Option<u32>,
    /// Also limit each phase-2 SA by traffic, in kilobytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_lifetime_kb: Option<u32>,
    /// XAuth username and password after phase 1 (default: on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xauth: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_config: Option<ModeConfigStyle>,
    /// The remote side of the phase-2 selector, `a.b.c.d/len` (default `0.0.0.0/0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_network: Option<String>,
    /// Dead-peer detection after this many idle seconds; 0 turns it off (default 20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd: Option<u32>,
    /// NAT keepalive interval in seconds; 0 turns it off (default 5, like FortiClient).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_keepalive: Option<u32>,
    /// 1 (default: aggressive mode with XAuth) or 2 (IKEv2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ike_version: Option<u8>,
    /// IKEv2: sign in with EAP (`mschapv2`) instead of the pre-shared key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap: Option<EapMethodName>,
    /// IKEv2: how the gateway proves itself, `psk` (default) or `certificate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_auth: Option<ServerAuthStyle>,
    /// IKEv2 with a certificate: a PEM file with a CA to trust besides the system's roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// The name the gateway's certificate must carry (default: the server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
    /// IKEv2: `udp` (default) or `tcp` (RFC 9329; FortiOS "transport tcp").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<IpsecTransport>,
    /// The gateway's TCP port for `transport = "tcp"` (default 443).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
    /// Shared connection settings (see [`crate::options`]).
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

impl FortinetIpsecProfile {
    /// Every gateway, in the order to try them.
    pub fn servers(&self) -> Vec<String> {
        gateway_list(&self.server, &self.backup_servers)
    }
}

/// EAP methods for IKEv2 sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EapMethodName {
    Mschapv2,
    /// EAP-TTLS with PAP inside.
    TtlsPap,
}

/// How an IKEv2 gateway authenticates itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServerAuthStyle {
    #[default]
    Psk,
    Certificate,
}

/// How IKE and ESP reach the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecTransport {
    #[default]
    Udp,
    Tcp,
}

/// How the local ID is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalIdType {
    #[default]
    Fqdn,
    UserFqdn,
    KeyId,
    Ipv4,
}

/// Whether the client asks for its settings (pull) or the gateway sends them (push).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModeConfigStyle {
    #[default]
    Pull,
    Push,
}

/// `a.b.c.d/len` as an IPv4 network.
pub fn parse_ipv4_network(text: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (addr, len) = text.trim().split_once('/')?;
    let addr: std::net::Ipv4Addr = addr.parse().ok()?;
    let len: u8 = len.parse().ok().filter(|l| *l <= 32)?;
    Some((addr, len))
}

/// Zscaler Internet Access in proxy mode: while connected, the user's own system proxy uses
/// the company's PAC file (see `docs/protocols/zscaler.md`). There is no tunnel, and private
/// company apps (ZPA) are not covered.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ZscalerProfile {
    /// The PAC file's `https://` address, from the company's IT team.
    pub pac_url: String,
    /// The Zscaler cloud's name (`zscaler.net`, ...), only shown next to the check link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<String>,
    /// The company's sign-in page, opened in the browser on connecting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_url: Option<String>,
    /// Shared connection settings (see [`crate::options`]); a proxy uses almost none.
    #[serde(default, skip_serializing_if = "ConnectionOptions::is_empty")]
    pub options: ConnectionOptions,
}

/// The whole `profiles.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    #[serde(default, rename = "profile")]
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

impl Profiles {
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        toml::from_str(text).map_err(|e| ProfileError(e.to_string()))
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }

    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.profiles.get(name)
    }
}

/// Turns `host`, `host:port` or `https://host[:port][/...]` into `https://host[:port]`.
/// Rejects other schemes, credentials in the URL and anything that is not a plain host.
pub fn normalize_server(input: &str) -> Result<String, ProfileError> {
    let trimmed = input.trim();
    let rest = match trimmed.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => rest,
        Some((scheme, _)) => {
            return Err(ProfileError(format!(
                "only https:// servers are supported, not {scheme}://"
            )));
        }
        None => trimmed,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(ProfileError("server must not contain a username".into()));
    }
    let (host, port) = split_host_port(authority)?;
    if !valid_host(host) {
        return Err(ProfileError(format!("'{host}' is not a valid host name")));
    }
    let host = if host.contains(':') {
        format!("[{host}]") // IPv6 literal
    } else {
        host.to_ascii_lowercase()
    };
    Ok(match port {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    })
}

fn split_host_port(authority: &str) -> Result<(&str, Option<u16>), ProfileError> {
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| ProfileError("unclosed '[' in server address".into()))?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None if after.is_empty() => None,
            None => return Err(ProfileError("bad server address".into())),
        };
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host, Some(parse_port(port)?))),
        None => Ok((authority, None)),
    }
}

fn parse_port(port: &str) -> Result<u16, ProfileError> {
    port.parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| ProfileError(format!("'{port}' is not a valid port")))
}

/// DNS names (letters, digits, `-`, `.`) or IP literals; at most 253 characters, no leading
/// `-` (so a host can never be mistaken for a command-line option).
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fortinet_profiles_list_their_gateways_in_order() {
        let text = r#"
[profile.office]
type = "fortinet-ssl"
server = "fw.example.net:10443"
backup-servers = ["fw-backup.example.net:10443", " ", "FW.example.net:10443"]

[profile.lab]
type = "fortinet-ipsec"
server = "198.51.100.7"
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::FortinetSsl(office)) = profiles.get("office") else {
            panic!("office");
        };
        assert_eq!(
            office.servers(),
            ["fw.example.net:10443", "fw-backup.example.net:10443"]
        );
        let Some(Profile::FortinetIpsec(lab)) = profiles.get("lab") else {
            panic!("lab");
        };
        assert_eq!(lab.servers(), ["198.51.100.7"]);
        assert!(lab.backup_servers.is_empty());
        // Written back the same way; no list when there are no backups.
        let again = Profiles::parse(&profiles.to_toml()).unwrap();
        assert_eq!(again, profiles);
        assert!(profiles.to_toml().contains("backup-servers = ["));
        assert_eq!(profiles.to_toml().matches("backup-servers").count(), 1);
    }

    #[test]
    fn parses_both_profile_types() {
        let text = r#"
[profile.work]
type = "global-protect"
portal = "vpn.example.com"
client-os = "windows"

[profile.office]
type = "fortinet-ssl"
server = "vpn.example.net:10443"
username = "user"
"#;
        let profiles = Profiles::parse(text).unwrap();
        assert_eq!(
            profiles.get("work"),
            Some(&Profile::GlobalProtect(GlobalProtectProfile {
                portal: "vpn.example.com".into(),
                client_os: Some(ClientOs::Windows),
                ..Default::default()
            }))
        );
        assert_eq!(
            profiles.get("office").map(Profile::kind),
            Some("Fortinet SSL VPN")
        );
        assert_eq!(Profiles::parse(&profiles.to_toml()).unwrap(), profiles);
    }

    #[test]
    fn parses_ipsec_profiles() {
        let text = r#"
[profile.ipsec]
type = "fortinet-ipsec"
server = "vpn.example.net"
username = "user"
local-id = "laptop"
local-id-type = "key-id"
dh-group = 5
esp-proposals = ["aes128-sha1"]
pfs-group = 0
mode-config = "push"
remote-network = "198.51.100.0/24"
nat-keepalive = 5
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::FortinetIpsec(p)) = profiles.get("ipsec") else {
            panic!("not an IPsec profile");
        };
        assert_eq!(p.local_id_type, Some(LocalIdType::KeyId));
        assert_eq!(p.dh_group, Some(5));
        assert_eq!(p.mode_config, Some(ModeConfigStyle::Push));
        assert_eq!(p.pfs_group, Some(0));
        assert_eq!(
            parse_ipv4_network(p.remote_network.as_deref().unwrap()),
            Some(("198.51.100.0".parse().unwrap(), 24))
        );
        assert_eq!(Profiles::parse(&profiles.to_toml()).unwrap(), profiles);
        assert_eq!(parse_ipv4_network("10.0.0.0/33"), None);
        assert_eq!(parse_ipv4_network("10.0.0.0"), None);
    }

    #[test]
    fn trusted_certificates_round_trip_and_apply_per_gateway() {
        let old: CertFingerprint = "11".repeat(32).parse().unwrap();
        let own: CertFingerprint = "22".repeat(32).parse().unwrap();
        let text = format!(
            r#"
[profile.office]
type = "fortinet-ssl"
server = "fw.example.net:10443"
backup-servers = ["fw-backup.example.net", "[2001:db8::1]"]
server-cert = "{old}"

[profile.office.trusted-certs]
"fw-backup.example.net:443" = "{own}"
"#
        );
        let profiles = Profiles::parse(&text).unwrap();
        let Some(Profile::FortinetSsl(office)) = profiles.get("office") else {
            panic!("office");
        };
        assert_eq!(office.server_cert, Some(old));
        assert_eq!(office.trusted_certs.len(), 1);
        let keys: Vec<String> = office
            .servers()
            .iter()
            .map(|s| gateway_key(s).unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "fw.example.net:10443",
                "fw-backup.example.net:443",
                "[2001:db8::1]:443"
            ]
        );
        // The gateway's own entry, else server-cert (which applies to every gateway).
        assert_eq!(office.trusted_cert("fw-backup.example.net:443"), Some(own));
        assert_eq!(office.trusted_cert("FW-Backup.example.net:443"), Some(own));
        assert_eq!(office.trusted_cert("fw.example.net:10443"), Some(old));
        assert_eq!(office.trusted_cert("[2001:db8::1]:443"), Some(old));
        let none = FortinetSslProfile::default();
        assert_eq!(none.trusted_cert("fw.example.net:10443"), None);

        // Written back the same way, and both fields survive.
        let toml = profiles.to_toml();
        assert!(toml.contains("server-cert = "), "{toml}");
        assert!(toml.contains("trusted-certs"), "{toml}");
        assert_eq!(Profiles::parse(&toml).unwrap(), profiles);
        // No table when nothing is trusted.
        let mut bare = office.clone();
        bare.trusted_certs.clear();
        let mut plain = Profiles::default();
        plain
            .profiles
            .insert("x".into(), Profile::FortinetSsl(bare));
        assert!(!plain.to_toml().contains("trusted-certs"));
        // A value that is no fingerprint is refused.
        let bad = text.replace(&own.to_string(), "sha256:00");
        assert!(Profiles::parse(&bad).is_err());
    }

    #[test]
    fn gateway_keys_always_name_the_port() {
        assert_eq!(
            gateway_key("https://VPN.example.com/remote/login").unwrap(),
            "vpn.example.com:443"
        );
        assert_eq!(
            gateway_key("vpn.example.com:8443/Staff").unwrap(),
            "vpn.example.com:8443"
        );
        assert_eq!(
            gateway_key("[2001:db8::7]:10443").unwrap(),
            "[2001:db8::7]:10443"
        );
        assert_eq!(gateway_key("198.51.100.4").unwrap(), "198.51.100.4:443");
        assert!(gateway_key("http://vpn.example.com").is_err());
    }

    #[test]
    fn anyconnect_profiles() {
        let text = r#"
[profile.lab]
type = "anyconnect"
server = "https://vpn.example.com/staff"
backup-servers = ["vpn2.example.com:8443"]
username = "a.user"
group = "Staff"
trusted-certs = { "vpn2.example.com:8443" = "sha256:3f9a5c2e71d04b8e6a1c9f37b2e05d48c6a91f0e3b7d25a8e4c1f69b0d73a25e" }
options = { save-password = true }
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::AnyConnect(lab)) = profiles.get("lab") else {
            panic!("expected an AnyConnect profile");
        };
        assert_eq!(
            lab.servers(),
            ["https://vpn.example.com/staff", "vpn2.example.com:8443"]
        );
        assert_eq!(lab.group.as_deref(), Some("Staff"));
        assert!(lab.trusted_cert("vpn2.example.com:8443").is_some());
        assert!(lab.trusted_cert("vpn.example.com:443").is_none());
        assert_eq!(profiles.get("lab").unwrap().kind(), "Cisco AnyConnect");
        let again = Profiles::parse(&profiles.to_toml()).unwrap();
        assert_eq!(again, profiles);
    }

    #[test]
    fn zscaler_profiles() {
        let text = r#"
[profile.web]
type = "zscaler"
pac-url = "https://pac.example.net/org/proxy.pac"
cloud = "cloud.example.net"
sign-in-url = "https://login.example.com/start"

[profile.bare]
type = "zscaler"
pac-url = "https://pac.example.net/proxy.pac"
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::Zscaler(web)) = profiles.get("web") else {
            panic!("expected a Zscaler profile");
        };
        assert_eq!(web.pac_url, "https://pac.example.net/org/proxy.pac");
        assert_eq!(web.cloud.as_deref(), Some("cloud.example.net"));
        assert_eq!(
            web.sign_in_url.as_deref(),
            Some("https://login.example.com/start")
        );
        assert!(web.options.is_empty());
        let mut web = profiles.get("web").unwrap().clone();
        assert_eq!(web.kind(), "Zscaler Internet Access");
        assert_eq!(web.username(), None);
        web.set_username("ignored".into());
        assert_eq!(web.username(), None);
        // Written back the same way; nothing optional is written when unset.
        let toml = profiles.to_toml();
        assert_eq!(Profiles::parse(&toml).unwrap(), profiles);
        assert_eq!(toml.matches("cloud =").count(), 1, "{toml}");
        assert_eq!(toml.matches("sign-in-url =").count(), 1, "{toml}");
        // The PAC address is required; unknown fields are refused.
        assert!(Profiles::parse("[profile.x]\ntype = \"zscaler\"\n").is_err());
        let typo =
            "[profile.x]\ntype = \"zscaler\"\npac-url = \"https://pac.example.net\"\npac = 1\n";
        assert!(Profiles::parse(typo).is_err());
    }

    #[test]
    fn f5_profiles() {
        let text = r#"
[profile.branch]
type = "f5"
server = "vpn.example.com"
backup-servers = ["vpn2.example.com:8443"]
username = "a.user"
domain = "Staff"
resource = "/Common/staff_vpn"
trusted-certs = { "vpn2.example.com:8443" = "sha256:3f9a5c2e71d04b8e6a1c9f37b2e05d48c6a91f0e3b7d25a8e4c1f69b0d73a25e" }
options = { save-password = true }
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::F5(branch)) = profiles.get("branch") else {
            panic!("expected an F5 profile");
        };
        assert_eq!(
            branch.servers(),
            ["vpn.example.com", "vpn2.example.com:8443"]
        );
        assert_eq!(branch.domain.as_deref(), Some("Staff"));
        assert_eq!(branch.resource.as_deref(), Some("/Common/staff_vpn"));
        assert!(branch.trusted_cert("vpn2.example.com:8443").is_some());
        assert!(branch.trusted_cert("vpn.example.com:443").is_none());
        assert_eq!(profiles.get("branch").unwrap().kind(), "F5 BIG-IP");
        let again = Profiles::parse(&profiles.to_toml()).unwrap();
        assert_eq!(again, profiles);
        assert!(
            Profiles::parse("[profile.x]\ntype = \"f5\"\nserver = \"a\"\ngroup = \"b\"\n").is_err()
        );
    }

    #[test]
    fn pulse_profiles() {
        let text = r#"
[profile.office]
type = "pulse"
server = "https://vpn.example.com/staff"
backup-servers = ["vpn2.example.com:8443"]
username = "a.user"
realm = "Staff"
role = "Engineers"
trusted-certs = { "vpn2.example.com:8443" = "sha256:3f9a5c2e71d04b8e6a1c9f37b2e05d48c6a91f0e3b7d25a8e4c1f69b0d73a25e" }
options = { save-password = true }
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::Pulse(office)) = profiles.get("office") else {
            panic!("expected a Pulse profile");
        };
        assert_eq!(
            office.servers(),
            ["https://vpn.example.com/staff", "vpn2.example.com:8443"]
        );
        assert_eq!(office.realm.as_deref(), Some("Staff"));
        assert_eq!(office.role.as_deref(), Some("Engineers"));
        assert!(office.trusted_cert("vpn2.example.com:8443").is_some());
        assert!(office.trusted_cert("vpn.example.com:443").is_none());
        assert_eq!(
            profiles.get("office").unwrap().kind(),
            "Pulse Connect Secure"
        );
        assert_eq!(profiles.get("office").unwrap().username(), Some("a.user"));
        let again = Profiles::parse(&profiles.to_toml()).unwrap();
        assert_eq!(again, profiles);
        assert!(
            Profiles::parse(
                "[profile.x]\ntype = \"pulse\"\nserver = \"a.example.com\"\nrealms = 1\n"
            )
            .is_err()
        );
    }

    #[test]
    fn juniper_profiles() {
        let text = r#"
[profile.campus]
type = "juniper"
server = "https://vpn.example.com/staff"
backup-servers = ["vpn2.example.com:8443"]
username = "a.user"
realm = "Staff"
role = "Engineers"
trusted-certs = { "vpn2.example.com:8443" = "sha256:3f9a5c2e71d04b8e6a1c9f37b2e05d48c6a91f0e3b7d25a8e4c1f69b0d73a25e" }
options = { save-password = true }
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::Juniper(campus)) = profiles.get("campus") else {
            panic!("expected a Juniper profile");
        };
        assert_eq!(
            campus.servers(),
            ["https://vpn.example.com/staff", "vpn2.example.com:8443"]
        );
        assert_eq!(campus.realm.as_deref(), Some("Staff"));
        assert_eq!(campus.role.as_deref(), Some("Engineers"));
        assert!(campus.trusted_cert("vpn2.example.com:8443").is_some());
        assert!(campus.trusted_cert("vpn.example.com:443").is_none());
        assert_eq!(
            profiles.get("campus").unwrap().kind(),
            "Juniper Network Connect"
        );
        let again = Profiles::parse(&profiles.to_toml()).unwrap();
        assert_eq!(again, profiles);
        assert!(
            Profiles::parse("[profile.x]\ntype = \"juniper\"\nserver = \"a\"\nrealms = 1\n")
                .is_err()
        );
    }

    #[test]
    fn array_profiles() {
        let text = r#"
[profile.branch]
type = "array"
server = "vpn.example.com:8443"
backup-servers = ["vpn2.example.com"]
username = "a.user"
method = "LocalDB"
"#;
        let profiles = Profiles::parse(text).unwrap();
        let Some(Profile::Array(branch)) = profiles.get("branch") else {
            panic!("expected an Array profile");
        };
        assert_eq!(
            branch.servers(),
            ["vpn.example.com:8443", "vpn2.example.com"]
        );
        assert_eq!(branch.method.as_deref(), Some("LocalDB"));
        assert_eq!(profiles.get("branch").unwrap().kind(), "Array Networks");
        let again = Profiles::parse(&profiles.to_toml()).unwrap();
        assert_eq!(again, profiles);
    }

    #[test]
    fn hosts_of_servers() {
        assert_eq!(
            host_of("https://VPN.example.test:10443/remote"),
            "vpn.example.test"
        );
        assert_eq!(host_of("vpn.example.test"), "vpn.example.test");
        assert_eq!(host_of("vpn.example.test:443"), "vpn.example.test");
        assert_eq!(host_of("https://[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_of("2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn shared_options_round_trip_in_their_own_table() {
        let text = r#"
[profile.office]
type = "fortinet-ssl"
server = "vpn.example.net:10443"

[profile.office.options]
save-password = true
udp = false
reconnect-for = 900
proxy = "manual"
proxy-url = "http://proxy.example.com:8080"
routes = ["10.0.0.0/8"]
server-ip = "192.0.2.10"

[profile.office.options.otp]
kind = "hotp"
counter = 7

[profile.work]
type = "global-protect"
portal = "vpn.example.com"
"#;
        let profiles = Profiles::parse(text).unwrap();
        let office = profiles.get("office").unwrap().options();
        assert!(office.save_password);
        assert_eq!(office.udp, Some(false));
        assert_eq!(office.proxy, Some(crate::options::ProxyMode::Manual));
        assert_eq!(office.server_ip, Some("192.0.2.10".parse().unwrap()));
        let otp = office.otp.as_ref().unwrap();
        assert_eq!(
            (otp.kind, otp.digits, otp.period, otp.counter),
            (crate::options::OtpKind::Hotp, 6, 30, 7)
        );
        assert!(profiles.get("work").unwrap().options().is_empty());
        let toml = profiles.to_toml();
        assert_eq!(toml.matches("options").count(), 2, "{toml}");
        assert_eq!(Profiles::parse(&toml).unwrap(), profiles);
        // Unknown options are refused, like unknown profile fields.
        assert!(Profiles::parse(&text.replace("udp = false", "upd = false")).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text =
            "[profile.x]\ntype = \"global-protect\"\nportal = \"a.example.com\"\npasword = \"x\"\n";
        assert!(Profiles::parse(text).is_err());
    }

    #[test]
    fn servers_are_normalized() {
        assert_eq!(
            normalize_server("vpn.example.com").unwrap(),
            "https://vpn.example.com"
        );
        assert_eq!(
            normalize_server("https://vpn.example.com:8443/global-protect/").unwrap(),
            "https://vpn.example.com:8443"
        );
        assert_eq!(
            normalize_server("[2001:db8::1]:443").unwrap(),
            "https://[2001:db8::1]:443"
        );
        assert_eq!(
            normalize_server("VPN.Example.COM").unwrap(),
            "https://vpn.example.com"
        );
        for bad in [
            "http://vpn.example.com",
            "user@vpn.example.com",
            "-oProxyCommand",
            "vpn.example.com:0",
            "vpn.example.com:99999",
            "bad host.example.com",
            "",
        ] {
            assert!(normalize_server(bad).is_err(), "{bad}");
        }
    }
}
