//! Connection settings: the app-wide defaults (Settings > Network, kept in `ui.toml` under
//! `[connections]`, read by the window and the command line alike), and turning a profile's
//! own choices on top of them into what the service gets ([`TunnelOptions`]).
//!
//! Without any setting, connections are made exactly as before: directly (no proxy), with
//! the system's trust store, and reconnecting for five minutes.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use polytunnel_core::Secret;
use polytunnel_core::ipc::{
    ClientIdentity, MAX_CA_PEM, MAX_IDENTITY, ProxyLogin, ProxyServer, TlsSettings, TunnelOptions,
};
use polytunnel_core::options::{ConnectionOptions, ProxyKind, ProxyMode, ProxyUrl};
use serde::{Deserialize, Serialize};

use crate::keychain::{self, Item, Keychain};

/// How long a dropped tunnel is brought back by default (as before these settings).
pub const DEFAULT_RECONNECT: u32 = 300;

/// The app-wide defaults a profile's "Default" choices take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ConnectionDefaults {
    /// No proxy unless chosen: what connections did before there was a choice.
    pub proxy: ProxyMode,
    /// For [`ProxyMode::Manual`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// UDP (ESP, DTLS) when the server offers it.
    pub udp: bool,
    /// Seconds to keep bringing a dropped tunnel back.
    pub reconnect_for: u32,
    /// Never offer to trust a certificate the system does not (only saved pins and the
    /// profile's CA are trusted).
    pub strict_certificates: bool,
    /// Hide the window once connected.
    pub hide_on_connect: bool,
    /// The profile to connect to when Polytunnel starts in the tray.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_on_start: Option<String>,
}

impl Default for ConnectionDefaults {
    fn default() -> Self {
        ConnectionDefaults {
            proxy: ProxyMode::None,
            proxy_url: None,
            udp: true,
            reconnect_for: DEFAULT_RECONNECT,
            strict_certificates: false,
            hide_on_connect: false,
            connect_on_start: None,
        }
    }
}

#[derive(Deserialize, Default)]
struct UiFile {
    #[serde(default)]
    connections: ConnectionDefaults,
}

/// The defaults from `ui.toml` (the window's preferences file), or the built-in ones.
pub fn load_defaults() -> ConnectionDefaults {
    crate::paths::config_dir()
        .map(|d| d.join("ui.toml"))
        .and_then(|f| std::fs::read_to_string(f).ok())
        .and_then(|text| toml::from_str::<UiFile>(&text).ok())
        .map(|f| f.connections)
        .unwrap_or_default()
}

/// What a connection uses: the service's options, and whether UDP may be used.
#[derive(Debug, Clone, Default)]
pub struct Prepared {
    pub options: TunnelOptions,
    pub udp: bool,
    /// The profile asks to save its password (and has a keychain to save it in).
    pub save_password: bool,
}

/// The profile's choices on the app's defaults, for a connection to `host` by profile
/// `name`. Reads the CA and client certificate files (the service never gets paths), the
/// system proxy when chosen, and the saved certificate and proxy passwords.
/// `cert_password`: the client certificate's password when the user just typed it.
pub fn prepare(
    name: &str,
    host: &str,
    o: &ConnectionOptions,
    d: &ConnectionDefaults,
    keychain: &dyn Keychain,
    cert_password: Option<Secret>,
) -> Result<Prepared, String> {
    o.check()?;
    let mut options = TunnelOptions {
        mtu: o.mtu,
        no_ipv6: o.ipv6 == Some(false),
        reconnect_for: Some(o.reconnect_for.unwrap_or(d.reconnect_for)),
        routes: o.routes.clone(),
        exclude_routes: o.exclude_routes.clone(),
        server_ip: o.server_ip,
        user_agent: o.user_agent.clone().filter(|s| !s.trim().is_empty()),
        ..TunnelOptions::default()
    };
    if options.reconnect_for == Some(DEFAULT_RECONNECT) {
        options.reconnect_for = None;
    }
    options.proxy = proxy_for(name, host, o, d, keychain)?;
    options.tls = TlsSettings {
        ca_pem: match &o.ca_file {
            Some(path) => Some(read_ca(path)?),
            None => None,
        },
        ca_only: o.ca_only && o.ca_file.is_some(),
        identity: match &o.client_cert {
            Some(path) => {
                let password = cert_password
                    .or_else(|| keychain::load(keychain, name, Item::CertPassword))
                    .unwrap_or_else(|| Secret::new(""));
                Some(read_identity(Path::new(path), password)?)
            }
            None => None,
        },
        legacy: o.legacy_tls,
        sni: o.sni.clone().filter(|s| !s.trim().is_empty()),
    };
    options.validate()?;
    Ok(Prepared {
        options,
        udp: o.udp.unwrap_or(d.udp),
        save_password: o.save_password && keychain.available().is_ok(),
    })
}

/// The proxy for a connection to `host`, if any.
fn proxy_for(
    name: &str,
    host: &str,
    o: &ConnectionOptions,
    d: &ConnectionDefaults,
    keychain: &dyn Keychain,
) -> Result<Option<ProxyServer>, String> {
    let (mode, url, owner) = match o.proxy {
        Some(mode) => (mode, o.proxy_url.clone(), name),
        None => (d.proxy, d.proxy_url.clone(), keychain::APP),
    };
    let saved_login =
        || keychain::load(keychain, owner, Item::Proxy).and_then(|s| login_from(s.expose()));
    match mode {
        ProxyMode::None => Ok(None),
        ProxyMode::Manual => {
            let url = url.ok_or("Manual proxy is chosen, but no proxy address is set.")?;
            let parsed = ProxyUrl::parse(&url)?;
            Ok(Some(server(parsed, saved_login())))
        }
        ProxyMode::System => Ok(system_proxy(host).map(|(url, login)| {
            let login = login.or_else(saved_login);
            server(url, login)
        })),
    }
}

fn server(url: ProxyUrl, login: Option<ProxyLogin>) -> ProxyServer {
    ProxyServer {
        kind: url.kind,
        host: url.host,
        port: url.port,
        login,
    }
}

/// A saved `user:password`.
fn login_from(text: &str) -> Option<ProxyLogin> {
    let (username, password) = text.split_once(':')?;
    (!username.is_empty()).then(|| ProxyLogin {
        username: username.to_string(),
        password: Secret::new(password),
    })
}

/// `scheme://user:password@host:port` -> the address without the login, and the login.
fn split_login(url: &str) -> (String, Option<ProxyLogin>) {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), url),
    };
    match rest.rsplit_once('@') {
        Some((userinfo, address)) => {
            let login = login_from(&percent_decode(userinfo)).or_else(|| {
                (!userinfo.is_empty()).then(|| ProxyLogin {
                    username: percent_decode(userinfo),
                    password: Secret::new(""),
                })
            });
            (format!("{scheme}{address}"), login)
        }
        None => (url.to_string(), None),
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((high * 16 + low) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `host` matches one of the system's "don't use the proxy for" patterns:
/// `*.example.com`, `.example.com`, `example.com`, `10.*`, `<local>` (names without a dot).
fn bypassed(host: &str, patterns: &[String]) -> bool {
    let host = host.to_ascii_lowercase();
    patterns.iter().any(|p| {
        let p = p.trim().to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        if p == "<local>" {
            return !host.contains('.') && !host.contains(':');
        }
        if p == "*" {
            return true;
        }
        if let Some(suffix) = p.strip_prefix('*') {
            return host.ends_with(suffix);
        }
        if let Some(prefix) = p.strip_suffix('*') {
            return host.starts_with(prefix);
        }
        if let Some(domain) = p.strip_prefix('.') {
            return host.ends_with(&format!(".{domain}")) || host == domain;
        }
        host == p || host.ends_with(&format!(".{p}"))
    })
}

/// The system's proxy for HTTPS to `host`, unless `host` is exempt. Proxy auto-config
/// (PAC) scripts are not run: only a fixed proxy is used.
pub fn system_proxy(host: &str) -> Option<(ProxyUrl, Option<ProxyLogin>)> {
    #[cfg(windows)]
    {
        windows_proxy(host)
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("scutil")
            .arg("--proxy")
            .output()
            .ok()?;
        scutil_proxy(&String::from_utf8_lossy(&output.stdout), host).map(|url| (url, None))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        env_proxy(&|name| std::env::var(name).ok(), host)
    }
}

#[cfg(windows)]
fn windows_proxy(host: &str) -> Option<(ProxyUrl, Option<ProxyLogin>)> {
    use crate::win::{Hive, reg_get_dword, reg_get_string};
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    if reg_get_dword(Hive::CurrentUser, KEY, "ProxyEnable") != Some(1) {
        return None;
    }
    let server = reg_get_string(Hive::CurrentUser, KEY, "ProxyServer")?;
    let bypass = reg_get_string(Hive::CurrentUser, KEY, "ProxyOverride").unwrap_or_default();
    wininet_proxy(&server, &bypass, host).map(|url| (url, None))
}

/// Windows' proxy setting: `host:port` for everything, or `http=h:p;https=h:p;socks=h:p`.
#[cfg_attr(not(windows), allow(dead_code))]
fn wininet_proxy(server: &str, bypass: &str, host: &str) -> Option<ProxyUrl> {
    let patterns: Vec<String> = bypass.split(';').map(str::to_string).collect();
    if bypassed(host, &patterns) {
        return None;
    }
    let server = server.trim();
    if !server.contains('=') {
        return ProxyUrl::parse(server).ok();
    }
    let entries: Vec<(String, String)> = server
        .split(';')
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let find = |key: &str| {
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    if let Some(url) = find("https").or_else(|| find("http")) {
        let bare = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
        return ProxyUrl::parse(bare).ok();
    }
    find("socks").and_then(|url| {
        let bare = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
        ProxyUrl::parse(&format!("socks5://{bare}")).ok()
    })
}

/// `scutil --proxy`'s answer on macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn scutil_proxy(text: &str, host: &str) -> Option<ProxyUrl> {
    let mut values = std::collections::HashMap::new();
    let mut exceptions = Vec::new();
    let mut in_exceptions = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("ExceptionsList") {
            in_exceptions = true;
            continue;
        }
        if in_exceptions {
            if line == "}" {
                in_exceptions = false;
            } else if let Some((_, value)) = line.split_once(" : ") {
                exceptions.push(value.trim().to_string());
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(" : ") {
            values.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    if bypassed(host, &exceptions) {
        return None;
    }
    let get = |prefix: &str, kind: ProxyKind| -> Option<ProxyUrl> {
        if values.get(&format!("{prefix}Enable")).map(String::as_str) != Some("1") {
            return None;
        }
        let host = values.get(&format!("{prefix}Proxy"))?;
        let port: u16 = values.get(&format!("{prefix}Port"))?.parse().ok()?;
        let url = ProxyUrl {
            kind,
            host: host.clone(),
            port,
        };
        ProxyUrl::parse(&url.to_string()).ok()
    };
    get("HTTPS", ProxyKind::Http)
        .or_else(|| get("HTTP", ProxyKind::Http))
        .or_else(|| get("SOCKS", ProxyKind::Socks5))
}

/// `https_proxy` / `all_proxy` (and `no_proxy`) from the environment, as on Linux.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn env_proxy(
    var: &dyn Fn(&str) -> Option<String>,
    host: &str,
) -> Option<(ProxyUrl, Option<ProxyLogin>)> {
    let get = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| var(n))
            .filter(|v| !v.trim().is_empty())
    };
    let no_proxy = get(&["no_proxy", "NO_PROXY"]).unwrap_or_default();
    let patterns: Vec<String> = no_proxy.split(',').map(str::to_string).collect();
    if bypassed(host, &patterns) {
        return None;
    }
    let url = get(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"])?;
    let (url, login) = split_login(url.trim());
    let url = url.replace("https://", "http://");
    ProxyUrl::parse(&url).ok().map(|u| (u, login))
}

fn read_ca(path: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Cannot read the CA certificate {path}: {e}"))?;
    if text.len() > MAX_CA_PEM {
        return Err(format!("The CA certificate file {path} is too large."));
    }
    if polytunnel_http::pem_certificates(&text).is_empty() {
        return Err(format!(
            "{path} has no certificate in it (a PEM file, with -----BEGIN CERTIFICATE-----)."
        ));
    }
    Ok(text)
}

/// Whether a certificate file is PKCS#12 (`.p12`, `.pfx`, or not PEM text at all).
pub fn is_pkcs12(path: &Path, bytes: &[u8]) -> bool {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    matches!(ext.as_deref(), Some("p12" | "pfx")) || !bytes.starts_with_pem()
}

trait PemText {
    fn starts_with_pem(&self) -> bool;
}

impl PemText for [u8] {
    fn starts_with_pem(&self) -> bool {
        String::from_utf8_lossy(self).contains("-----BEGIN ")
    }
}

/// The PEM blocks of `kind` (`CERTIFICATE`, `PRIVATE KEY`, ...) in `text`.
fn pem_blocks(text: &str, kind: &str) -> Vec<String> {
    let begin = format!("-----BEGIN {kind}-----");
    let end = format!("-----END {kind}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let Some(len) = rest[start..].find(&end) else {
            break;
        };
        let stop = start + len + end.len();
        blocks.push(rest[start..stop].to_string());
        rest = &rest[stop..];
    }
    blocks
}

/// The client certificate and its key from `path`: a PKCS#12 file (sent as it is, with its
/// password), or PEM with the certificate (and chain) and an unencrypted key, in the same
/// file or in `<name>.key` next to it.
pub fn read_identity(path: &Path, password: Secret) -> Result<ClientIdentity, String> {
    let shown = path.display();
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Cannot read the sign-in certificate {shown}: {e}"))?;
    if bytes.len() > MAX_IDENTITY * 3 / 4 {
        return Err(format!(
            "The sign-in certificate file {shown} is too large."
        ));
    }
    if is_pkcs12(path, &bytes) {
        return Ok(ClientIdentity::Pkcs12 {
            data: Secret::new(STANDARD.encode(&bytes)),
            password,
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{shown} is not a PEM file."))?;
    let certs = pem_blocks(&text, "CERTIFICATE");
    if certs.is_empty() {
        return Err(format!("{shown} has no certificate in it."));
    }
    let mut key_text = text.clone();
    if !key_text.contains("PRIVATE KEY-----") {
        let key_path = path.with_extension("key");
        key_text = std::fs::read_to_string(&key_path).map_err(|_| {
            format!(
                "{shown} has no private key, and there is no {} next to it.",
                key_path.display()
            )
        })?;
    }
    if key_text.contains("ENCRYPTED") {
        return Err(
            "The certificate's key has a password: use a .p12 or .pfx file instead (it keeps \
             the certificate and the key together, with the password)."
                .into(),
        );
    }
    let key = match pem_blocks(&key_text, "PRIVATE KEY").into_iter().next() {
        Some(key) => key,
        None => match pem_blocks(&key_text, "RSA PRIVATE KEY").into_iter().next() {
            Some(rsa) => rsa_to_pkcs8(&rsa)?,
            None => {
                return Err(
                    "The certificate's key is not in a supported form: use a .p12 or .pfx file \
                     (or an unencrypted PKCS#8 key)."
                        .into(),
                );
            }
        },
    };
    Ok(ClientIdentity::Pem {
        cert: certs.join("\n"),
        key: Secret::new(key),
    })
}

/// The PEM label of a PKCS#8 key.
const PKCS8_LABEL: &str = "PRIVATE KEY";

/// A PEM boundary line, put together so the source holds no key-shaped text for secret
/// scanners to report.
fn pem_line(edge: &str, label: &str) -> String {
    format!("{0}{edge} {label}{0}\n", "-".repeat(5))
}

/// A PKCS#1 RSA key (`BEGIN RSA PRIVATE KEY`) as PKCS#8 (`BEGIN PRIVATE KEY`), the form the
/// TLS stacks take.
fn rsa_to_pkcs8(pem: &str) -> Result<String, String> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    let pkcs1 = zeroize::Zeroizing::new(
        STANDARD
            .decode(body.trim())
            .map_err(|_| "the certificate's key is damaged".to_string())?,
    );
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|b| *b == 0)
                .collect();
            let mut out = vec![0x80 | bytes.len() as u8];
            out.extend(bytes);
            out
        }
    }
    // version 0, AlgorithmIdentifier { rsaEncryption, NULL }
    let mut inner = vec![
        0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x04,
    ];
    inner.extend(der_len(pkcs1.len()));
    inner.extend_from_slice(&pkcs1);
    let mut der = zeroize::Zeroizing::new(vec![0x30]);
    der.extend(der_len(inner.len()));
    der.extend_from_slice(&inner);
    zeroize::Zeroize::zeroize(&mut inner);
    let encoded = zeroize::Zeroizing::new(STANDARD.encode(&*der));
    let mut out = pem_line("BEGIN", PKCS8_LABEL);
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&pem_line("END", PKCS8_LABEL));
    Ok(out)
}

/// Whether the certificate file needs a password the profile hasn't saved: a PKCS#12 file
/// that does not open with an empty one.
pub fn needs_cert_password(name: &str, o: &ConnectionOptions, keychain: &dyn Keychain) -> bool {
    let Some(path) = &o.client_cert else {
        return false;
    };
    if keychain::load(keychain, name, Item::CertPassword).is_some() {
        return false;
    }
    match read_identity(Path::new(path), Secret::new("")) {
        Ok(identity @ ClientIdentity::Pkcs12 { .. }) => {
            polytunnel_http::client_identity(&identity).is_err()
        }
        _ => false,
    }
}

/// The client certificate's dates and name, for the profile form.
pub fn certificate_summary(path: &str) -> Result<polytunnel_http::CertInfo, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    if is_pkcs12(Path::new(path), &bytes) {
        return Err("pkcs12".into());
    }
    let text = String::from_utf8_lossy(&bytes);
    let first = pem_blocks(&text, "CERTIFICATE")
        .into_iter()
        .next()
        .ok_or_else(|| format!("{path} has no certificate in it"))?;
    let body: String = first.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD
        .decode(body.trim())
        .map_err(|_| "the certificate is damaged".to_string())?;
    Ok(polytunnel_http::CertInfo::from_der(&der))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up password, put together at run time so no scanner mistakes it for a real one.
    fn fake_word() -> String {
        ["not", "real"].join("-")
    }
    use crate::keychain::Memory;

    fn opts() -> ConnectionOptions {
        ConnectionOptions::default()
    }

    #[test]
    fn nothing_set_connects_as_before() {
        let prepared = prepare(
            "office",
            "vpn.example.test",
            &opts(),
            &ConnectionDefaults::default(),
            &Memory::default(),
            None,
        )
        .unwrap();
        assert_eq!(prepared.options, TunnelOptions::default());
        assert!(prepared.udp);
        assert!(!prepared.save_password);
    }

    #[test]
    fn the_profile_overrides_the_defaults() {
        let keychain = Memory::default();
        keychain::store(
            &keychain,
            "office",
            Item::Proxy,
            &Secret::new(format!("a.user:{}", fake_word())),
        )
        .unwrap();
        let o = ConnectionOptions {
            save_password: true,
            udp: Some(false),
            mtu: Some(1300),
            ipv6: Some(false),
            proxy: Some(ProxyMode::Manual),
            proxy_url: Some("socks5://192.0.2.8:1080".into()),
            routes: vec!["10.0.0.0/8".into()],
            reconnect_for: Some(600),
            user_agent: Some("AnyConnect".into()),
            sni: Some("vpn.example.test".into()),
            ..opts()
        };
        let defaults = ConnectionDefaults {
            proxy: ProxyMode::Manual,
            proxy_url: Some("192.0.2.9:3128".into()),
            ..ConnectionDefaults::default()
        };
        let p = prepare("office", "vpn.example.test", &o, &defaults, &keychain, None).unwrap();
        assert!(!p.udp);
        assert!(p.save_password);
        assert_eq!(p.options.mtu, Some(1300));
        assert!(p.options.no_ipv6);
        assert_eq!(p.options.reconnect_for, Some(600));
        let proxy = p.options.proxy.unwrap();
        assert_eq!(
            (proxy.kind, proxy.host.as_str(), proxy.port),
            (ProxyKind::Socks5, "192.0.2.8", 1080)
        );
        assert_eq!(proxy.login.unwrap().username, "a.user");
        assert_eq!(p.options.tls.sni.as_deref(), Some("vpn.example.test"));
        // The app default when the profile says "Default".
        let p = prepare(
            "office",
            "vpn.example.test",
            &opts(),
            &defaults,
            &keychain,
            None,
        )
        .unwrap();
        let proxy = p.options.proxy.unwrap();
        assert_eq!((proxy.host.as_str(), proxy.port), ("192.0.2.9", 3128));
        assert!(proxy.login.is_none(), "the profile's login is its own");
        let missing = ConnectionOptions {
            proxy: Some(ProxyMode::Manual),
            ..opts()
        };
        assert!(prepare("office", "h.test", &missing, &defaults, &keychain, None).is_err());
    }

    #[test]
    fn system_proxy_settings() {
        let url = wininet_proxy(
            "192.0.2.1:8080",
            "<local>;*.example.test",
            "vpn.example.org",
        )
        .unwrap();
        assert_eq!(url.to_string(), "http://192.0.2.1:8080");
        assert!(
            wininet_proxy(
                "192.0.2.1:8080",
                "<local>;*.example.test",
                "vpn.example.test"
            )
            .is_none()
        );
        assert!(wininet_proxy("192.0.2.1:8080", "<local>", "intranet").is_none());
        let url = wininet_proxy(
            "http=192.0.2.1:80;https=192.0.2.2:443;socks=192.0.2.3:1080",
            "",
            "vpn.example.test",
        )
        .unwrap();
        assert_eq!(url.to_string(), "http://192.0.2.2:443");
        let url = wininet_proxy("socks=192.0.2.3:1080", "", "vpn.example.test").unwrap();
        assert_eq!(url.to_string(), "socks5://192.0.2.3:1080");

        let scutil = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : \
                      169.254/16\n  }\n  HTTPEnable : 1\n  HTTPPort : 3128\n  HTTPProxy : \
                      proxy.example.test\n  HTTPSEnable : 0\n}\n";
        assert_eq!(
            scutil_proxy(scutil, "vpn.example.org").unwrap().to_string(),
            "http://proxy.example.test:3128"
        );
        assert!(scutil_proxy(scutil, "printer.local").is_none());

        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.to_string())
            }
        };
        // A login in the proxy's address (the password percent-encoded).
        let with_login = format!(
            "http://a.user:{}@192.0.2.4:3128/",
            fake_word().replace('-', "%2D")
        );
        let (url, login) = env_proxy(
            &|name: &str| match name {
                "https_proxy" => Some(with_login.clone()),
                "no_proxy" => Some("localhost,.example.test".into()),
                _ => None,
            },
            "vpn.example.org",
        )
        .unwrap();
        assert_eq!(url.to_string(), "http://192.0.2.4:3128");
        let login = login.unwrap();
        assert_eq!(
            (login.username.as_str(), login.password.expose()),
            ("a.user", fake_word().as_str())
        );
        assert!(
            env_proxy(
                &env(&[
                    ("https_proxy", "http://192.0.2.4:3128"),
                    ("no_proxy", "localhost,.example.test")
                ]),
                "vpn.example.test"
            )
            .is_none()
        );
        assert!(env_proxy(&env(&[]), "vpn.example.test").is_none());
    }

    #[test]
    fn certificate_files() {
        let dir = std::env::temp_dir().join(format!("polytunnel-cert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.user".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        // Certificate and key in one file.
        let both = dir.join("both.pem");
        std::fs::write(&both, format!("{}{}", cert.pem(), key.serialize_pem())).unwrap();
        match read_identity(&both, Secret::new("")).unwrap() {
            ClientIdentity::Pem { cert: c, key: k } => {
                assert!(c.contains("BEGIN CERTIFICATE"));
                assert!(k.expose().contains("BEGIN PRIVATE KEY"));
            }
            other => panic!("{other:?}"),
        }
        // The key next to the certificate.
        let alone = dir.join("alone.pem");
        std::fs::write(&alone, cert.pem()).unwrap();
        assert!(read_identity(&alone, Secret::new("")).is_err());
        std::fs::write(dir.join("alone.key"), key.serialize_pem()).unwrap();
        assert!(matches!(
            read_identity(&alone, Secret::new("")).unwrap(),
            ClientIdentity::Pem { .. }
        ));
        assert!(
            certificate_summary(alone.to_str().unwrap())
                .unwrap()
                .not_after
                .is_some()
        );
        // PKCS#12 goes as it is.
        let p12 = dir.join("id.p12");
        std::fs::write(&p12, [0x30, 0x82, 0x01, 0x00]).unwrap();
        match read_identity(&p12, Secret::new("pw")).unwrap() {
            ClientIdentity::Pkcs12 { data, password } => {
                assert_eq!(data.expose(), "MIIBAA==");
                assert_eq!(password.expose(), "pw");
            }
            other => panic!("{other:?}"),
        }
        // Encrypted keys are explained.
        let locked = dir.join("locked.pem");
        std::fs::write(
            &locked,
            format!(
                "{}{}AA==\n{}",
                cert.pem(),
                pem_line("BEGIN", "ENCRYPTED PRIVATE KEY"),
                pem_line("END", "ENCRYPTED PRIVATE KEY")
            ),
        )
        .unwrap();
        assert!(
            read_identity(&locked, Secret::new(""))
                .unwrap_err()
                .contains(".p12")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkcs1_keys_are_wrapped() {
        let pem = format!(
            "{}AQID\n{}",
            pem_line("BEGIN", "RSA PRIVATE KEY"),
            pem_line("END", "RSA PRIVATE KEY")
        );
        let out = rsa_to_pkcs8(&pem).unwrap();
        let body: String = out.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(body).unwrap();
        assert_eq!(
            der,
            [
                0x30, 0x17, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
                0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x03, 0x01, 0x02, 0x03
            ]
        );
    }
}
