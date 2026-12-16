//! Pulse Connect Secure (Ivanti Connect Secure) sign-in on the app side: the profile's
//! servers in order, certificate trust, the realm and role from the profile, the saved
//! password and token, or the user, and the request for the service.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use native_tls::{HandshakeError, TlsStream};
use polytunnel_core::Secret;
use polytunnel_core::ipc::{Connect, PulseConnect, TunnelOptions};
use polytunnel_core::pin::CertFingerprint;
use polytunnel_core::profile::{PulseProfile, gateway_key, normalize_server};
use polytunnel_http::CertInfo;
use polytunnel_pulse::{Answer, Client, Preset, Prompter, PulseError, Question, Target};

use crate::auth::Trust;
use crate::connect::CANCELLED;
use crate::connections::Prepared;

/// How long connecting and each answer from the server may take.
const NET_TIMEOUT: Duration = Duration::from_secs(20);

/// A finished sign-in.
pub struct PulseLogin {
    /// `https://host[:port]` of the server that signed in.
    pub server: String,
    /// Its sign-in URL's path.
    pub path: String,
    pub cookie: Secret,
    /// The certificate trusted for the server (saved, or accepted just now).
    pub pin: Option<CertFingerprint>,
}

/// The sign-in's result, and the certificates the user chose to always trust
/// (`(host:port, fingerprint)`), to save in the profile whatever the result.
pub struct PulseOutcome {
    pub result: Result<PulseLogin, String>,
    pub always: Vec<(String, CertFingerprint)>,
}

/// What the sign-in sends about this computer: its name (or the profile's) and user agent.
pub fn client_for(profile: &PulseProfile, options: &TunnelOptions) -> Client {
    let computer = profile
        .options
        .hostname
        .clone()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(crate::sysinfo::computer_name);
    Client::new(computer, options.user_agent.clone())
}

/// The realm and role the profile names.
pub fn preset(profile: &PulseProfile) -> Preset<'_> {
    fn named(v: &Option<String>) -> Option<&str> {
        v.as_deref().map(str::trim).filter(|v| !v.is_empty())
    }
    Preset {
        realm: named(&profile.realm),
        role: named(&profile.role),
    }
}

/// The network side of a sign-in, replaced in tests.
pub(crate) trait PulseNet {
    /// Signs in at `base` (`https://host[:port]`) and `path`, trusting exactly `pin` when
    /// given, else the system.
    fn login(
        &mut self,
        base: &str,
        path: &str,
        pin: Option<CertFingerprint>,
        prompter: &mut dyn Prompter,
    ) -> Result<Secret, PulseError>;

    /// After a network error: the certificate `host:port` presents, if it is what stood in
    /// the way (see the Fortinet sign-in).
    fn certificate(&mut self, host: &str, port: u16, pinned: bool) -> Option<CertInfo>;
}

/// The real network.
pub(crate) struct Network<'a> {
    pub client: &'a Client,
    pub preset: Preset<'a>,
    pub options: &'a TunnelOptions,
}

impl PulseNet for Network<'_> {
    fn login(
        &mut self,
        base: &str,
        path: &str,
        pin: Option<CertFingerprint>,
        prompter: &mut dyn Prompter,
    ) -> Result<Secret, PulseError> {
        let (host, port) = host_port(base)
            .ok_or_else(|| PulseError::Network(format!("bad server address {base}")))?;
        let mut stream =
            open_tls(&host, port, pin.as_ref(), self.options).map_err(PulseError::Network)?;
        let target = Target {
            host: base.trim_start_matches("https://"),
            path,
        };
        let cookie =
            polytunnel_pulse::login(&mut stream, target, self.client, self.preset, prompter);
        // The tunnel comes back with the cookie on a connection of its own.
        let _ = stream.shutdown();
        cookie
    }

    fn certificate(&mut self, host: &str, port: u16, pinned: bool) -> Option<CertInfo> {
        if self.options.proxy.is_some() {
            return None;
        }
        if pinned {
            polytunnel_http::server_certificate(host, port)
        } else {
            polytunnel_http::untrusted_certificate_info(host, port)
        }
    }
}

/// A TLS connection to `host:port`, through the profile's proxy and with its TLS settings.
/// With a pin, nothing is sent before the certificate is checked.
fn open_tls(
    host: &str,
    port: u16,
    pin: Option<&CertFingerprint>,
    options: &TunnelOptions,
) -> Result<TlsStream<TcpStream>, String> {
    let target = options
        .server_ip
        .map_or_else(|| host.to_string(), |ip| ip.to_string());
    let tcp = match &options.proxy {
        Some(proxy) => polytunnel_http::proxy::connect(proxy, &[], &target, port, NET_TIMEOUT)
            .map_err(|e| e.to_string())?,
        None => {
            let addrs: Vec<SocketAddr> = match options.server_ip {
                Some(ip) => vec![SocketAddr::new(ip, port)],
                None => (host, port)
                    .to_socket_addrs()
                    .map_err(|e| format!("cannot find {host}: {e}"))?
                    .collect(),
            };
            let mut last = format!("{host} has no address");
            let mut connected = None;
            for addr in addrs {
                match TcpStream::connect_timeout(&addr, NET_TIMEOUT) {
                    Ok(tcp) => {
                        connected = Some(tcp);
                        break;
                    }
                    Err(e) => last = format!("cannot connect to {host} ({addr}): {e}"),
                }
            }
            connected.ok_or(last)?
        }
    };
    tcp.set_read_timeout(Some(NET_TIMEOUT))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(NET_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let _ = tcp.set_nodelay(true);
    let connector = polytunnel_http::tls_connector_with(pin, &options.tls)?;
    let name = polytunnel_http::tls_name(host, &options.tls);
    let tls = connector.connect(name, tcp).map_err(|e| match e {
        HandshakeError::Failure(e) => format!("TLS: {e}"),
        HandshakeError::WouldBlock(_) => "the TLS handshake was interrupted".to_string(),
    })?;
    if let Some(pin) = pin {
        polytunnel_http::check_pin(&tls, pin)?;
    }
    Ok(tls)
}

/// The sign-in URL's path in a server address (`/` when it has none).
pub fn sign_in_path(server: &str) -> String {
    let rest = server.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, rest)| rest);
    let path = rest
        .find('/')
        .map_or("/", |i| rest[i..].split(['?', '#']).next().unwrap_or("/"));
    let path: String = path
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .replace(' ', "%20");
    if path.is_empty() { "/".into() } else { path }
}

/// Signs in to the first of the profile's servers that can be reached, in order. A server
/// with a saved certificate is trusted by exactly that one, any other by the system; when a
/// server presents a certificate that is neither, `on_untrusted` decides.
pub(crate) fn login_any(
    profile: &PulseProfile,
    net: &mut dyn PulseNet,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    prompter: &mut dyn Prompter,
) -> PulseOutcome {
    let mut always = Vec::new();
    let result = try_servers(profile, net, progress, on_untrusted, prompter, &mut always);
    PulseOutcome { result, always }
}

fn try_servers(
    profile: &PulseProfile,
    net: &mut dyn PulseNet,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    prompter: &mut dyn Prompter,
    always: &mut Vec<(String, CertFingerprint)>,
) -> Result<PulseLogin, String> {
    let servers = profile.servers();
    let mut unreachable: Vec<String> = Vec::new();
    let with_unreachable = |message: String, unreachable: &[String]| {
        if unreachable.is_empty() {
            message
        } else {
            format!(
                "{message} (could not reach {} either)",
                unreachable.join(", ")
            )
        }
    };
    for (i, server) in servers.iter().enumerate() {
        let base = normalize_server(server).map_err(|e| format!("{server}: {e}"))?;
        let gateway = gateway_key(server).map_err(|e| format!("{server}: {e}"))?;
        let path = sign_in_path(server);
        let host = base.trim_start_matches("https://").to_string();
        let saved = profile.trusted_cert(&gateway);
        let mut pin = saved;
        let mut asked = false;
        progress(format!("Signing in to {host}..."));
        let error = loop {
            match net.login(&base, &path, pin, prompter) {
                Ok(cookie) => {
                    return Ok(PulseLogin {
                        server: base,
                        path,
                        cookie,
                        pin,
                    });
                }
                Err(PulseError::Network(e)) if !asked => {
                    let presented = host_port(&base)
                        .and_then(|(h, port)| net.certificate(&h, port, saved.is_some()))
                        .filter(|info| Some(info.fingerprint) != saved);
                    let Some(info) = presented else {
                        break e;
                    };
                    asked = true;
                    match on_untrusted(&gateway, &info, saved) {
                        Trust::Cancel => return Err(CANCELLED.into()),
                        Trust::Once => {}
                        Trust::Always => always.push((gateway.clone(), info.fingerprint)),
                    }
                    pin = Some(info.fingerprint);
                    progress(format!(
                        "Signing in to {host}, trusting the certificate you accepted..."
                    ));
                }
                Err(PulseError::Network(e)) => break e,
                Err(PulseError::Cancelled) => return Err(CANCELLED.into()),
                Err(e) => return Err(with_unreachable(e.to_string(), &unreachable)),
            }
        };
        if i + 1 < servers.len() {
            progress(format!(
                "{host} cannot be reached ({error}); trying the next server."
            ));
            unreachable.push(host);
        } else {
            return Err(with_unreachable(
                PulseError::Network(error).to_string(),
                &unreachable,
            ));
        }
    }
    Err("the profile names no server".into())
}

/// `(host, port)` of an `https://host[:port]` base address.
fn host_port(base: &str) -> Option<(String, u16)> {
    let authority = base.strip_prefix("https://")?.split('/').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.ends_with(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            (host, port.parse().ok()?)
        }
        _ => (authority, 443),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// The service request for a finished sign-in.
pub fn connect_request(
    profile: String,
    login: PulseLogin,
    client: &Client,
    prepared: &Prepared,
) -> Connect {
    Connect::Pulse(Box::new(PulseConnect {
        profile,
        server: login.server,
        path: login.path,
        cookie: login.cookie,
        server_cert: login.pin,
        computer: client.computer.clone(),
        user_agent: client.user_agent.clone(),
        allow_esp: prepared.udp,
        options: prepared.options.clone(),
    }))
}

/// A list of choices for the user, numbered.
pub(crate) fn choices_text(what: &str, choices: &[String]) -> String {
    let mut text = format!("Choose a {what}:");
    for (i, choice) in choices.iter().enumerate() {
        text.push_str(&format!("\n  {}. {choice}", i + 1));
    }
    text
}

/// The sessions the server would end, numbered.
pub(crate) fn sessions_text(sessions: &[polytunnel_pulse::SessionInfo]) -> String {
    let mut text = String::from(
        "You are signed in too many times. Choose a session to end so this one can start:",
    );
    for (i, s) in sessions.iter().enumerate() {
        let from = if s.from.is_empty() {
            String::new()
        } else {
            format!(" from {}", s.from)
        };
        text.push_str(&format!("\n  {}. {}{from}", i + 1, s.id));
    }
    text
}

/// The session the user named (by number or id).
pub(crate) fn pick_session(
    sessions: &[polytunnel_pulse::SessionInfo],
    answer: &str,
) -> Option<String> {
    let answer = answer.trim();
    if let Ok(n) = answer.parse::<usize>()
        && let Some(s) = n.checked_sub(1).and_then(|i| sessions.get(i))
    {
        return Some(s.id.clone());
    }
    sessions
        .iter()
        .find(|s| s.id == answer)
        .map(|s| s.id.clone())
}

/// Answers the server's questions on the terminal: the profile's username, the saved
/// password (once), the saved token's code (once), else asks.
pub(crate) struct TerminalPrompter {
    pub username: Option<String>,
    pub password: Option<Secret>,
    pub token: Option<Secret>,
}

impl Prompter for TerminalPrompter {
    fn ask(&mut self, question: &Question) -> Result<Answer, PulseError> {
        let cancelled = |_| PulseError::Cancelled;
        let ask = |label: &str| crate::prompter::ask(&format!("{} ", label.trim()));
        let ask_secret = |label: &str| crate::prompter::ask_secret(&format!("{}: ", label.trim()));
        match question {
            Question::Realm { choices } | Question::Role { choices } => {
                let what = if matches!(question, Question::Realm { .. }) {
                    "realm"
                } else {
                    "role"
                };
                eprintln!("{}", choices_text(what, choices));
                let answer = ask("Number or name:").map_err(cancelled)?;
                if answer.trim().is_empty() {
                    return Err(PulseError::Cancelled);
                }
                Ok(Answer::Choice(answer))
            }
            Question::Session { sessions } => {
                eprintln!("{}", sessions_text(sessions));
                let answer = ask("Number:").map_err(cancelled)?;
                pick_session(sessions, &answer)
                    .map(Answer::EndSession)
                    .ok_or(PulseError::Cancelled)
            }
            Question::Password(c) | Question::Code(c) => {
                if let Some(message) = &c.message {
                    eprintln!("{message}");
                }
                if c.retry {
                    eprintln!("That did not work. Try again.");
                    // Whatever was saved did not work: ask from now on.
                    self.password = None;
                }
                let username = if c.username {
                    let saved = self.username.clone().filter(|_| !c.retry && !c.second);
                    Some(match saved {
                        Some(u) => u,
                        None => ask(&format!("{}:", c.username_label)).map_err(cancelled)?,
                    })
                } else {
                    None
                };
                let is_code = matches!(question, Question::Code(_)) || c.second;
                let secret = if is_code {
                    match self.token.take() {
                        Some(code) => {
                            eprintln!("Answering '{}' with the saved token.", c.secret_label);
                            code
                        }
                        None => ask_secret(&c.secret_label).map_err(cancelled)?,
                    }
                } else {
                    match self.password.take() {
                        Some(password) => {
                            eprintln!("Using the saved password.");
                            password
                        }
                        None => ask_secret(&c.secret_label).map_err(cancelled)?,
                    }
                };
                Ok(Answer::Login { username, secret })
            }
        }
    }

    fn progress(&mut self, line: &str) {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use polytunnel_pulse::fake::{Loopback, Script};

    use super::*;

    #[test]
    fn paths_and_addresses() {
        assert_eq!(sign_in_path("vpn.example.com"), "/");
        assert_eq!(sign_in_path("https://vpn.example.com/"), "/");
        assert_eq!(
            sign_in_path("https://vpn.example.com:8443/staff?x=1"),
            "/staff"
        );
        assert_eq!(sign_in_path("vpn.example.com/a b"), "/a%20b");
        assert_eq!(
            host_port("https://[2001:db8::1]:8443"),
            Some(("2001:db8::1".into(), 8443))
        );
        assert_eq!(
            host_port("https://vpn.example.com"),
            Some(("vpn.example.com".into(), 443))
        );
    }

    #[test]
    fn sessions_are_picked_by_number_or_id() {
        let sessions = vec![
            polytunnel_pulse::SessionInfo {
                id: "sid-1".into(),
                from: "192.0.2.10".into(),
                since_unix: 0,
            },
            polytunnel_pulse::SessionInfo {
                id: "sid-2".into(),
                from: String::new(),
                since_unix: 0,
            },
        ];
        assert_eq!(pick_session(&sessions, " 2 ").as_deref(), Some("sid-2"));
        assert_eq!(pick_session(&sessions, "sid-1").as_deref(), Some("sid-1"));
        assert_eq!(pick_session(&sessions, "3"), None);
        assert!(sessions_text(&sessions).contains("1. sid-1 from 192.0.2.10"));
        assert!(choices_text("realm", &["A".into(), "B".into()]).ends_with("2. B"));
    }

    /// The fake server behind the network; certificates as the test says.
    struct Fake {
        scripts: Vec<Option<Script>>,
        bases: Vec<(String, String, Option<CertFingerprint>)>,
        presented: Option<CertInfo>,
        preset: Preset<'static>,
    }

    impl PulseNet for Fake {
        fn login(
            &mut self,
            base: &str,
            path: &str,
            pin: Option<CertFingerprint>,
            prompter: &mut dyn Prompter,
        ) -> Result<Secret, PulseError> {
            self.bases.push((base.into(), path.into(), pin));
            let Some(script) = self.scripts.remove(0) else {
                return Err(PulseError::Network("refused".into()));
            };
            let mut conn = Loopback::new(script);
            let target = Target {
                host: base.trim_start_matches("https://"),
                path,
            };
            let client = Client::new("pc", None);
            polytunnel_pulse::login(&mut conn, target, &client, self.preset, prompter)
        }

        fn certificate(&mut self, _host: &str, _port: u16, _pinned: bool) -> Option<CertInfo> {
            self.presented.clone()
        }
    }

    fn secret() -> String {
        ["not", "real"].join("-")
    }

    #[test]
    fn the_next_server_the_saved_password_and_the_realm() {
        let profile = PulseProfile {
            server: "vpn.example.com".into(),
            backup_servers: vec!["https://vpn2.example.com:8443/staff".into()],
            username: Some("a.user".into()),
            realm: Some("Staff".into()),
            ..Default::default()
        };
        let mut script = Script::new("a.user", &secret(), "FAKE-dsid-0300");
        script.realms = vec!["Staff".into(), "Guests".into()];
        let mut net = Fake {
            scripts: vec![None, Some(script)],
            bases: Vec::new(),
            presented: None,
            preset: Preset {
                realm: Some("Staff"),
                role: None,
            },
        };
        assert_eq!(preset(&profile).realm, Some("Staff"));
        let mut prompter = TerminalPrompter {
            username: profile.username.clone(),
            password: Some(Secret::new(secret())),
            token: None,
        };
        let mut lines = Vec::new();
        let outcome = login_any(
            &profile,
            &mut net,
            &mut |l| lines.push(l),
            &mut |_, _, _| Trust::Cancel,
            &mut prompter,
        );
        let login = outcome.result.unwrap();
        assert_eq!(login.server, "https://vpn2.example.com:8443");
        assert_eq!(login.path, "/staff");
        assert_eq!(login.cookie.expose(), "FAKE-dsid-0300");
        assert!(lines.iter().any(|l| l.contains("trying the next server")));
        assert!(prompter.password.is_none(), "the saved password was used");
    }

    #[test]
    fn an_untrusted_certificate_is_asked_about_once() {
        let pin = CertFingerprint::from_digest([7; 32]);
        let info = CertInfo {
            fingerprint: pin,
            subject: Default::default(),
            issuer: Default::default(),
            not_before: None,
            not_after: None,
            dns_names: Vec::new(),
            self_signed: true,
        };
        let mut net = Fake {
            scripts: vec![
                None,
                Some(Script::new("a.user", &secret(), "FAKE-dsid-0301")),
            ],
            bases: Vec::new(),
            presented: Some(info),
            preset: Preset::default(),
        };
        let mut prompter = TerminalPrompter {
            username: Some("a.user".into()),
            password: Some(Secret::new(secret())),
            token: None,
        };
        let outcome = login_any(
            &PulseProfile {
                server: "vpn.example.com".into(),
                ..Default::default()
            },
            &mut net,
            &mut |_| {},
            &mut |gateway, _, _| {
                assert_eq!(gateway, "vpn.example.com:443");
                Trust::Always
            },
            &mut prompter,
        );
        assert_eq!(outcome.result.unwrap().pin, Some(pin));
        let pins: Vec<_> = net.bases.iter().map(|b| b.2).collect();
        assert_eq!(pins, vec![None, Some(pin)]);
        assert_eq!(outcome.always.len(), 1);
    }
}
