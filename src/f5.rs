//! F5 BIG-IP sign-in on the app side: the profile's servers in order, certificate trust, the
//! sign-in pages answered from the profile, the saved password and token, or the user, and the
//! request for the service.

use polytunnel_core::Secret;
use polytunnel_core::ipc::{Connect, F5Connect, TunnelOptions};
use polytunnel_core::pin::CertFingerprint;
use polytunnel_core::profile::{F5Profile, gateway_key, normalize_server};
use polytunnel_f5::form::{Form, Input, InputKind};
use polytunnel_f5::{F5Error, Prompter, Session};
use polytunnel_http::{CertInfo, Reach};

use crate::auth::Trust;
use crate::connect::CANCELLED;
use crate::connections::Prepared;

/// A finished sign-in.
pub struct F5Login {
    pub session: Session,
    /// The certificate trusted for the server (saved, or accepted just now).
    pub pin: Option<CertFingerprint>,
}

/// The sign-in's result, and the certificates the user chose to always trust
/// (`(host:port, fingerprint)`), to save in the profile whatever the result.
pub struct F5Outcome {
    pub result: Result<F5Login, String>,
    pub always: Vec<(String, CertFingerprint)>,
}

/// The computer name the tunnel request carries: the profile's, else this computer's.
pub fn computer_for(profile: &F5Profile) -> String {
    profile
        .options
        .hostname
        .clone()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(crate::sysinfo::computer_name)
}

/// The network side of a sign-in, replaced in tests.
pub(crate) trait F5Net {
    /// Signs in at `url`, trusting exactly `pin` when given, else the system.
    fn login(
        &mut self,
        url: &str,
        pin: Option<CertFingerprint>,
        prompter: &mut dyn Prompter,
    ) -> Result<Session, F5Error>;

    /// After a network error: the certificate `host:port` presents, if it is what stood in
    /// the way (see the Fortinet sign-in).
    fn certificate(&mut self, host: &str, port: u16, pinned: bool) -> Option<CertInfo>;
}

/// The real network.
pub(crate) struct Network<'a> {
    pub domain: Option<&'a str>,
    pub options: &'a TunnelOptions,
}

impl F5Net for Network<'_> {
    fn login(
        &mut self,
        url: &str,
        pin: Option<CertFingerprint>,
        prompter: &mut dyn Prompter,
    ) -> Result<Session, F5Error> {
        let host = polytunnel_core::profile::host_of(url);
        polytunnel_f5::login(
            &crate::trace::transport_reach(&Reach::new(pin, self.options, &host)),
            url,
            self.domain,
            prompter,
        )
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

/// Signs in to the first of the profile's servers that can be reached, in order. A server
/// with a saved certificate is trusted by exactly that one, any other by the system; when a
/// server presents a certificate that is neither, `on_untrusted` decides.
pub(crate) fn login_any(
    profile: &F5Profile,
    net: &mut dyn F5Net,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    prompter: &mut dyn Prompter,
) -> F5Outcome {
    let mut always = Vec::new();
    let result = try_servers(profile, net, progress, on_untrusted, prompter, &mut always);
    F5Outcome { result, always }
}

fn try_servers(
    profile: &F5Profile,
    net: &mut dyn F5Net,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    prompter: &mut dyn Prompter,
    always: &mut Vec<(String, CertFingerprint)>,
) -> Result<F5Login, String> {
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
        let host = base.trim_start_matches("https://").to_string();
        let saved = profile.trusted_cert(&gateway);
        let mut pin = saved;
        let mut asked = false;
        progress(format!("Signing in to {host}..."));
        let error = loop {
            match net.login(&base, pin, prompter) {
                Ok(session) => return Ok(F5Login { session, pin }),
                Err(F5Error::Http(e)) if !asked => {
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
                Err(F5Error::Http(e)) => break e,
                Err(F5Error::Cancelled) => return Err(CANCELLED.into()),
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
                F5Error::Http(error).to_string(),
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

/// Is `input` the username question?
pub(crate) fn is_username(input: &Input) -> bool {
    let name = input.name.to_ascii_lowercase();
    input.kind == InputKind::Text
        && (name == "username" || name == "user" || input.label.to_lowercase().contains("user"))
}

/// Is `input` a one-time code question (not the password)? `password_sent`: a password
/// already went in during this sign-in, so a later secret question is a challenge.
pub(crate) fn is_code(input: &Input, password_sent: bool) -> bool {
    if input.kind != InputKind::Password {
        return false;
    }
    let name = input.name.to_ascii_lowercase();
    let label = input.label.to_lowercase();
    password_sent
        || name.contains("challenge")
        || name.contains("otp")
        || ["code", "token", "passcode", "otp", "pin"]
            .iter()
            .any(|w| label.contains(w))
}

/// The form's text for the user: the server's complaint and its message.
pub(crate) fn form_message(form: &Form) -> Option<String> {
    let parts: Vec<&str> = [&form.error, &form.message]
        .into_iter()
        .flatten()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// The service request for a finished sign-in.
pub fn connect_request(
    name: String,
    profile: &F5Profile,
    login: F5Login,
    prepared: &Prepared,
) -> Connect {
    Connect::F5(Box::new(F5Connect {
        profile: name,
        server: login.session.base,
        cookie: login.session.cookie,
        server_cert: login.pin,
        resource: profile.resource.clone().filter(|r| !r.trim().is_empty()),
        computer: computer_for(profile),
        options: prepared.options.clone(),
    }))
}

/// Answers sign-in pages on the terminal: the profile's username, the saved password (once),
/// the saved token's code (once), else asks.
pub(crate) struct TerminalPrompter {
    pub username: Option<String>,
    pub password: Option<Secret>,
    pub token: Option<Secret>,
    pub password_sent: bool,
}

impl Prompter for TerminalPrompter {
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, F5Error> {
        if let Some(message) = form_message(form) {
            eprintln!("{message}");
        }
        if form.error.is_some() {
            // Whatever was saved did not work: ask from now on.
            self.password = None;
            self.token = None;
        }
        let ask = |label: &str| crate::prompter::ask(&format!("{}: ", label.trim()));
        let ask_secret = |label: &str| crate::prompter::ask_secret(&format!("{}: ", label.trim()));
        let mut answers = Vec::new();
        let mut sent_password = false;
        for input in form.questions() {
            let value = if is_username(input) {
                match self.username.clone().filter(|_| form.error.is_none()) {
                    Some(u) => Secret::new(u),
                    None => Secret::new(ask(&input.label).map_err(|_| F5Error::Cancelled)?),
                }
            } else if input.kind == InputKind::Text {
                Secret::new(ask(&input.label).map_err(|_| F5Error::Cancelled)?)
            } else if is_code(input, self.password_sent) {
                match self.token.take() {
                    Some(code) => {
                        eprintln!("Answering '{}' with the saved token.", input.label.trim());
                        code
                    }
                    None => ask_secret(&input.label).map_err(|_| F5Error::Cancelled)?,
                }
            } else {
                sent_password = true;
                match self.password.take() {
                    Some(password) => {
                        eprintln!("Using the saved password.");
                        password
                    }
                    None => ask_secret(&input.label).map_err(|_| F5Error::Cancelled)?,
                }
            };
            answers.push((input.name.clone(), value));
        }
        self.password_sent |= sent_password;
        Ok(answers)
    }

    fn progress(&mut self, line: &str) {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(name: &str, kind: InputKind, label: &str) -> Input {
        Input {
            name: name.into(),
            kind,
            label: label.into(),
            value: String::new(),
            checked: false,
            disabled: false,
        }
    }

    #[test]
    fn questions_are_told_apart() {
        assert!(is_username(&input("username", InputKind::Text, "Username")));
        assert!(!is_username(&input("answer", InputKind::Text, "Answer")));
        let secret = ["pass", "word"].concat();
        let first = input(&secret, InputKind::Password, "Password");
        assert!(!is_code(&first, false));
        assert!(is_code(&first, true));
        assert!(is_code(
            &input("_F5_challenge", InputKind::Password, "Response"),
            false
        ));
        assert!(is_code(
            &input("answer", InputKind::Password, "Verification code"),
            false
        ));
    }

    struct Fake {
        logins: Vec<Result<Session, F5Error>>,
        urls: Vec<String>,
        pins: Vec<Option<CertFingerprint>>,
        presented: Option<CertInfo>,
    }

    impl F5Net for Fake {
        fn login(
            &mut self,
            url: &str,
            pin: Option<CertFingerprint>,
            _prompter: &mut dyn Prompter,
        ) -> Result<Session, F5Error> {
            self.urls.push(url.to_string());
            self.pins.push(pin);
            self.logins.remove(0)
        }

        fn certificate(&mut self, _host: &str, _port: u16, _pinned: bool) -> Option<CertInfo> {
            self.presented.clone()
        }
    }

    struct Nobody;
    impl Prompter for Nobody {
        fn answer(&mut self, _form: &Form) -> Result<Vec<(String, Secret)>, F5Error> {
            Err(F5Error::Cancelled)
        }
    }

    fn session() -> Session {
        Session {
            base: "https://vpn2.example.com:8443".into(),
            cookie: Secret::new("MRHSession=FAKE01"),
        }
    }

    fn fake(logins: Vec<Result<Session, F5Error>>, presented: Option<CertInfo>) -> Fake {
        Fake {
            logins,
            urls: Vec::new(),
            pins: Vec::new(),
            presented,
        }
    }

    #[test]
    fn unreachable_servers_are_skipped_and_certificates_asked_once() {
        let profile = F5Profile {
            server: "vpn.example.com".into(),
            backup_servers: vec!["vpn2.example.com:8443".into()],
            ..Default::default()
        };
        let mut net = fake(
            vec![Err(F5Error::Http("refused".into())), Ok(session())],
            None,
        );
        let mut lines = Vec::new();
        let outcome = login_any(
            &profile,
            &mut net,
            &mut |l| lines.push(l),
            &mut |_, _, _| Trust::Cancel,
            &mut Nobody,
        );
        assert_eq!(
            outcome.result.unwrap().session.base,
            "https://vpn2.example.com:8443"
        );
        assert_eq!(
            net.urls,
            ["https://vpn.example.com", "https://vpn2.example.com:8443"]
        );
        assert!(lines.iter().any(|l| l.contains("trying the next server")));

        // A refusal does not move on to the next server.
        let mut net = fake(
            vec![Err(F5Error::AuthFailed("no".into())), Ok(session())],
            None,
        );
        let outcome = login_any(
            &profile,
            &mut net,
            &mut |_| {},
            &mut |_, _, _| Trust::Cancel,
            &mut Nobody,
        );
        assert_eq!(outcome.result.err().unwrap(), "authentication failed: no");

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
        let mut net = fake(
            vec![Err(F5Error::Http("untrusted".into())), Ok(session())],
            Some(info),
        );
        let outcome = login_any(
            &F5Profile {
                server: "vpn.example.com".into(),
                ..Default::default()
            },
            &mut net,
            &mut |_| {},
            &mut |gateway, _, _| {
                assert_eq!(gateway, "vpn.example.com:443");
                Trust::Always
            },
            &mut Nobody,
        );
        assert_eq!(outcome.result.unwrap().pin, Some(pin));
        assert_eq!(net.pins, vec![None, Some(pin)]);
        assert_eq!(outcome.always.len(), 1);
    }

    #[test]
    fn the_request_names_the_resource_and_computer() {
        let profile = F5Profile {
            server: "vpn.example.com".into(),
            resource: Some("/Common/staff_vpn".into()),
            options: polytunnel_core::options::ConnectionOptions {
                hostname: Some("desk-01".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let prepared = Prepared {
            options: TunnelOptions::default(),
            udp: false,
            save_password: false,
        };
        let login = F5Login {
            session: session(),
            pin: None,
        };
        let Connect::F5(c) = connect_request("branch".into(), &profile, login, &prepared) else {
            panic!("an F5 request");
        };
        assert_eq!(c.server, "https://vpn2.example.com:8443");
        assert_eq!(c.resource.as_deref(), Some("/Common/staff_vpn"));
        assert_eq!(c.computer, "desk-01");
        assert_eq!(Connect::F5(c).validate(), Ok(()));
    }
}
