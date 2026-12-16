//! Juniper Network Connect sign-in on the app side: the profile's servers in order,
//! certificate trust, the sign-in forms answered from the profile, the saved password and
//! token, or the user, and the request for the service.

use polytunnel_core::Secret;
use polytunnel_core::ipc::{Connect, JuniperConnect, TunnelOptions};
use polytunnel_core::pin::CertFingerprint;
use polytunnel_core::profile::{JuniperProfile, gateway_key, normalize_server};
use polytunnel_http::{CertInfo, Reach};
use polytunnel_juniper::login::{Form, FormKind, Input, InputKind};
use polytunnel_juniper::{Choices, JuniperError, Prompter, Session};

use crate::auth::Trust;
use crate::connect::CANCELLED;
use crate::connections::Prepared;

/// A finished sign-in.
pub struct JnLogin {
    pub session: Session,
    /// The certificate trusted for the server (saved, or accepted just now).
    pub pin: Option<CertFingerprint>,
}

/// The sign-in's result, and the certificates the user chose to always trust
/// (`(host:port, fingerprint)`), to save in the profile whatever the result.
pub struct JnOutcome {
    pub result: Result<JnLogin, String>,
    pub always: Vec<(String, CertFingerprint)>,
}

/// What the sign-in and the tunnel send about this computer: its name (or the profile's)
/// and the user agent (the profile's, else a browser-like one).
pub struct JnClient {
    pub computer: String,
    pub user_agent: String,
}

pub fn client_for(profile: &JuniperProfile, options: &TunnelOptions) -> JnClient {
    let computer = profile
        .options
        .hostname
        .clone()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(crate::sysinfo::computer_name);
    let user_agent = options
        .user_agent
        .clone()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(polytunnel_juniper::default_user_agent);
    JnClient {
        computer,
        user_agent,
    }
}

/// The network side of a sign-in, replaced in tests.
pub(crate) trait JnNet {
    /// Signs in at `url`, trusting exactly `pin` when given, else the system.
    fn login(
        &mut self,
        url: &str,
        pin: Option<CertFingerprint>,
        prompter: &mut dyn Prompter,
    ) -> Result<Session, JuniperError>;

    /// After a network error: the certificate `host:port` presents, if it is what stood in
    /// the way (see the Fortinet sign-in).
    fn certificate(&mut self, host: &str, port: u16, pinned: bool) -> Option<CertInfo>;
}

/// The real network.
pub(crate) struct Network<'a> {
    pub client: &'a JnClient,
    pub choices: Choices<'a>,
    pub options: &'a TunnelOptions,
}

impl JnNet for Network<'_> {
    fn login(
        &mut self,
        url: &str,
        pin: Option<CertFingerprint>,
        prompter: &mut dyn Prompter,
    ) -> Result<Session, JuniperError> {
        let host = polytunnel_core::profile::host_of(url);
        polytunnel_juniper::login(
            &crate::trace::transport_reach(&Reach::new(pin, self.options, &host)),
            url,
            &self.client.user_agent,
            self.choices,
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

/// The profile's realm and role, as the sign-in takes them.
pub(crate) fn choices(profile: &JuniperProfile) -> Choices<'_> {
    fn set(v: &Option<String>) -> Option<&str> {
        v.as_deref().filter(|s| !s.trim().is_empty())
    }
    Choices {
        realm: set(&profile.realm),
        role: set(&profile.role),
    }
}

/// Signs in to the first of the profile's servers that can be reached, in order. A server
/// with a saved certificate is trusted by exactly that one, any other by the system; when a
/// server presents a certificate that is neither, `on_untrusted` decides.
pub(crate) fn login_any(
    profile: &JuniperProfile,
    net: &mut dyn JnNet,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    prompter: &mut dyn Prompter,
) -> JnOutcome {
    let mut always = Vec::new();
    let result = try_servers(profile, net, progress, on_untrusted, prompter, &mut always);
    JnOutcome { result, always }
}

fn try_servers(
    profile: &JuniperProfile,
    net: &mut dyn JnNet,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    prompter: &mut dyn Prompter,
    always: &mut Vec<(String, CertFingerprint)>,
) -> Result<JnLogin, String> {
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
        // The server as written, with its sign-in path if it has one.
        let url = if server.contains("://") {
            server.trim().to_string()
        } else {
            format!("https://{}", server.trim())
        };
        let host = base.trim_start_matches("https://").to_string();
        let saved = profile.trusted_cert(&gateway);
        let mut pin = saved;
        let mut asked = false;
        progress(format!("Signing in to {host}..."));
        let error = loop {
            match net.login(&url, pin, prompter) {
                Ok(session) => return Ok(JnLogin { session, pin }),
                Err(JuniperError::Http(e)) if !asked => {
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
                Err(JuniperError::Http(e)) => break e,
                Err(JuniperError::Cancelled) => return Err(CANCELLED.into()),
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
                JuniperError::Http(error).to_string(),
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

/// Is `input` (of `form`) a one-time code rather than the password? Every secret on a
/// token page is, and so is the sign-in page's second password.
pub(crate) fn is_code(form: &Form, input: &Input) -> bool {
    if input.kind != InputKind::Password {
        return false;
    }
    let label = input.label.to_lowercase();
    form.kind != FormKind::Login
        || input.name.contains('#')
        || label.contains("second")
        || ["code", "token", "passcode", "otp"]
            .iter()
            .any(|w| label.contains(w))
}

/// The form's text for the user: the server's complaint and what the page says.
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
    profile: String,
    login: JnLogin,
    client: &JnClient,
    prepared: &Prepared,
) -> Result<Connect, String> {
    Ok(Connect::Juniper(Box::new(JuniperConnect {
        profile,
        server: normalize_server(&login.session.base).map_err(|e| e.to_string())?,
        cookies: login.session.cookies,
        server_cert: login.pin,
        computer: client.computer.clone(),
        user_agent: client.user_agent.clone(),
        allow_esp: prepared.udp,
        options: prepared.options.clone(),
    })))
}

/// The role question as a numbered list, and the answer as an index.
pub(crate) fn numbered(choices: &[String]) -> String {
    choices
        .iter()
        .enumerate()
        .map(|(i, c)| format!("  {}. {c}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `answer` as a choice of `count` (a number from 1, or the choice's name).
pub(crate) fn pick(answer: &str, choices: &[String]) -> Option<usize> {
    let answer = answer.trim();
    match answer.parse::<usize>() {
        Ok(n) if (1..=choices.len()).contains(&n) => Some(n - 1),
        Ok(_) => None,
        Err(_) => choices.iter().position(|c| c.eq_ignore_ascii_case(answer)),
    }
}

/// Answers sign-in forms on the terminal: the profile's username, the saved password
/// (once), the saved token's code (once), else asks.
pub(crate) struct TerminalPrompter {
    pub username: Option<String>,
    pub password: Option<Secret>,
    pub token: Option<Secret>,
}

impl Prompter for TerminalPrompter {
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, JuniperError> {
        if let Some(banner) = &form.banner {
            eprintln!("{banner}");
        }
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
        for input in &form.questions {
            let value = if is_username(input) {
                match self.username.clone().filter(|_| form.error.is_none()) {
                    Some(u) => Secret::new(u),
                    None => Secret::new(ask(&input.label).map_err(|_| JuniperError::Cancelled)?),
                }
            } else if input.kind == InputKind::Text {
                Secret::new(ask(&input.label).map_err(|_| JuniperError::Cancelled)?)
            } else if is_code(form, input) {
                match self.token.take() {
                    Some(code) => {
                        eprintln!("Answering '{}' with the saved token.", input.label.trim());
                        code
                    }
                    None => ask_secret(&input.label).map_err(|_| JuniperError::Cancelled)?,
                }
            } else {
                match self.password.take() {
                    Some(password) => {
                        eprintln!("Using the saved password.");
                        password
                    }
                    None => ask_secret(&input.label).map_err(|_| JuniperError::Cancelled)?,
                }
            };
            answers.push((input.name.clone(), value));
        }
        Ok(answers)
    }

    fn choose(&mut self, title: &str, choices: &[String]) -> Result<usize, JuniperError> {
        eprintln!("{title}\n{}", numbered(choices));
        loop {
            let answer = crate::prompter::ask("Number: ").map_err(|_| JuniperError::Cancelled)?;
            match pick(&answer, choices) {
                Some(i) => return Ok(i),
                None => eprintln!("Type a number from 1 to {}.", choices.len()),
            }
        }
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
        }
    }

    fn form(kind: FormKind) -> Form {
        Form {
            id: "frmLogin".into(),
            kind,
            questions: Vec::new(),
            message: None,
            error: None,
            banner: None,
        }
    }

    #[test]
    fn questions_are_told_apart() {
        assert!(is_username(&input("username", InputKind::Text, "Username")));
        assert!(!is_username(&input("answer", InputKind::Text, "Answer")));
        let first = input(&["pass", "word"].concat(), InputKind::Password, "Password");
        assert!(!is_code(&form(FormKind::Login), &first));
        assert!(is_code(&form(FormKind::Token), &first));
        assert!(is_code(&form(FormKind::Totp), &first));
        let second = input(
            &["pass", "word#2"].concat(),
            InputKind::Password,
            "Second password",
        );
        assert!(is_code(&form(FormKind::Login), &second));
    }

    #[test]
    fn roles_by_number_or_name() {
        let roles = vec!["Admins".to_string(), "Staff".to_string()];
        assert_eq!(numbered(&roles), "  1. Admins\n  2. Staff");
        assert_eq!(pick("2", &roles), Some(1));
        assert_eq!(pick(" staff ", &roles), Some(1));
        assert_eq!(pick("3", &roles), None);
        assert_eq!(pick("0", &roles), None);
    }

    struct Fake {
        logins: Vec<Result<Session, JuniperError>>,
        pins: Vec<Option<CertFingerprint>>,
        urls: Vec<String>,
        presented: Option<CertInfo>,
    }

    impl JnNet for Fake {
        fn login(
            &mut self,
            url: &str,
            pin: Option<CertFingerprint>,
            _prompter: &mut dyn Prompter,
        ) -> Result<Session, JuniperError> {
            self.pins.push(pin);
            self.urls.push(url.to_string());
            self.logins.remove(0)
        }

        fn certificate(&mut self, _host: &str, _port: u16, _pinned: bool) -> Option<CertInfo> {
            self.presented.clone()
        }
    }

    struct Nobody;
    impl Prompter for Nobody {
        fn answer(&mut self, _form: &Form) -> Result<Vec<(String, Secret)>, JuniperError> {
            Err(JuniperError::Cancelled)
        }
        fn choose(&mut self, _title: &str, _choices: &[String]) -> Result<usize, JuniperError> {
            Err(JuniperError::Cancelled)
        }
    }

    fn session() -> Session {
        Session {
            base: "https://vpn2.example.com".into(),
            cookies: Secret::new("DSID=c"),
            banner: None,
        }
    }

    #[test]
    fn unreachable_servers_are_skipped_and_certificates_asked_once() {
        let profile = JuniperProfile {
            server: "vpn.example.com".into(),
            backup_servers: vec!["vpn2.example.com/staff".into()],
            ..Default::default()
        };
        let mut net = Fake {
            logins: vec![Err(JuniperError::Http("refused".into())), Ok(session())],
            pins: Vec::new(),
            urls: Vec::new(),
            presented: None,
        };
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
            "https://vpn2.example.com"
        );
        assert!(lines.iter().any(|l| l.contains("trying the next server")));
        assert_eq!(
            net.urls,
            ["https://vpn.example.com", "https://vpn2.example.com/staff"]
        );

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
            logins: vec![Err(JuniperError::Http("untrusted".into())), Ok(session())],
            pins: Vec::new(),
            urls: Vec::new(),
            presented: Some(info),
        };
        let outcome = login_any(
            &JuniperProfile {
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

        // What the server turns down is not a reason to try the next one.
        let mut net = Fake {
            logins: vec![Err(JuniperError::Unsupported("Host Checker".into()))],
            pins: Vec::new(),
            urls: Vec::new(),
            presented: None,
        };
        let outcome = login_any(
            &profile,
            &mut net,
            &mut |_| {},
            &mut |_, _, _| Trust::Cancel,
            &mut Nobody,
        );
        assert!(outcome.result.err().unwrap().contains("Host Checker"));
        assert_eq!(net.urls.len(), 1);
    }

    #[test]
    fn the_profile_chooses_realm_and_role() {
        let profile = JuniperProfile {
            server: "vpn.example.com".into(),
            realm: Some("Staff".into()),
            role: Some("  ".into()),
            ..Default::default()
        };
        let c = choices(&profile);
        assert_eq!(c.realm, Some("Staff"));
        assert_eq!(c.role, None);
    }
}
