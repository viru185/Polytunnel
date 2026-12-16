//! Array Networks sign-in on the app side (experimental): the profile's servers in order,
//! certificate trust, the username and password, and the request for the service.

use polytunnel_array::{ArrayError, Session};
use polytunnel_core::Secret;
use polytunnel_core::ipc::{ArrayConnect, Connect, TunnelOptions};
use polytunnel_core::pin::CertFingerprint;
use polytunnel_core::profile::{ArrayProfile, gateway_key, normalize_server};
use polytunnel_http::{CertInfo, Reach};

use crate::auth::Trust;
use crate::connect::CANCELLED;
use crate::connections::Prepared;

/// A finished sign-in.
pub struct ArLogin {
    pub session: Session,
    /// The certificate trusted for the server (saved, or accepted just now).
    pub pin: Option<CertFingerprint>,
}

/// The sign-in's result, and the certificates the user chose to always trust
/// (`(host:port, fingerprint)`), to save in the profile whatever the result.
pub struct ArOutcome {
    pub result: Result<ArLogin, ArrayError>,
    pub always: Vec<(String, CertFingerprint)>,
}

/// What the sign-in and the tunnel send about this computer: its name (or the profile's)
/// and the user agent (the profile's, else Polytunnel's).
pub struct ArClient {
    pub computer: String,
    pub user_agent: String,
}

pub fn client_for(profile: &ArrayProfile, options: &TunnelOptions) -> ArClient {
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
        .unwrap_or_else(polytunnel_array::default_user_agent);
    ArClient {
        computer,
        user_agent,
    }
}

/// The network side of a sign-in, replaced in tests.
pub(crate) trait ArNet {
    /// Signs in to `base`, trusting exactly `pin` when given, else the system.
    fn login(
        &mut self,
        base: &str,
        pin: Option<CertFingerprint>,
        username: &str,
        password: &Secret,
        progress: &mut dyn FnMut(String),
    ) -> Result<Session, ArrayError>;

    /// After a network error: the certificate `host:port` presents, if it is what stood in
    /// the way (see the Fortinet sign-in).
    fn certificate(&mut self, host: &str, port: u16, pinned: bool) -> Option<CertInfo>;
}

/// The real network.
pub(crate) struct Network<'a> {
    pub client: &'a ArClient,
    pub method: Option<&'a str>,
    pub options: &'a TunnelOptions,
}

impl ArNet for Network<'_> {
    fn login(
        &mut self,
        base: &str,
        pin: Option<CertFingerprint>,
        username: &str,
        password: &Secret,
        progress: &mut dyn FnMut(String),
    ) -> Result<Session, ArrayError> {
        let host = polytunnel_core::profile::host_of(base);
        polytunnel_array::login(
            &crate::trace::transport_reach(&Reach::new(pin, self.options, &host)),
            base,
            &self.client.user_agent,
            username,
            password,
            self.method,
            &mut |line| progress(line.to_string()),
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

/// The profile's sign-in method, when it names one.
pub(crate) fn method(profile: &ArrayProfile) -> Option<&str> {
    profile.method.as_deref().filter(|m| !m.trim().is_empty())
}

/// Signs in to the first of the profile's servers that can be reached, in order. A server
/// with a saved certificate is trusted by exactly that one, any other by the system; when a
/// server presents a certificate that is neither, `on_untrusted` decides.
pub(crate) fn login_any(
    profile: &ArrayProfile,
    username: &str,
    password: &Secret,
    net: &mut dyn ArNet,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
) -> ArOutcome {
    let mut always = Vec::new();
    let result = try_servers(
        profile,
        username,
        password,
        net,
        progress,
        on_untrusted,
        &mut always,
    );
    ArOutcome { result, always }
}

fn try_servers(
    profile: &ArrayProfile,
    username: &str,
    password: &Secret,
    net: &mut dyn ArNet,
    progress: &mut dyn FnMut(String),
    on_untrusted: &mut dyn FnMut(&str, &CertInfo, Option<CertFingerprint>) -> Trust,
    always: &mut Vec<(String, CertFingerprint)>,
) -> Result<ArLogin, ArrayError> {
    let servers = profile.servers();
    let mut unreachable: Vec<String> = Vec::new();
    for (i, server) in servers.iter().enumerate() {
        let not_usable =
            |e: polytunnel_core::profile::ProfileError| ArrayError::Http(format!("{server}: {e}"));
        let base = normalize_server(server).map_err(not_usable)?;
        let gateway = gateway_key(server).map_err(not_usable)?;
        let host = base.trim_start_matches("https://").to_string();
        let saved = profile.trusted_cert(&gateway);
        let mut pin = saved;
        let mut asked = false;
        progress(format!("Signing in to {host}..."));
        let error = loop {
            match net.login(&base, pin, username, password, progress) {
                Ok(session) => return Ok(ArLogin { session, pin }),
                Err(ArrayError::Http(e)) if !asked => {
                    let presented = host_port(&base)
                        .and_then(|(h, port)| net.certificate(&h, port, saved.is_some()))
                        .filter(|info| Some(info.fingerprint) != saved);
                    let Some(info) = presented else {
                        break e;
                    };
                    asked = true;
                    match on_untrusted(&gateway, &info, saved) {
                        Trust::Cancel => return Err(ArrayError::Cancelled),
                        Trust::Once => {}
                        Trust::Always => always.push((gateway.clone(), info.fingerprint)),
                    }
                    pin = Some(info.fingerprint);
                    progress(format!(
                        "Signing in to {host}, trusting the certificate you accepted..."
                    ));
                }
                Err(ArrayError::Http(e)) => break e,
                Err(e) => return Err(e),
            }
        };
        if i + 1 < servers.len() {
            progress(format!(
                "{host} cannot be reached ({error}); trying the next server."
            ));
            unreachable.push(host);
        } else if unreachable.is_empty() {
            return Err(ArrayError::Http(error));
        } else {
            return Err(ArrayError::Http(format!(
                "{error} (could not reach {} either)",
                unreachable.join(", ")
            )));
        }
    }
    Err(ArrayError::Http("the profile names no server".into()))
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

/// The sign-in's error for the user.
pub(crate) fn describe(e: &ArrayError) -> String {
    match e {
        ArrayError::Cancelled => CANCELLED.into(),
        e => e.to_string(),
    }
}

/// The service request for a finished sign-in.
pub fn connect_request(
    profile: String,
    login: ArLogin,
    client: &ArClient,
    prepared: &Prepared,
) -> Result<Connect, String> {
    Ok(Connect::Array(Box::new(ArrayConnect {
        profile,
        server: normalize_server(&login.session.base).map_err(|e| e.to_string())?,
        cookies: login.session.cookies,
        server_cert: login.pin,
        computer: client.computer.clone(),
        user_agent: client.user_agent.clone(),
        options: prepared.options.clone(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        logins: Vec<Result<Session, ArrayError>>,
        bases: Vec<String>,
        pins: Vec<Option<CertFingerprint>>,
        presented: Option<CertInfo>,
    }

    impl ArNet for Fake {
        fn login(
            &mut self,
            base: &str,
            pin: Option<CertFingerprint>,
            _username: &str,
            _password: &Secret,
            _progress: &mut dyn FnMut(String),
        ) -> Result<Session, ArrayError> {
            self.bases.push(base.to_string());
            self.pins.push(pin);
            self.logins.remove(0)
        }

        fn certificate(&mut self, _host: &str, _port: u16, _pinned: bool) -> Option<CertInfo> {
            self.presented.clone()
        }
    }

    fn fake(logins: Vec<Result<Session, ArrayError>>, presented: Option<CertInfo>) -> Fake {
        Fake {
            logins,
            bases: Vec::new(),
            pins: Vec::new(),
            presented,
        }
    }

    fn session() -> Session {
        Session {
            base: "https://vpn2.example.com".into(),
            cookies: Secret::new("ANsession1=c"),
        }
    }

    fn password() -> Secret {
        Secret::new(["not", "real"].join("-"))
    }

    #[test]
    fn unreachable_servers_are_skipped_and_certificates_asked_once() {
        let profile = ArrayProfile {
            server: "vpn.example.com".into(),
            backup_servers: vec!["vpn2.example.com:8443".into()],
            ..Default::default()
        };
        let mut net = fake(
            vec![Err(ArrayError::Http("refused".into())), Ok(session())],
            None,
        );
        let mut lines = Vec::new();
        let outcome = login_any(
            &profile,
            "a.user",
            &password(),
            &mut net,
            &mut |l| lines.push(l),
            &mut |_, _, _| Trust::Cancel,
        );
        assert!(outcome.result.is_ok());
        assert!(lines.iter().any(|l| l.contains("trying the next server")));
        assert_eq!(
            net.bases,
            ["https://vpn.example.com", "https://vpn2.example.com:8443"]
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
        let mut net = fake(
            vec![Err(ArrayError::Http("untrusted".into())), Ok(session())],
            Some(info),
        );
        let outcome = login_any(
            &ArrayProfile {
                server: "vpn.example.com".into(),
                ..Default::default()
            },
            "a.user",
            &password(),
            &mut net,
            &mut |_| {},
            &mut |gateway, _, _| {
                assert_eq!(gateway, "vpn.example.com:443");
                Trust::Always
            },
        );
        assert_eq!(outcome.result.ok().unwrap().pin, Some(pin));
        assert_eq!(net.pins, vec![None, Some(pin)]);
        assert_eq!(outcome.always.len(), 1);

        // A refused password is not a reason to try the next server.
        let mut net = fake(vec![Err(ArrayError::AuthFailed("no".into()))], None);
        let outcome = login_any(
            &profile,
            "a.user",
            &password(),
            &mut net,
            &mut |_| {},
            &mut |_, _, _| Trust::Cancel,
        );
        assert!(matches!(outcome.result, Err(ArrayError::AuthFailed(_))));
        assert_eq!(net.bases.len(), 1);
        assert_eq!(describe(&ArrayError::Cancelled), CANCELLED);
    }

    #[test]
    fn the_profiles_method() {
        let mut profile = ArrayProfile::default();
        assert_eq!(method(&profile), None);
        profile.method = Some(" ".into());
        assert_eq!(method(&profile), None);
        profile.method = Some("LocalDB".into());
        assert_eq!(method(&profile), Some("LocalDB"));
    }
}
