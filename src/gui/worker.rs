//! Connecting from the window: the login and the service hand-off run on a background thread;
//! every question (password, code, browser login) comes to the window as a [`Prompt`].

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use polytunnel_anyconnect::AcError;
use polytunnel_anyconnect::auth::{Form, InputKind};
use polytunnel_core::Secret;
use polytunnel_core::ipc;
use polytunnel_core::options::{ConnectionOptions, OtpKind, OtpToken};
use polytunnel_core::pin::CertFingerprint;
use polytunnel_core::profile::{
    AnyConnectProfile, ArrayProfile, F5Profile, FortinetIpsecProfile, FortinetSslProfile,
    GlobalProtectProfile, JuniperProfile, Profile, PulseProfile, normalize_server,
};
use polytunnel_forti::FortiError;
use polytunnel_gp::GpError;
use polytunnel_gp::flow::{self, LoginOptions, PasswordPrompt, PortalSession, Prompter};
use polytunnel_gp::portal::Gateway;
use polytunnel_gp::prelogin::{Interface, SamlRequest};
use polytunnel_gp::sso::{self, SsoResult};
use polytunnel_http::{CertInfo, Reach};
use polytunnel_juniper::JuniperError;
use polytunnel_juniper::login::{Form as JnForm, InputKind as JnInputKind};

use crate::auth::Trust;
use crate::connections::{self, ConnectionDefaults, Prepared};
use crate::gateways::{self, GatewayPrefs};
use crate::keychain::{self, Item, Keychain};
use crate::{browser, callback, connect, ipsec, otp, sysinfo, uri};

const SSO_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// What the sign-in dialog answers.
pub struct Credentials {
    pub username: String,
    pub password: Secret,
    /// "Save password" was ticked.
    pub save: bool,
}

/// A question for the user.
pub enum Prompt {
    Credentials {
        title: String,
        message: Option<String>,
        username_label: String,
        password_label: String,
        username: Option<String>,
        /// The "Save password" box and whether it starts ticked; `None`: no box (nothing
        /// can be saved).
        save: Option<bool>,
        reply: Sender<Option<Credentials>>,
    },
    /// One hidden value: a verification code, a pre-shared key, ...
    Code {
        title: String,
        message: String,
        reply: Sender<Option<Secret>>,
    },
    /// The service's sign-in question (`id`), with all its fields at once; only the secret
    /// ones are hidden.
    Fields {
        title: String,
        message: String,
        /// (label, secret)
        fields: Vec<(String, bool)>,
        reply: Sender<Option<Vec<Secret>>>,
    },
    /// A gateway's certificate is not trusted: trust it once, always, or not at all.
    Certificate {
        /// The gateway, `host:port`.
        server: String,
        info: Box<CertInfo>,
        /// The certificate the profile trusted before, when this one replaces it.
        previous: Option<CertFingerprint>,
        reply: Sender<Trust>,
    },
    /// A browser login is in progress; the window may paste a result into `paste`.
    Browser {
        url: String,
        /// Why the browser could not be opened, if it could not.
        not_opened: Option<String>,
        paste: Sender<String>,
    },
}

pub enum Event {
    Progress(String),
    Prompt(Prompt),
    /// The browser prompt is no longer needed.
    BrowserDone,
    /// What was pasted into the browser prompt is not a login result.
    PasteRejected(String),
    /// The service stopped waiting for the answer to its question (it gave up, or the
    /// connection ended): the question's dialog goes.
    PromptClosed,
    /// The user chose to always trust this certificate on `gateway` (`host:port`): the window
    /// saves it in profile `profile`.
    TrustCertificate {
        profile: String,
        gateway: String,
        fingerprint: CertFingerprint,
    },
    /// The password was saved in (`save`) or removed from the keychain: the window records
    /// that in the profile, with the username when the profile had none.
    SavePassword {
        profile: String,
        username: Option<String>,
        save: bool,
    },
    /// A counter-based authenticator code was used: the profile's counter moves on.
    OtpCounter {
        profile: String,
        counter: u64,
    },
    Finished(Result<String, String>),
}

pub struct Worker {
    pub events: Receiver<Event>,
    cancel: Arc<AtomicBool>,
}

impl Worker {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// Logs in with `profile` and has the service bring the tunnel up.
pub fn start(name: String, profile: Profile, repaint: impl Fn() + Send + 'static) -> Worker {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = cancel.clone();
    thread::spawn(move || {
        let events = Notifier {
            tx,
            repaint: Box::new(repaint),
        };
        let result = run(&name, &profile, &events, &worker_cancel);
        events.send(Event::Finished(result));
    });
    Worker { events: rx, cancel }
}

struct Notifier {
    tx: Sender<Event>,
    repaint: Box<dyn Fn() + Send>,
}

impl Notifier {
    fn send(&self, event: Event) {
        let _ = self.tx.send(event);
        (self.repaint)();
    }

    fn progress(&self, message: impl Into<String>) {
        self.send(Event::Progress(message.into()));
    }
}

fn run(
    name: &str,
    profile: &Profile,
    events: &Notifier,
    cancel: &AtomicBool,
) -> Result<String, String> {
    // A Zscaler profile only sets this user's proxy: no service, no sign-in here.
    if let Profile::Zscaler(p) = profile {
        return crate::zscaler::connect(name, p, &mut |line| events.progress(line), &|| {
            cancel.load(Ordering::SeqCst)
        });
    }
    // Fail early if the service is missing, before any login.
    connect::status()?;
    let defaults = connections::load_defaults();
    let keychain = keychain::native();
    let secrets = SignIn::new(name, profile.options(), &*keychain, events)
        .with_username(profile.username().map(str::to_string));
    let request = match profile {
        Profile::GlobalProtect(p) => login_gp(name, p, events, cancel, &defaults, &secrets)?,
        Profile::FortinetSsl(p) => login_fortinet(name, p, events, &defaults, &secrets)?,
        Profile::FortinetIpsec(p) => ipsec_request(name, p, events, &defaults, &secrets)?,
        Profile::AnyConnect(p) => login_anyconnect(name, p, events, &defaults, &secrets)?,
        Profile::Zscaler(_) => unreachable!("connected above"),
        Profile::F5(p) => login_f5(name, p, events, &defaults, &secrets)?,
        Profile::Pulse(p) => login_pulse(name, p, events, &defaults, &secrets)?,
        Profile::Juniper(p) => login_juniper(name, p, events, &defaults, &secrets)?,
        Profile::Array(p) => login_array(name, p, events, &defaults, &secrets)?,
    };
    if cancel.load(Ordering::SeqCst) {
        return Err("cancelled".into());
    }
    crate::zscaler::off_for_tunnel(&mut |line| events.progress(line));
    connect::send_connect(request)?;
    events.progress("Bringing the tunnel up...");
    let status = connect::wait_connected(
        &|| cancel.load(Ordering::SeqCst),
        &mut |_| {},
        &mut |prompt| {
            // A one-field question is the code the token gives: answered once by itself.
            if let [field] = prompt.fields.as_slice()
                && let Some(code) = secrets.code()
            {
                events.progress(format!(
                    "Answering '{}' with the saved token...",
                    field.label
                ));
                return Ok(vec![code]);
            }
            answer_prompt(prompt, events)
        },
    )?;
    secrets.signed_in();
    Ok(connect::describe(&status))
}

/// The profile's saved secrets for one sign-in: the saved password (used once, without
/// asking), the authenticator token (fills one code question by itself), and whether to save
/// what the user types.
struct SignIn<'a> {
    name: &'a str,
    keychain: &'a dyn Keychain,
    events: &'a Notifier,
    /// The saved password, until it is used.
    saved: RefCell<Option<Secret>>,
    /// The saved password was sent.
    used_saved: RefCell<bool>,
    profile_saves: bool,
    profile_username: Option<String>,
    /// The "Save password" box (`None`: no keychain to save in).
    save_box: Option<bool>,
    /// What the user typed and whether to save it, for after a successful sign-in.
    typed: RefCell<Option<(String, Secret, bool)>>,
    token: RefCell<Option<(Secret, OtpToken)>>,
}

impl<'a> SignIn<'a> {
    fn new(
        name: &'a str,
        o: &ConnectionOptions,
        keychain: &'a dyn Keychain,
        events: &'a Notifier,
    ) -> Self {
        let can_save = keychain.available().is_ok();
        let saved = (o.save_password && can_save)
            .then(|| keychain::load(keychain, name, Item::Password))
            .flatten();
        let token = o
            .otp
            .clone()
            .and_then(|t| keychain::load(keychain, name, Item::Otp).map(|s| (s, t)));
        SignIn {
            name,
            keychain,
            events,
            saved: RefCell::new(saved),
            used_saved: RefCell::new(false),
            profile_saves: o.save_password,
            profile_username: None,
            save_box: can_save.then_some(o.save_password),
            typed: RefCell::new(None),
            token: RefCell::new(token),
        }
    }

    fn with_username(mut self, username: Option<String>) -> Self {
        self.profile_username = username.filter(|u| !u.trim().is_empty());
        self
    }

    /// The saved password for `username` (the profile's), the first time only.
    fn saved_for(&self, username: Option<&str>) -> Option<(String, Secret)> {
        let username = username.filter(|u| !u.trim().is_empty())?.to_string();
        let password = self.saved.borrow_mut().take()?;
        *self.used_saved.borrow_mut() = true;
        Some((username, password))
    }

    /// Asks in the sign-in dialog; remembers the answer to save it after signing in.
    fn ask(
        &self,
        title: String,
        message: Option<String>,
        labels: (&str, &str),
        username: Option<String>,
    ) -> Option<(String, Secret)> {
        let (reply, answer) = mpsc::channel();
        self.events.send(Event::Prompt(Prompt::Credentials {
            title,
            message,
            username_label: labels.0.to_string(),
            password_label: labels.1.to_string(),
            username,
            save: self.save_box,
            reply,
        }));
        let typed = answer.recv().ok().flatten()?;
        *self.typed.borrow_mut() = Some((
            typed.username.clone(),
            Secret::new(typed.password.expose()),
            typed.save,
        ));
        Some((typed.username, typed.password))
    }

    /// The server turned the sign-in down: a saved password that was sent is wrong now.
    /// Returns the message for asking again.
    fn rejected(&self) -> String {
        if std::mem::take(&mut *self.used_saved.borrow_mut()) {
            let _ = keychain::remove(self.keychain, self.name, Item::Password);
            "!Your saved password wasn't accepted. Enter the new one.".into()
        } else {
            "!That username or password wasn't accepted. Check them and try again.".into()
        }
    }

    /// The token's code, the first time only.
    fn code(&self) -> Option<Secret> {
        let (secret, token) = self.token.borrow_mut().take()?;
        match otp::code_now(&secret, &token) {
            Ok(code) => {
                if token.kind == OtpKind::Hotp {
                    self.events.send(Event::OtpCounter {
                        profile: self.name.to_string(),
                        counter: token.counter + 1,
                    });
                }
                Some(Secret::new(code))
            }
            Err(e) => {
                self.events
                    .progress(format!("The saved authenticator token can't be used: {e}"));
                None
            }
        }
    }

    /// After a successful sign-in: saves (or forgets) the password the user typed.
    fn signed_in(&self) {
        let Some((username, password, save)) = self.typed.borrow_mut().take() else {
            return;
        };
        if self.save_box.is_none() {
            return;
        }
        let username = self
            .profile_username
            .is_none()
            .then(|| username.trim().to_string())
            .filter(|u| !u.is_empty());
        if save {
            match keychain::store(self.keychain, self.name, Item::Password, &password) {
                Ok(()) => self.events.send(Event::SavePassword {
                    profile: self.name.to_string(),
                    username,
                    save: true,
                }),
                Err(e) => self
                    .events
                    .progress(format!("The password could not be saved: {e}")),
            }
        } else if self.profile_saves {
            let _ = keychain::remove(self.keychain, self.name, Item::Password);
            self.events.send(Event::SavePassword {
                profile: self.name.to_string(),
                username: None,
                save: false,
            });
        }
    }
}

/// The profile's connection settings, asking for the client certificate's password when it
/// has one that isn't saved.
fn prepare(
    name: &str,
    host: &str,
    o: &ConnectionOptions,
    defaults: &ConnectionDefaults,
    keychain: &dyn Keychain,
    events: &Notifier,
) -> Result<Prepared, String> {
    let password = if connections::needs_cert_password(name, o, keychain) {
        Some(
            ask_hidden(
                events,
                "Certificate password".into(),
                format!("The password of {name}'s sign-in certificate."),
            )
            .ok_or("cancelled")?,
        )
    } else {
        None
    };
    connections::prepare(name, host, o, defaults, keychain, password)
}

/// Asks one hidden value in the window; `None` when the user cancels.
fn ask_hidden(events: &Notifier, title: String, message: String) -> Option<Secret> {
    let (reply, answer) = mpsc::channel();
    events.send(Event::Prompt(Prompt::Code {
        title,
        message,
        reply,
    }));
    answer.recv().ok().flatten()
}

/// The service needs more sign-in input (a one-time code, ...): one dialog with every field.
fn answer_prompt(prompt: &ipc::Prompt, events: &Notifier) -> Result<Vec<Secret>, String> {
    let (reply, answer) = mpsc::channel();
    let message = prompt.message.clone().unwrap_or_else(|| {
        let labels: Vec<String> = prompt
            .fields
            .iter()
            .map(|f| f.label.to_lowercase())
            .collect();
        format!("The gateway asks for your {}.", labels.join(" and "))
    });
    events.send(Event::Prompt(Prompt::Fields {
        title: "The gateway needs more sign-in details".into(),
        message,
        fields: prompt
            .fields
            .iter()
            .map(|f| (f.label.clone(), f.secret))
            .collect(),
        reply,
    }));
    loop {
        match answer.recv_timeout(Duration::from_millis(500)) {
            Ok(Some(values)) => return Ok(values),
            Ok(None) | Err(RecvTimeoutError::Disconnected) => {
                return Err(connect::CANCELLED.to_string());
            }
            Err(RecvTimeoutError::Timeout) => {
                let waiting = matches!(
                    connect::status(),
                    Ok(ipc::Status::NeedsInput { prompt: p, .. }) if p.id == prompt.id
                );
                if !waiting {
                    events.send(Event::PromptClosed);
                    return Err(connect::PROMPT_GONE.to_string());
                }
            }
        }
    }
}

fn ipsec_request(
    name: &str,
    p: &FortinetIpsecProfile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let server = ipsec::server_host(p)?;
    let options = ipsec::tunnel_options(&p.options, defaults)?;
    let psk = if ipsec::needs_psk(p) {
        ask_hidden(
            events,
            "Pre-shared key".into(),
            format!("The pre-shared key of the IPsec tunnel to {server}."),
        )
        .ok_or("cancelled")?
    } else {
        Secret::new("")
    };
    let xauth = if ipsec::needs_login(p) {
        let saved = secrets.saved_for(p.username.as_deref());
        Some(match saved {
            Some(login) => login,
            None => secrets
                .ask(
                    format!("Sign in to {server}"),
                    None,
                    ("Username", "Password"),
                    p.username.clone(),
                )
                .ok_or("cancelled")?,
        })
    } else {
        None
    };
    events.progress(format!("Negotiating IPsec with {server}..."));
    ipsec::connect_request(name.to_string(), p, ipsec::Secrets { psk, xauth }, options)
}

fn login_gp(
    name: &str,
    p: &GlobalProtectProfile,
    events: &Notifier,
    cancel: &AtomicBool,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let portal_host = polytunnel_core::profile::host_of(&p.portal);
    let prepared = prepare(
        name,
        &portal_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let mut client = sysinfo::client_info(p.client_os, p.client_version.clone());
    if let Some(name) = p.options.hostname.clone().filter(|h| !h.trim().is_empty()) {
        client.computer = name;
    }
    let options = LoginOptions {
        portal: p.portal.clone(),
        username: p.username.clone(),
        gateway: p.gateway.clone(),
        default_browser: true,
    };
    let mut prompter = GuiPrompter {
        events,
        cancel,
        secrets,
        rejected_message: None,
        answered: false,
        embedded: p.embedded_login == Some(true),
        listener: None,
        prefs: GatewayPrefs {
            preferred: p.preferred_gateway.clone(),
            policy: p.gateway_selection.unwrap_or_default(),
            method: p.probe.unwrap_or_default(),
        },
    };
    let transport =
        crate::trace::transport_reach(&Reach::new(None, &prepared.options, &portal_host));
    // A rejected sign-in asks again (up to three times) with the reason in the dialog.
    let mut tries = 0;
    let result = loop {
        tries += 1;
        match flow::login(&transport, &client, &options, &mut prompter) {
            Ok(result) => break result,
            Err(e) if tries < 3 && rejected(&e.to_string()) => {
                events.progress(format!("The portal rejected the sign-in: {e}"));
                prompter.rejected_message = Some(secrets.rejected());
                prompter.answered = false;
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    let version = polytunnel_gp::client::announced_version(
        p.client_version.as_deref(),
        result.config.version.as_deref(),
    );
    Ok(connect::gp_connect(
        name.to_string(),
        client,
        result.session,
        version,
        &prepared,
    ))
}

fn login_fortinet(
    name: &str,
    p: &FortinetSslProfile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let first = normalize_server(&p.server).map_err(|e| e.to_string())?;
    // A rejected sign-in asks again (up to three times) with the reason in the dialog.
    let host = first.trim_start_matches("https://").to_string();
    let bare_host = polytunnel_core::profile::host_of(&first);
    let prepared = prepare(
        name,
        &bare_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let mut message: Option<String> = Some(host);
    let mut username_shown = p.username.clone();
    let mut tries = 0;
    let mut strict_refusal: Option<String> = None;
    let session = loop {
        tries += 1;
        let (username, password) = match secrets.saved_for(username_shown.as_deref()) {
            Some(login) => login,
            None => secrets
                .ask(
                    format!("Sign in to {name}"),
                    message.clone(),
                    ("Username", "Password"),
                    username_shown.clone(),
                )
                .ok_or("cancelled")?,
        };
        username_shown = Some(username.clone());
        let outcome = crate::auth::forti_login_any(
            p,
            &username,
            &password,
            &prepared.options,
            &mut |line| events.progress(line),
            &mut |gateway, info, previous| {
                if defaults.strict_certificates {
                    strict_refusal = Some(format!(
                        "the certificate of {gateway} is not trusted, and Settings > Only \
                         trust known certificates is on"
                    ));
                    return Trust::Cancel;
                }
                let (reply, answer) = mpsc::channel();
                events.send(Event::Prompt(Prompt::Certificate {
                    server: gateway.to_string(),
                    info: Box::new(info.clone()),
                    previous,
                    reply,
                }));
                // The dialog gone without an answer (the window closed): no.
                answer.recv().unwrap_or(Trust::Cancel)
            },
            &mut |challenge| {
                let push = challenge
                    .token_info
                    .as_deref()
                    .is_some_and(|t| t.contains("push"));
                if !push && let Some(code) = secrets.code() {
                    events.progress("Answering the code question with the saved token...");
                    return Ok(code);
                }
                let (reply, answer) = mpsc::channel();
                let mut message = challenge
                    .message
                    .clone()
                    .unwrap_or_else(|| "Enter the code from your token.".into());
                if challenge
                    .token_info
                    .as_deref()
                    .is_some_and(|t| t.contains("push"))
                {
                    message.push_str("\n(Approve the push notification, then press OK.)");
                }
                events.send(Event::Prompt(Prompt::Code {
                    title: "Verification code".into(),
                    message,
                    reply,
                }));
                answer.recv().ok().flatten().ok_or(FortiError::Cancelled)
            },
        );
        for (gateway, fingerprint) in outcome.always {
            events.send(Event::TrustCertificate {
                profile: name.to_string(),
                gateway,
                fingerprint,
            });
        }
        match outcome.result {
            Ok(session) => break session,
            Err(e) if tries < 3 && rejected(&e) => {
                events.progress(format!("The gateway rejected the sign-in: {e}"));
                message = Some(secrets.rejected());
            }
            Err(e) => return Err(strict_refusal.take().unwrap_or(e)),
        }
    };
    Ok(connect::forti_connect(
        name.to_string(),
        session.base,
        session.cookie,
        session.pin,
        prepared.options,
    ))
}

fn login_anyconnect(
    name: &str,
    p: &AnyConnectProfile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let first = normalize_server(&p.server).map_err(|e| e.to_string())?;
    let bare_host = polytunnel_core::profile::host_of(&first);
    let prepared = prepare(
        name,
        &bare_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let client = crate::anyconnect::client_for(p, &prepared.options);
    let mut net = crate::anyconnect::Network {
        client: &client,
        group: p.group.as_deref().filter(|g| !g.trim().is_empty()),
        options: &prepared.options,
    };
    let mut prompter = AcPrompter {
        name,
        events,
        secrets,
        username: p.username.clone().filter(|u| !u.trim().is_empty()),
        password_sent: false,
    };
    let mut strict_refusal: Option<String> = None;
    let outcome = crate::anyconnect::login_any(
        p,
        &mut net,
        &mut |line| events.progress(line),
        &mut |gateway, info, previous| {
            if defaults.strict_certificates {
                strict_refusal = Some(format!(
                    "the certificate of {gateway} is not trusted, and Settings > Only trust \
                     known certificates is on"
                ));
                return Trust::Cancel;
            }
            let (reply, answer) = mpsc::channel();
            events.send(Event::Prompt(Prompt::Certificate {
                server: gateway.to_string(),
                info: Box::new(info.clone()),
                previous,
                reply,
            }));
            answer.recv().unwrap_or(Trust::Cancel)
        },
        &mut prompter,
    );
    for (gateway, fingerprint) in outcome.always {
        events.send(Event::TrustCertificate {
            profile: name.to_string(),
            gateway,
            fingerprint,
        });
    }
    let login = outcome
        .result
        .map_err(|e| strict_refusal.take().unwrap_or(e))?;
    if let Some(banner) = &login.session.banner {
        events.progress(banner.clone());
    }
    Ok(crate::anyconnect::connect_request(
        name.to_string(),
        login,
        &client,
        &prepared,
    ))
}

/// Answers AnyConnect sign-in forms in the window: username and password in the sign-in
/// dialog (or the saved password), a code from the saved token or the code dialog, anything
/// else in one dialog with every field.
struct AcPrompter<'a> {
    name: &'a str,
    events: &'a Notifier,
    secrets: &'a SignIn<'a>,
    username: Option<String>,
    /// A password went in during this sign-in.
    password_sent: bool,
}

impl polytunnel_anyconnect::Prompter for AcPrompter<'_> {
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, AcError> {
        use crate::anyconnect::{form_message, is_code, is_username};
        let questions: Vec<_> = form.questions().collect();
        let mut message = form_message(form);
        let user = questions.iter().position(|i| is_username(i));
        let password = questions
            .iter()
            .position(|i| i.kind == InputKind::Password && !is_code(i, self.password_sent));
        if let Some(password) = password
            && questions.len() <= 2
            && (user.is_some() || questions.len() == 1)
        {
            let turned_down = form.error.is_some() && self.password_sent;
            if turned_down {
                message = Some(self.secrets.rejected());
            }
            let saved = if turned_down {
                None
            } else {
                self.secrets.saved_for(self.username.as_deref())
            };
            let (username, secret) = match saved {
                Some(login) => login,
                None => self
                    .secrets
                    .ask(
                        format!("Sign in to {}", self.name),
                        message,
                        (
                            user.map_or("Username", |u| questions[u].label.trim_end_matches(':')),
                            questions[password].label.trim_end_matches(':'),
                        ),
                        self.username.clone(),
                    )
                    .ok_or(AcError::Cancelled)?,
            };
            self.username = Some(username.clone());
            self.password_sent = true;
            let mut answers = vec![(questions[password].name.clone(), secret)];
            if let Some(user) = user {
                answers.push((questions[user].name.clone(), Secret::new(username)));
            }
            return Ok(answers);
        }
        if let [code] = questions.as_slice()
            && code.kind == InputKind::Password
        {
            if form.error.is_none()
                && let Some(value) = self.secrets.code()
            {
                self.events
                    .progress("Answering the code question with the saved token...");
                return Ok(vec![(code.name.clone(), value)]);
            }
            let text = message.unwrap_or_else(|| code.label.trim_end_matches(':').to_string());
            let value = ask_hidden(self.events, "Verification code".into(), text)
                .ok_or(AcError::Cancelled)?;
            return Ok(vec![(code.name.clone(), value)]);
        }
        // Anything else: one dialog with every question.
        let (reply, answer) = mpsc::channel();
        self.events.send(Event::Prompt(Prompt::Fields {
            title: form
                .title
                .clone()
                .unwrap_or_else(|| "The server needs more sign-in details".into()),
            message: message.unwrap_or_else(|| "Answer the server's questions.".into()),
            fields: questions
                .iter()
                .map(|i| {
                    (
                        i.label.trim_end_matches(':').to_string(),
                        i.kind == InputKind::Password,
                    )
                })
                .collect(),
            reply,
        }));
        let values = answer.recv().ok().flatten().ok_or(AcError::Cancelled)?;
        if questions.iter().any(|i| i.kind == InputKind::Password) {
            self.password_sent = true;
        }
        Ok(questions
            .iter()
            .zip(values)
            .map(|(i, v)| (i.name.clone(), v))
            .collect())
    }

    fn progress(&mut self, line: &str) {
        self.events.progress(line.to_string());
    }
}

fn login_f5(
    name: &str,
    p: &F5Profile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let first = normalize_server(&p.server).map_err(|e| e.to_string())?;
    let bare_host = polytunnel_core::profile::host_of(&first);
    let prepared = prepare(
        name,
        &bare_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let mut net = crate::f5::Network {
        domain: p.domain.as_deref().filter(|d| !d.trim().is_empty()),
        options: &prepared.options,
    };
    let mut prompter = F5Prompter {
        name,
        events,
        secrets,
        username: p.username.clone().filter(|u| !u.trim().is_empty()),
        password_sent: false,
    };
    let mut strict_refusal: Option<String> = None;
    let outcome = crate::f5::login_any(
        p,
        &mut net,
        &mut |line| events.progress(line),
        &mut |gateway, info, previous| {
            if defaults.strict_certificates {
                strict_refusal = Some(format!(
                    "the certificate of {gateway} is not trusted, and Settings > Only trust \
                     known certificates is on"
                ));
                return Trust::Cancel;
            }
            let (reply, answer) = mpsc::channel();
            events.send(Event::Prompt(Prompt::Certificate {
                server: gateway.to_string(),
                info: Box::new(info.clone()),
                previous,
                reply,
            }));
            answer.recv().unwrap_or(Trust::Cancel)
        },
        &mut prompter,
    );
    for (gateway, fingerprint) in outcome.always {
        events.send(Event::TrustCertificate {
            profile: name.to_string(),
            gateway,
            fingerprint,
        });
    }
    let login = outcome
        .result
        .map_err(|e| strict_refusal.take().unwrap_or(e))?;
    Ok(crate::f5::connect_request(
        name.to_string(),
        p,
        login,
        &prepared,
    ))
}

/// Answers F5 BIG-IP sign-in pages in the window, like [`AcPrompter`]: username and password
/// in the sign-in dialog (or the saved password), a code from the saved token or the code
/// dialog, anything else in one dialog with every field.
struct F5Prompter<'a> {
    name: &'a str,
    events: &'a Notifier,
    secrets: &'a SignIn<'a>,
    username: Option<String>,
    /// A password went in during this sign-in.
    password_sent: bool,
}

impl polytunnel_f5::Prompter for F5Prompter<'_> {
    fn answer(
        &mut self,
        form: &polytunnel_f5::form::Form,
    ) -> Result<Vec<(String, Secret)>, polytunnel_f5::F5Error> {
        use crate::f5::{form_message, is_code, is_username};
        use polytunnel_f5::F5Error;
        use polytunnel_f5::form::InputKind;
        let questions: Vec<_> = form.questions().collect();
        let mut message = form_message(form);
        let user = questions.iter().position(|i| is_username(i));
        let password = questions
            .iter()
            .position(|i| i.kind == InputKind::Password && !is_code(i, self.password_sent));
        if let Some(password) = password
            && questions.len() <= 2
            && (user.is_some() || questions.len() == 1)
        {
            let turned_down = form.error.is_some() && self.password_sent;
            if turned_down {
                message = Some(self.secrets.rejected());
            }
            let saved = if turned_down {
                None
            } else {
                self.secrets.saved_for(self.username.as_deref())
            };
            let (username, secret) = match saved {
                Some(login) => login,
                None => self
                    .secrets
                    .ask(
                        format!("Sign in to {}", self.name),
                        message,
                        (
                            user.map_or("Username", |u| questions[u].label.trim_end_matches(':')),
                            questions[password].label.trim_end_matches(':'),
                        ),
                        self.username.clone(),
                    )
                    .ok_or(F5Error::Cancelled)?,
            };
            self.username = Some(username.clone());
            self.password_sent = true;
            let mut answers = vec![(questions[password].name.clone(), secret)];
            if let Some(user) = user {
                answers.push((questions[user].name.clone(), Secret::new(username)));
            }
            return Ok(answers);
        }
        if let [code] = questions.as_slice()
            && code.kind == InputKind::Password
        {
            if form.error.is_none()
                && let Some(value) = self.secrets.code()
            {
                self.events
                    .progress("Answering the code question with the saved token...");
                return Ok(vec![(code.name.clone(), value)]);
            }
            let text = message.unwrap_or_else(|| code.label.trim_end_matches(':').to_string());
            let value = ask_hidden(self.events, "Verification code".into(), text)
                .ok_or(F5Error::Cancelled)?;
            return Ok(vec![(code.name.clone(), value)]);
        }
        // Anything else: one dialog with every question.
        let (reply, answer) = mpsc::channel();
        self.events.send(Event::Prompt(Prompt::Fields {
            title: form
                .title
                .clone()
                .unwrap_or_else(|| "The server needs more sign-in details".into()),
            message: message.unwrap_or_else(|| "Answer the server's questions.".into()),
            fields: questions
                .iter()
                .map(|i| {
                    (
                        i.label.trim_end_matches(':').to_string(),
                        i.kind == InputKind::Password,
                    )
                })
                .collect(),
            reply,
        }));
        let values = answer.recv().ok().flatten().ok_or(F5Error::Cancelled)?;
        if questions.iter().any(|i| i.kind == InputKind::Password) {
            self.password_sent = true;
        }
        Ok(questions
            .iter()
            .zip(values)
            .map(|(i, v)| (i.name.clone(), v))
            .collect())
    }

    fn progress(&mut self, line: &str) {
        self.events.progress(line.to_string());
    }
}

fn login_pulse(
    name: &str,
    p: &PulseProfile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let first = normalize_server(&p.server).map_err(|e| e.to_string())?;
    let bare_host = polytunnel_core::profile::host_of(&first);
    let prepared = prepare(
        name,
        &bare_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let client = crate::pulse::client_for(p, &prepared.options);
    let mut net = crate::pulse::Network {
        client: &client,
        preset: crate::pulse::preset(p),
        options: &prepared.options,
    };
    let mut prompter = PulsePrompter {
        name,
        events,
        secrets,
        username: p.username.clone().filter(|u| !u.trim().is_empty()),
        password_sent: false,
    };
    let mut strict_refusal: Option<String> = None;
    let outcome = crate::pulse::login_any(
        p,
        &mut net,
        &mut |line| events.progress(line),
        &mut |gateway, info, previous| {
            if defaults.strict_certificates {
                strict_refusal = Some(format!(
                    "the certificate of {gateway} is not trusted, and Settings > Only trust \
                     known certificates is on"
                ));
                return Trust::Cancel;
            }
            let (reply, answer) = mpsc::channel();
            events.send(Event::Prompt(Prompt::Certificate {
                server: gateway.to_string(),
                info: Box::new(info.clone()),
                previous,
                reply,
            }));
            answer.recv().unwrap_or(Trust::Cancel)
        },
        &mut prompter,
    );
    for (gateway, fingerprint) in outcome.always {
        events.send(Event::TrustCertificate {
            profile: name.to_string(),
            gateway,
            fingerprint,
        });
    }
    let login = outcome
        .result
        .map_err(|e| strict_refusal.take().unwrap_or(e))?;
    Ok(crate::pulse::connect_request(
        name.to_string(),
        login,
        &client,
        &prepared,
    ))
}

/// Answers Pulse sign-in questions in the window: username and password in the sign-in
/// dialog (or the saved password), a code from the saved token or the code dialog, and the
/// realm, role or session to end in a dialog that lists them.
struct PulsePrompter<'a> {
    name: &'a str,
    events: &'a Notifier,
    secrets: &'a SignIn<'a>,
    username: Option<String>,
    /// The first password went in during this sign-in.
    password_sent: bool,
}

impl PulsePrompter<'_> {
    /// One dialog with these fields; `None` when the user cancels.
    fn fields(
        &self,
        title: &str,
        message: String,
        fields: Vec<(String, bool)>,
    ) -> Option<Vec<Secret>> {
        let (reply, answer) = mpsc::channel();
        self.events.send(Event::Prompt(Prompt::Fields {
            title: title.into(),
            message,
            fields,
            reply,
        }));
        answer.recv().ok().flatten()
    }
}

impl polytunnel_pulse::Prompter for PulsePrompter<'_> {
    fn ask(
        &mut self,
        question: &polytunnel_pulse::Question,
    ) -> Result<polytunnel_pulse::Answer, polytunnel_pulse::PulseError> {
        use polytunnel_pulse::{Answer, PulseError, Question};
        let cancelled = || PulseError::Cancelled;
        match question {
            Question::Realm { choices } | Question::Role { choices } => {
                let (title, what) = match question {
                    Question::Realm { .. } => ("Choose a realm", "realm"),
                    _ => ("Choose a role", "role"),
                };
                let message = format!(
                    "{}\nType its number or name.",
                    crate::pulse::choices_text(what, choices)
                );
                let label = if what == "realm" { "Realm" } else { "Role" };
                let values = self
                    .fields(title, message, vec![(label.into(), false)])
                    .ok_or_else(cancelled)?;
                let value = values.first().map(|v| v.expose().trim().to_string());
                value
                    .filter(|v| !v.is_empty())
                    .map(Answer::Choice)
                    .ok_or_else(cancelled)
            }
            Question::Session { sessions } => {
                let values = self
                    .fields(
                        "Too many sessions",
                        crate::pulse::sessions_text(sessions),
                        vec![("Session number".into(), false)],
                    )
                    .ok_or_else(cancelled)?;
                let typed = values.first().map(|v| v.expose().to_string());
                let typed = typed.unwrap_or_default();
                crate::pulse::pick_session(sessions, &typed)
                    .map(Answer::EndSession)
                    .ok_or_else(|| {
                        PulseError::AuthFailed(format!("there is no session {}", typed.trim()))
                    })
            }
            Question::Password(c) if !c.second => {
                let turned_down = c.retry && self.password_sent;
                let message = if turned_down {
                    Some(self.secrets.rejected())
                } else {
                    c.message.clone()
                };
                let saved = if turned_down {
                    None
                } else {
                    self.secrets.saved_for(self.username.as_deref())
                };
                self.password_sent = true;
                let title = format!("Sign in to {}", self.name);
                if !c.username {
                    // The server knows who: only the password.
                    let secret = match saved {
                        Some((_, password)) => password,
                        None => ask_hidden(
                            self.events,
                            title,
                            // Only the sign-in dialog marks a rejection with "!".
                            message.map_or_else(
                                || c.secret_label.clone(),
                                |m| m.trim_start_matches('!').to_string(),
                            ),
                        )
                        .ok_or_else(cancelled)?,
                    };
                    return Ok(Answer::Login {
                        username: None,
                        secret,
                    });
                }
                let (username, secret) = match saved {
                    Some(login) => login,
                    None => self
                        .secrets
                        .ask(
                            title,
                            message,
                            (&c.username_label, &c.secret_label),
                            self.username.clone(),
                        )
                        .ok_or_else(cancelled)?,
                };
                self.username = Some(username.clone());
                Ok(Answer::Login {
                    username: Some(username),
                    secret,
                })
            }
            // A code, or the second password of a two-step sign-in.
            Question::Password(c) | Question::Code(c) => {
                if c.username {
                    let message = c
                        .message
                        .clone()
                        .unwrap_or_else(|| "The server asks for a second sign-in.".into());
                    let values = self
                        .fields(
                            "Second sign-in",
                            message,
                            vec![
                                (c.username_label.clone(), false),
                                (c.secret_label.clone(), true),
                            ],
                        )
                        .ok_or_else(cancelled)?;
                    let mut values = values.into_iter();
                    let (Some(username), Some(secret)) = (values.next(), values.next()) else {
                        return Err(cancelled());
                    };
                    return Ok(Answer::Login {
                        username: Some(username.expose().trim().to_string()),
                        secret,
                    });
                }
                if !c.retry
                    && let Some(code) = self.secrets.code()
                {
                    self.events
                        .progress("Answering the code question with the saved token...");
                    return Ok(Answer::Login {
                        username: None,
                        secret: code,
                    });
                }
                let text = match (&c.message, c.retry) {
                    (_, true) => "That code wasn't accepted. Enter a new one.".to_string(),
                    (Some(m), false) => m.clone(),
                    (None, false) => c.secret_label.clone(),
                };
                let secret = ask_hidden(self.events, "Verification code".into(), text)
                    .ok_or_else(cancelled)?;
                Ok(Answer::Login {
                    username: None,
                    secret,
                })
            }
        }
    }

    fn progress(&mut self, line: &str) {
        self.events.progress(line.to_string());
    }
}

fn login_juniper(
    name: &str,
    p: &JuniperProfile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let first = normalize_server(&p.server).map_err(|e| e.to_string())?;
    let bare_host = polytunnel_core::profile::host_of(&first);
    let prepared = prepare(
        name,
        &bare_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let client = crate::juniper::client_for(p, &prepared.options);
    let mut net = crate::juniper::Network {
        client: &client,
        choices: crate::juniper::choices(p),
        options: &prepared.options,
    };
    let mut prompter = JnPrompter {
        name,
        events,
        secrets,
        username: p.username.clone().filter(|u| !u.trim().is_empty()),
    };
    let mut strict_refusal: Option<String> = None;
    let outcome = crate::juniper::login_any(
        p,
        &mut net,
        &mut |line| events.progress(line),
        &mut |gateway, info, previous| {
            if defaults.strict_certificates {
                strict_refusal = Some(format!(
                    "the certificate of {gateway} is not trusted, and Settings > Only trust \
                     known certificates is on"
                ));
                return Trust::Cancel;
            }
            let (reply, answer) = mpsc::channel();
            events.send(Event::Prompt(Prompt::Certificate {
                server: gateway.to_string(),
                info: Box::new(info.clone()),
                previous,
                reply,
            }));
            answer.recv().unwrap_or(Trust::Cancel)
        },
        &mut prompter,
    );
    for (gateway, fingerprint) in outcome.always {
        events.send(Event::TrustCertificate {
            profile: name.to_string(),
            gateway,
            fingerprint,
        });
    }
    let login = outcome
        .result
        .map_err(|e| strict_refusal.take().unwrap_or(e))?;
    if let Some(banner) = &login.session.banner {
        events.progress(banner.clone());
    }
    crate::juniper::connect_request(name.to_string(), login, &client, &prepared)
}

/// Answers Juniper sign-in pages in the window: username and password in the sign-in dialog
/// (or the saved password), a code from the saved token or the code dialog, a role from a
/// numbered list, anything else in one dialog with every field.
struct JnPrompter<'a> {
    name: &'a str,
    events: &'a Notifier,
    secrets: &'a SignIn<'a>,
    username: Option<String>,
}

impl JnPrompter<'_> {
    /// A one-time code: the saved token's (when `use_saved`), else asked.
    fn code(
        &self,
        label: &str,
        message: Option<String>,
        use_saved: bool,
    ) -> Result<Secret, JuniperError> {
        if use_saved && let Some(value) = self.secrets.code() {
            self.events
                .progress("Answering the code question with the saved token...");
            return Ok(value);
        }
        let text = message.unwrap_or_else(|| label.to_string());
        ask_hidden(self.events, "Verification code".into(), text).ok_or(JuniperError::Cancelled)
    }
}

impl polytunnel_juniper::Prompter for JnPrompter<'_> {
    fn answer(&mut self, form: &JnForm) -> Result<Vec<(String, Secret)>, JuniperError> {
        use crate::juniper::{form_message, is_code, is_username};
        if let Some(banner) = &form.banner {
            self.events.progress(banner.clone());
        }
        let questions = &form.questions;
        let mut message = form_message(form);
        let user = questions.iter().position(is_username);
        let password = questions
            .iter()
            .position(|i| i.kind == JnInputKind::Password && !is_code(form, i));
        let codes: Vec<usize> = (0..questions.len())
            .filter(|&n| is_code(form, &questions[n]))
            .collect();
        let others = questions.len()
            - usize::from(user.is_some())
            - usize::from(password.is_some())
            - codes.len();
        if let Some(password) = password
            && others == 0
            && codes.len() <= 1
        {
            let turned_down = form.error.is_some();
            if turned_down {
                message = Some(self.secrets.rejected());
            }
            let saved = if turned_down {
                None
            } else {
                self.secrets.saved_for(self.username.as_deref())
            };
            let (username, secret) = match saved {
                Some(login) => login,
                None => self
                    .secrets
                    .ask(
                        format!("Sign in to {}", self.name),
                        message,
                        (
                            user.map_or("Username", |u| questions[u].label.as_str()),
                            questions[password].label.as_str(),
                        ),
                        self.username.clone(),
                    )
                    .ok_or(JuniperError::Cancelled)?,
            };
            self.username = Some(username.clone());
            let mut answers = vec![(questions[password].name.clone(), secret)];
            if let Some(user) = user {
                answers.push((questions[user].name.clone(), Secret::new(username)));
            }
            if let Some(&code) = codes.first() {
                let label = &questions[code].label;
                answers.push((
                    questions[code].name.clone(),
                    self.code(label, None, !turned_down)?,
                ));
            }
            return Ok(answers);
        }
        if let [code] = codes.as_slice()
            && questions.len() == 1
        {
            let value = self.code(&questions[*code].label, message, form.error.is_none())?;
            return Ok(vec![(questions[*code].name.clone(), value)]);
        }
        // Anything else: one dialog with every question.
        let (reply, answer) = mpsc::channel();
        self.events.send(Event::Prompt(Prompt::Fields {
            title: "The server needs more sign-in details".into(),
            message: message.unwrap_or_else(|| "Answer the server's questions.".into()),
            fields: questions
                .iter()
                .map(|i| (i.label.clone(), i.kind == JnInputKind::Password))
                .collect(),
            reply,
        }));
        let values = answer
            .recv()
            .ok()
            .flatten()
            .ok_or(JuniperError::Cancelled)?;
        Ok(questions
            .iter()
            .zip(values)
            .map(|(i, v)| (i.name.clone(), v))
            .collect())
    }

    fn choose(&mut self, title: &str, choices: &[String]) -> Result<usize, JuniperError> {
        let mut note = String::new();
        loop {
            let (reply, answer) = mpsc::channel();
            self.events.send(Event::Prompt(Prompt::Fields {
                title: title.to_string(),
                message: format!(
                    "{note}Type the number of the role to use:\n{}",
                    crate::juniper::numbered(choices)
                ),
                fields: vec![("Role".into(), false)],
                reply,
            }));
            let values = answer
                .recv()
                .ok()
                .flatten()
                .ok_or(JuniperError::Cancelled)?;
            let typed = values
                .first()
                .map(|v| v.expose().to_string())
                .unwrap_or_default();
            if let Some(i) = crate::juniper::pick(&typed, choices) {
                return Ok(i);
            }
            note = format!("\"{}\" is not one of them. ", typed.trim());
        }
    }

    fn progress(&mut self, line: &str) {
        self.events.progress(line.to_string());
    }
}

fn login_array(
    name: &str,
    p: &ArrayProfile,
    events: &Notifier,
    defaults: &ConnectionDefaults,
    secrets: &SignIn,
) -> Result<ipc::Connect, String> {
    let first = normalize_server(&p.server).map_err(|e| e.to_string())?;
    // A rejected sign-in asks again (up to three times) with the reason in the dialog.
    let host = first.trim_start_matches("https://").to_string();
    let bare_host = polytunnel_core::profile::host_of(&first);
    let prepared = prepare(
        name,
        &bare_host,
        &p.options,
        defaults,
        secrets.keychain,
        events,
    )?;
    let client = crate::array::client_for(p, &prepared.options);
    let mut message: Option<String> = Some(host);
    let mut username_shown = p.username.clone();
    let mut tries = 0;
    let mut strict_refusal: Option<String> = None;
    let login = loop {
        tries += 1;
        let (username, password) = match secrets.saved_for(username_shown.as_deref()) {
            Some(login) => login,
            None => secrets
                .ask(
                    format!("Sign in to {name}"),
                    message.clone(),
                    ("Username", "Password"),
                    username_shown.clone(),
                )
                .ok_or("cancelled")?,
        };
        username_shown = Some(username.clone());
        let mut net = crate::array::Network {
            client: &client,
            method: crate::array::method(p),
            options: &prepared.options,
        };
        let outcome = crate::array::login_any(
            p,
            &username,
            &password,
            &mut net,
            &mut |line| events.progress(line),
            &mut |gateway, info, previous| {
                if defaults.strict_certificates {
                    strict_refusal = Some(format!(
                        "the certificate of {gateway} is not trusted, and Settings > Only \
                         trust known certificates is on"
                    ));
                    return Trust::Cancel;
                }
                let (reply, answer) = mpsc::channel();
                events.send(Event::Prompt(Prompt::Certificate {
                    server: gateway.to_string(),
                    info: Box::new(info.clone()),
                    previous,
                    reply,
                }));
                answer.recv().unwrap_or(Trust::Cancel)
            },
        );
        for (gateway, fingerprint) in outcome.always {
            events.send(Event::TrustCertificate {
                profile: name.to_string(),
                gateway,
                fingerprint,
            });
        }
        match outcome.result {
            Ok(login) => break login,
            Err(e @ polytunnel_array::ArrayError::AuthFailed(_)) if tries < 3 => {
                events.progress(format!("The server rejected the sign-in: {e}"));
                message = Some(secrets.rejected());
            }
            Err(e) => {
                return Err(strict_refusal
                    .take()
                    .unwrap_or_else(|| crate::array::describe(&e)));
            }
        }
    };
    crate::array::connect_request(name.to_string(), login, &client, &prepared)
}

/// Is `error` the gateway turning the username or password down (worth asking again)?
fn rejected(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    e.contains("authentication failed")
        || e.contains("permission denied")
        || e.contains("credential")
}

struct GuiPrompter<'a> {
    events: &'a Notifier,
    cancel: &'a AtomicBool,
    secrets: &'a SignIn<'a>,
    /// Why the last sign-in was turned down, for the next password question.
    rejected_message: Option<String>,
    /// A password went in already in this sign-in (a question after it is a challenge).
    answered: bool,
    /// Sign in in the embedded login window instead of the browser.
    embedded: bool,
    listener: Option<callback::Listener>,
    prefs: GatewayPrefs,
}

impl Prompter for GuiPrompter<'_> {
    fn saml(
        &mut self,
        iface: Interface,
        server: &str,
        request: &SamlRequest,
    ) -> Result<SsoResult, GpError> {
        if self.embedded {
            let host = server.trim_start_matches("https://");
            self.events.progress(format!(
                "Single sign-on for the {} {host}: complete it in the login window.",
                iface.label()
            ));
            return crate::embedded::login(request, &format!("Sign in to {host}"), self.cancel)
                .map_err(|e| {
                    if e == connect::CANCELLED {
                        GpError::Cancelled
                    } else {
                        GpError::SsoFailed(e)
                    }
                });
        }
        if self.listener.is_none() {
            match callback::Listener::start() {
                Ok(listener) => self.listener = Some(listener),
                Err(e) => {
                    crate::applog::write("WARN", &format!("cannot listen for sign-in links: {e}"));
                    self.events.progress(format!(
                        "The browser can't hand the sign-in back automatically ({e}):                          copy the link from the browser and paste it here."
                    ));
                }
            }
        }
        if let Some(listener) = &self.listener {
            while listener.receiver().try_recv().is_ok() {}
        }
        if let Some(notice) = uri::ensure_registered() {
            self.events.progress(notice);
        }
        let url = match request {
            SamlRequest::Redirect { url } => url.clone(),
            SamlRequest::Post { html } => browser::serve_page(html.clone())
                .map_err(|e| GpError::SsoFailed(format!("cannot serve the login page: {e}")))?,
        };
        let host = server.trim_start_matches("https://").to_string();
        self.events.progress(format!(
            "Single sign-on for the {} {host}: complete it in your browser.",
            iface.label()
        ));
        let not_opened = browser::open(&url).err();
        if let Some(e) = &not_opened {
            self.events.progress(e.clone());
        }
        let (paste, pasted) = mpsc::channel();
        let _ = host;
        self.events.send(Event::Prompt(Prompt::Browser {
            url,
            not_opened,
            paste,
        }));
        let result = self.wait_for_result(&pasted);
        self.events.send(Event::BrowserDone);
        result
    }

    fn password(
        &mut self,
        iface: Interface,
        server: &str,
        prompt: &PasswordPrompt,
    ) -> Result<(String, Secret), GpError> {
        let rejected = self.rejected_message.take();
        // A question with its own message after the password went in is a challenge (a
        // one-time code): the saved token answers it once.
        if rejected.is_none()
            && prompt.message.is_some()
            && self.answered
            && let Some(username) = prompt.username.clone()
            && let Some(code) = self.secrets.code()
        {
            return Ok((username, code));
        }
        self.answered = true;
        if rejected.is_none()
            && let Some(login) = self.secrets.saved_for(prompt.username.as_deref())
        {
            return Ok(login);
        }
        self.secrets
            .ask(
                format!(
                    "Sign in to the {} {}",
                    iface.label(),
                    server.trim_start_matches("https://")
                ),
                rejected.or_else(|| prompt.message.clone()),
                (&prompt.username_label, &prompt.password_label),
                prompt.username.clone(),
            )
            .ok_or(GpError::Cancelled)
    }

    fn progress(&mut self, message: &str) {
        self.events.progress(format!("{message}..."));
    }

    /// The gateway list is cached even when the profile always uses one gateway, so the
    /// window's gateway table works for every profile.
    fn portal_ready(&mut self, portal: &PortalSession) {
        if let Err(e) = gateways::save_cache(portal) {
            self.events
                .progress(format!("Could not save the gateway list: {e}"));
        }
    }

    fn select_gateway(&mut self, portal: &PortalSession) -> Result<Option<Gateway>, GpError> {
        if portal.config.gateways.len() <= 1 {
            return Ok(None);
        }
        self.events.progress(format!(
            "Measuring {} gateways...",
            portal.config.gateways.len()
        ));
        let ranking = gateways::rank_gateways(
            &portal.config.gateways,
            portal.region.as_deref(),
            portal.config.cutoff_time,
            &self.prefs,
        );
        for line in &ranking.explanation {
            self.events.progress(line.clone());
        }
        ranking
            .chosen()
            .map(|r| Some(r.gateway.clone()))
            .ok_or_else(|| GpError::NoGateway("no gateway answered".into()))
    }
}

impl GuiPrompter<'_> {
    fn wait_for_result(&self, pasted: &Receiver<String>) -> Result<SsoResult, GpError> {
        let deadline = Instant::now() + SSO_TIMEOUT;
        loop {
            if self.cancel.load(Ordering::SeqCst) {
                return Err(GpError::Cancelled);
            }
            if Instant::now() > deadline {
                return Err(GpError::SsoFailed(
                    "timed out waiting for the browser".into(),
                ));
            }
            if let Ok(text) = pasted.try_recv() {
                match sso::parse_callback(&text) {
                    Ok(result) => return Ok(result),
                    Err(e) => self.events.send(Event::PasteRejected(format!(
                        "That is not a usable login result: {e}"
                    ))),
                }
            }
            let link = match &self.listener {
                Some(listener) => {
                    match listener.receiver().recv_timeout(Duration::from_millis(200)) {
                        Ok(link) => Some(link),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => None,
                    }
                }
                None => {
                    thread::sleep(Duration::from_millis(200));
                    None
                }
            };
            if let Some(link) = link {
                match sso::parse_callback(&link) {
                    Ok(result) => {
                        self.events
                            .progress("Sign-in link received from the browser.".to_string());
                        return Ok(result);
                    }
                    Err(e) => {
                        crate::applog::write("WARN", &format!("unusable sign-in link: {e}"));
                        self.events
                            .progress(format!("Ignoring a login link that could not be used: {e}"));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejected_sign_ins_are_asked_again() {
        assert!(super::rejected("authentication failed: wrong password"));
        assert!(!super::rejected("gw.example.net cannot be reached"));
    }
}
