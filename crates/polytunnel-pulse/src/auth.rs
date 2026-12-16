//! The sign-in conversation, without I/O: [`SignIn`] reads the server's messages and says what
//! to send or what to ask the user.
//!
//! 1. Version request and answer (TCG 1 and 2), then the client's name (Juniper `0x88`).
//! 2. The server's empty challenge; the client answers EAP-Identity `anonymous`.
//! 3. The server's first attribute list (Juniper's expanded EAP type 1); the client answers
//!    with its operating system, user agent and, when it comes back with a session, the
//!    session cookie.
//! 4. Questions until the server sends the cookie: realm, role, password (in an EAP-Message
//!    of Juniper's type 2), one-time codes (EAP-GTC), too many sessions.
//! 5. The client acknowledges the cookie; the server answers TCG 7 (success).
//!
//! Every client message in steps 2 to 5 is TCG type 6: Juniper's auth type, then an EAP
//! response.

use polytunnel_core::Secret;
use polytunnel_core::profile::ClientOs;

use crate::avp::{self, Avp, code};
use crate::eap;
use crate::error::PulseError;
use crate::ift::{
    AUTH_CHALLENGE, AUTH_RESPONSE, AUTH_SUCCESS, CLIENT_INFO, Encoder, FATAL, Message,
    VENDOR_JUNIPER, VENDOR_TCG, VERSION_OFFER, VERSION_REQUEST, chosen_version,
};

/// The official client's version, which servers want before they offer IPv6.
pub const PULSE_VERSION: &str = "22.2.1.1295";

/// What the client tells the server about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// This computer's name (`clientHostName`).
    pub computer: String,
    pub user_agent: String,
    /// `Windows`, `Mac` or `Linux`.
    pub os: &'static str,
}

impl Client {
    /// This computer, with the profile's user agent if it names one.
    pub fn new(computer: impl Into<String>, user_agent: Option<String>) -> Client {
        Client {
            computer: computer.into(),
            user_agent: user_agent
                .filter(|ua| !ua.trim().is_empty())
                .unwrap_or_else(default_user_agent),
            os: ClientOs::current().gp_name(),
        }
    }
}

/// `Pulse-Secure/<version> (Polytunnel <version>)`.
pub fn default_user_agent() -> String {
    format!(
        "Pulse-Secure/{PULSE_VERSION} (Polytunnel {})",
        env!("CARGO_PKG_VERSION")
    )
}

/// A question for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// The realm: one of `choices`, or typed when there are none.
    Realm { choices: Vec<String> },
    /// The role: one of `choices`.
    Role { choices: Vec<String> },
    /// The password (and the username when asked for).
    Password(Credentials),
    /// A one-time code (and the username when asked for).
    Code(Credentials),
    /// The user has too many sessions: one of them is to end.
    Session { sessions: Vec<SessionInfo> },
}

/// A password or code question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The username is asked for too.
    pub username: bool,
    pub username_label: String,
    pub secret_label: String,
    /// The server's text for the question (a code prompt), if any.
    pub message: Option<String>,
    /// The last answer was turned down.
    pub retry: bool,
    /// A later step of the sign-in (a second password or a code), not the first password.
    pub second: bool,
}

/// One of the user's sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: String,
    /// Where it was opened from.
    pub from: String,
    /// When it started (Unix seconds; 0 when unknown).
    pub since_unix: u64,
}

/// The user's answer to a [`Question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A realm or role (its name, or its number in the list from 1).
    Choice(String),
    /// A password or code, and the username when it was asked for.
    Login {
        username: Option<String>,
        secret: Secret,
    },
    /// The session to end (its id, or its number in the list from 1).
    EndSession(String),
}

/// What to do after a server message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send these bytes, then read the next message.
    Send(Vec<u8>),
    /// Ask the user, then send what [`SignIn::answer`] gives.
    Ask(Question),
    /// Signed in: the session cookie.
    Done(Secret),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Version,
    Challenge,
    ServerInfo,
    Questions,
    Success,
    Finished,
}

/// What an answer is for.
#[derive(Debug, Clone)]
enum Pending {
    Choice {
        outer: u8,
        reply: u32,
        what: &'static str,
        choices: Vec<String>,
    },
    Password {
        outer: u8,
        inner: u8,
        username: bool,
        fixed: bool,
    },
    Code {
        outer: u8,
        inner: u8,
        username: bool,
    },
    Session {
        outer: u8,
        ids: Vec<String>,
    },
}

/// One sign-in (or the return of a signed-in session, see [`SignIn::resume`]).
#[derive(Debug)]
pub struct SignIn {
    enc: Encoder,
    client: Client,
    resume: Option<Secret>,
    stage: Stage,
    pending: Option<Pending>,
    cookie: Option<Secret>,
    password_sent: bool,
    code_sent: bool,
    notices: Vec<String>,
}

const STEP: &str = "sign-in";

impl SignIn {
    pub fn new(client: Client) -> SignIn {
        SignIn {
            enc: Encoder::default(),
            client,
            resume: None,
            stage: Stage::Version,
            pending: None,
            cookie: None,
            password_sent: false,
            code_sent: false,
            notices: Vec::new(),
        }
    }

    /// Comes back with a signed-in session: the cookie goes first, and any question means the
    /// server no longer takes it ([`PulseError::SessionRejected`]).
    pub fn resume(client: Client, cookie: Secret) -> SignIn {
        SignIn {
            resume: Some(cookie),
            ..SignIn::new(client)
        }
    }

    /// The first message, right after the upgrade: the version request.
    pub fn start(&mut self) -> Vec<u8> {
        self.enc.encode(VENDOR_TCG, VERSION_REQUEST, &VERSION_OFFER)
    }

    /// The numbering of this connection's messages, to go on with in the tunnel.
    pub fn into_encoder(self) -> Encoder {
        self.enc
    }

    /// Notices from the server since the last call (to show the user).
    pub fn notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notices)
    }

    pub fn on_message(&mut self, message: Message) -> Result<Step, PulseError> {
        if message.is(VENDOR_JUNIPER, FATAL) {
            return Err(PulseError::AuthFailed(crate::config::fatal_reason(
                &message.body,
            )));
        }
        match self.stage {
            Stage::Version => {
                chosen_version(&message)?;
                self.stage = Stage::Challenge;
                let info = format!(
                    "clientHostName={} clientCapabilities={{}}\n\0",
                    host_name(&self.client.computer)
                );
                Ok(Step::Send(self.enc.encode(
                    VENDOR_JUNIPER,
                    CLIENT_INFO,
                    info.as_bytes(),
                )))
            }
            Stage::Challenge => {
                auth_body(&message)?;
                self.stage = Stage::ServerInfo;
                let mut body = eap::AUTH_TYPE.to_vec();
                body.extend(eap::simple(
                    eap::RESPONSE,
                    1,
                    eap::TYPE_IDENTITY,
                    b"anonymous",
                ));
                Ok(Step::Send(self.enc.encode(
                    VENDOR_TCG,
                    AUTH_RESPONSE,
                    &body,
                )))
            }
            Stage::ServerInfo => {
                let (outer, _) = self.request(&message)?;
                self.stage = Stage::Questions;
                let mut avps = Vec::new();
                avp::put_str(&mut avps, code::OS, self.client.os);
                avp::put_str(&mut avps, code::USER_AGENT, &self.client.user_agent);
                if let Some(cookie) = &self.resume {
                    avp::put_str(&mut avps, code::COOKIE, cookie.expose());
                }
                Ok(Step::Send(self.reply(outer, &avps)))
            }
            Stage::Questions => {
                let (outer, data) = self.request(&message)?;
                let step = self.questions(outer, &data)?;
                if self.resume.is_some() && matches!(step, Step::Ask(_)) {
                    return Err(PulseError::SessionRejected);
                }
                Ok(step)
            }
            Stage::Success => {
                if message.is(VENDOR_TCG, AUTH_SUCCESS) {
                    let body = auth_body(&message)?;
                    let eap = eap::parse(body)?;
                    if eap.code == eap::SUCCESS {
                        self.stage = Stage::Finished;
                        let cookie = self.cookie.take().ok_or_else(|| {
                            PulseError::bad(STEP, "signed in without a session cookie")
                        })?;
                        return Ok(Step::Done(cookie));
                    }
                }
                // A failure instead of success.
                self.request(&message)?;
                Err(PulseError::bad(STEP, "no success after the session cookie"))
            }
            Stage::Finished => Err(PulseError::bad(STEP, "a message after the sign-in")),
        }
    }

    /// The bytes that answer the current question.
    pub fn answer(&mut self, answer: Answer) -> Result<Vec<u8>, PulseError> {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| PulseError::bad(STEP, "an answer to no question"))?;
        let mut avps = Vec::new();
        let outer = match (pending, answer) {
            (
                Pending::Choice {
                    outer,
                    reply,
                    what,
                    choices,
                },
                Answer::Choice(choice),
            ) => {
                let chosen = if choices.is_empty() {
                    choice.trim().to_string()
                } else {
                    pick(&choices, &choice).ok_or_else(|| {
                        PulseError::AuthFailed(format!(
                            "the server has no {what} \"{}\" (it has {})",
                            choice.trim(),
                            choices.join(", ")
                        ))
                    })?
                };
                avp::put_str(&mut avps, reply, &chosen);
                outer
            }
            (
                Pending::Password {
                    outer,
                    inner,
                    username,
                    fixed,
                },
                Answer::Login {
                    username: name,
                    secret,
                },
            ) => {
                put_username(&mut avps, username, name)?;
                let packet = if fixed {
                    eap::fixed_password_answer(inner, secret.expose().as_bytes())
                } else {
                    eap::password_answer(inner, secret.expose().as_bytes())?
                };
                avp::put_eap(&mut avps, &packet);
                self.password_sent = true;
                outer
            }
            (
                Pending::Code {
                    outer,
                    inner,
                    username,
                },
                Answer::Login {
                    username: name,
                    secret,
                },
            ) => {
                put_username(&mut avps, username, name)?;
                let code = secret.expose().trim().as_bytes();
                if code.len() > eap::MAX_SECRET {
                    return Err(PulseError::AuthFailed("the code is too long".into()));
                }
                avp::put_eap(
                    &mut avps,
                    &eap::simple(eap::RESPONSE, inner, eap::TYPE_GTC, code),
                );
                self.code_sent = true;
                outer
            }
            (Pending::Session { outer, ids }, Answer::EndSession(id) | Answer::Choice(id)) => {
                let id = pick(&ids, &id).ok_or_else(|| {
                    PulseError::AuthFailed("that session is not in the server's list".into())
                })?;
                avp::put_str(&mut avps, code::END_SESSION, &id);
                outer
            }
            (pending, answer) => {
                return Err(PulseError::bad(
                    STEP,
                    format!("{answer:?} does not answer {pending:?}"),
                ));
            }
        };
        Ok(self.reply(outer, &avps))
    }

    /// A TCG 6 message: Juniper's auth type, then an EAP response of Juniper's type 1 with
    /// `avps`.
    fn reply(&mut self, outer: u8, avps: &[u8]) -> Vec<u8> {
        let mut body = eap::AUTH_TYPE.to_vec();
        body.extend(eap::juniper(eap::RESPONSE, outer, eap::JUNIPER_AVPS, avps));
        self.enc.encode(VENDOR_TCG, AUTH_RESPONSE, &body)
    }

    /// The EAP identifier and attributes of a server request.
    fn request(&mut self, message: &Message) -> Result<(u8, Vec<u8>), PulseError> {
        let body = auth_body(message)?;
        let eap = eap::parse(body)?;
        match eap.code {
            eap::FAILURE => {
                return Err(if self.resume.is_some() {
                    PulseError::SessionRejected
                } else {
                    PulseError::AuthFailed("the server turned the sign-in down".into())
                });
            }
            eap::REQUEST => {}
            other => {
                return Err(PulseError::bad(STEP, format!("EAP code {other}")));
            }
        }
        if eap.kind == Some(eap::TYPE_TTLS) {
            return Err(PulseError::Unsupported(
                "this server signs in with a certificate inside the sign-in (EAP-TTLS), which \
                 Polytunnel doesn't do for Pulse yet"
                    .into(),
            ));
        }
        if !eap.is_juniper(eap::JUNIPER_AVPS) {
            return Err(PulseError::bad(
                STEP,
                format!("EAP type {:?} instead of Juniper's", eap.kind),
            ));
        }
        Ok((eap.id, eap.data.to_vec()))
    }

    /// Reads one attribute list of the question phase.
    fn questions(&mut self, outer: u8, data: &[u8]) -> Result<Step, PulseError> {
        let avps = avp::parse(data)?;
        let mut realms = Vec::new();
        let mut roles = Vec::new();
        let mut realm_entry = false;
        let mut sessions = Vec::new();
        let mut cookie = None;
        let mut prompt_mode = None;
        let mut labels: [Option<String>; 4] = Default::default();
        let mut inner: Option<Vec<u8>> = None;
        let mut unknown = None;
        for a in &avps {
            match a.code {
                code::FAILURE if a.vendor == avp::VENDOR_PULSE => {
                    if self.resume.is_some() {
                        return Err(PulseError::SessionRejected);
                    }
                    return Err(failure(a.u32()));
                }
                code::REALM_CHOICE if a.vendor == avp::VENDOR_PULSE => realms.push(a.text()),
                code::REALM_ENTRY if a.vendor == avp::VENDOR_PULSE => realm_entry = true,
                code::ROLE_CHOICE if a.vendor == avp::VENDOR_PULSE => roles.push(a.text()),
                code::SESSION if a.vendor == avp::VENDOR_PULSE => sessions.push(session(a)?),
                code::COOKIE if a.vendor == avp::VENDOR_PULSE => {
                    cookie = Some(Secret::new(a.text()));
                }
                code::PROMPT_MODE if a.vendor == avp::VENDOR_PULSE => prompt_mode = a.u32(),
                code::FIELD1_LABEL..=code::SECOND_STEP_FIELD2_LABEL
                    if a.vendor == avp::VENDOR_PULSE =>
                {
                    let text = a.text();
                    labels[(a.code - code::FIELD1_LABEL) as usize] =
                        Some(text.trim().trim_end_matches(':').trim().to_string())
                            .filter(|t| !t.is_empty());
                }
                code::NOTICE if a.vendor == avp::VENDOR_PULSE => {
                    let text = a.text();
                    if !text.trim().is_empty() {
                        self.notices.push(text.trim().to_string());
                    }
                }
                avp::EAP_MESSAGE if a.vendor == 0 => inner = Some(a.data.to_vec()),
                _ if a.mandatory() => unknown = Some(a.code),
                // Information only (expiry, idle timeout, the server's certificate hash...).
                _ => {}
            }
        }
        let notice = avps.iter().any(|a| a.is(code::NOTICE));

        if let Some(cookie) = cookie {
            self.cookie = Some(cookie);
            self.stage = Stage::Success;
            return Ok(Step::Send(self.reply(outer, &[])));
        }
        if let Some(inner) = inner {
            return self.inner_question(outer, &inner, prompt_mode, &labels);
        }
        if !sessions.is_empty() {
            self.pending = Some(Pending::Session {
                outer,
                ids: sessions.iter().map(|s| s.id.clone()).collect(),
            });
            return Ok(Step::Ask(Question::Session { sessions }));
        }
        if !realms.is_empty() || realm_entry {
            self.pending = Some(Pending::Choice {
                outer,
                reply: code::REALM,
                what: "realm",
                choices: realms.clone(),
            });
            return Ok(Step::Ask(Question::Realm { choices: realms }));
        }
        if !roles.is_empty() {
            self.pending = Some(Pending::Choice {
                outer,
                reply: code::ROLE,
                what: "role",
                choices: roles.clone(),
            });
            return Ok(Step::Ask(Question::Role { choices: roles }));
        }
        if notice {
            let mut avps = Vec::new();
            avp::put_u32(&mut avps, code::NOTICE_SEEN, 1);
            return Ok(Step::Send(self.reply(outer, &avps)));
        }
        Err(PulseError::Unsupported(match unknown {
            Some(code) => format!(
                "the server asks for a sign-in step Polytunnel doesn't know yet (attribute \
                 {code:#x}); single sign-on and the host checker aren't supported for Pulse yet"
            ),
            None => "the server asks for a sign-in step Polytunnel doesn't know yet; single \
                     sign-on and the host checker aren't supported for Pulse yet"
                .into(),
        }))
    }

    /// A password or code question inside an EAP-Message.
    fn inner_question(
        &mut self,
        outer: u8,
        inner: &[u8],
        prompt_mode: Option<u32>,
        labels: &[Option<String>; 4],
    ) -> Result<Step, PulseError> {
        let eap = eap::parse(inner)?;
        if eap.code != eap::REQUEST {
            return Err(PulseError::bad(
                STEP,
                "an inner EAP packet that asks nothing",
            ));
        }
        // Without a prompt mode it's the first step: username and password. A prompt mode
        // marks a later step.
        let username = !matches!(prompt_mode, Some(3 | 15));
        let second = prompt_mode.is_some() || self.password_sent;
        let label = |first: usize, second_index: usize, default: &str| {
            let (a, b) = if prompt_mode.is_some() {
                (second_index, first)
            } else {
                (first, second_index)
            };
            labels[a]
                .clone()
                .or_else(|| labels[b].clone())
                .unwrap_or_else(|| default.to_string())
        };
        if eap.kind == Some(eap::TYPE_GTC) {
            let text = String::from_utf8_lossy(eap.data)
                .trim_end_matches('\0')
                .trim()
                .to_string();
            let retry = self.code_sent;
            self.pending = Some(Pending::Code {
                outer,
                inner: eap.id,
                username,
            });
            return Ok(Step::Ask(Question::Code(Credentials {
                username,
                username_label: label(0, 2, "Username"),
                secret_label: label(1, 3, "Code"),
                message: (!text.is_empty()).then_some(text),
                retry,
                second: true,
            })));
        }
        if eap.is_juniper(eap::JUNIPER_HOST_CHECK) {
            return Err(PulseError::Unsupported(
                "the server runs the host checker before signing in, which Polytunnel doesn't \
                 do for Pulse yet"
                    .into(),
            ));
        }
        let fixed = eap.is_juniper(eap::JUNIPER_PASSWORD_FIXED);
        if !(eap.is_juniper(eap::JUNIPER_PASSWORD) || fixed) {
            return Err(PulseError::Unsupported(format!(
                "the server asks a sign-in question Polytunnel doesn't know yet (EAP type {:?}); \
                 single sign-on and the host checker aren't supported for Pulse yet",
                eap.expanded
                    .map_or(eap.kind.map(u32::from), |(_, t)| Some(t))
            )));
        }
        let retry = match eap.data.first().copied() {
            Some(eap::PASSWORD_ASK) => false,
            Some(eap::PASSWORD_AGAIN) if !fixed => true,
            Some(eap::PASSWORD_CHANGE) if !fixed => {
                return Err(PulseError::Unsupported(
                    "the server wants a new password: change it on the server's web page \
                     first, then connect again"
                        .into(),
                ));
            }
            Some(eap::PASSWORD_FAILED) if !fixed => {
                return Err(PulseError::AuthFailed(
                    eap::password_failure_text(eap.data)
                        .unwrap_or_else(|| "the server turned the password down".into()),
                ));
            }
            other => {
                return Err(PulseError::bad(
                    STEP,
                    format!("password question {other:?}"),
                ));
            }
        };
        self.pending = Some(Pending::Password {
            outer,
            inner: eap.id,
            username,
            fixed,
        });
        Ok(Step::Ask(Question::Password(Credentials {
            username,
            username_label: label(0, 2, "Username"),
            secret_label: label(1, 3, "Password"),
            message: None,
            retry,
            second,
        })))
    }
}

/// The body of a TCG sign-in message, after Juniper's auth type.
fn auth_body(message: &Message) -> Result<&[u8], PulseError> {
    let ok = message.vendor == VENDOR_TCG
        && matches!(message.kind, AUTH_CHALLENGE | AUTH_SUCCESS)
        && message.body.starts_with(&eap::AUTH_TYPE);
    if !ok {
        return Err(PulseError::bad(
            STEP,
            format!("{message:?} instead of a sign-in message"),
        ));
    }
    Ok(&message.body[eap::AUTH_TYPE.len()..])
}

/// `choice` as one of `choices`: by name (any case) or by number from 1.
fn pick(choices: &[String], choice: &str) -> Option<String> {
    let choice = choice.trim();
    choices
        .iter()
        .find(|c| c.as_str() == choice)
        .or_else(|| choices.iter().find(|c| c.eq_ignore_ascii_case(choice)))
        .or_else(|| {
            let n: usize = choice.parse().ok()?;
            choices.get(n.checked_sub(1)?)
        })
        .cloned()
}

fn put_username(
    avps: &mut Vec<u8>,
    wanted: bool,
    username: Option<String>,
) -> Result<(), PulseError> {
    if !wanted {
        return Ok(());
    }
    let username = username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .ok_or_else(|| PulseError::AuthFailed("the server needs a username".into()))?;
    avp::put_str(avps, code::USERNAME, &username);
    Ok(())
}

/// Spaces would end the `clientHostName` field.
fn host_name(computer: &str) -> String {
    let name: String = computer.chars().filter(|c| c.is_ascii_graphic()).collect();
    if name.is_empty() {
        "localhost".into()
    } else {
        name
    }
}

fn failure(reason: Option<u32>) -> PulseError {
    match reason {
        Some(avp::FAILURE_LOCKED_OUT) => PulseError::AuthFailed("the account is locked out".into()),
        Some(avp::FAILURE_CERTIFICATE_REQUIRED) => PulseError::Unsupported(
            "the server needs a sign-in certificate inside the sign-in, which Polytunnel \
             doesn't do for Pulse yet"
                .into(),
        ),
        Some(code) => PulseError::AuthFailed(format!(
            "the server turned the sign-in down (reason {code:#x})"
        )),
        None => PulseError::AuthFailed("the server turned the sign-in down".into()),
    }
}

fn session(a: &Avp<'_>) -> Result<SessionInfo, PulseError> {
    let mut info = SessionInfo {
        id: String::new(),
        from: String::new(),
        since_unix: 0,
    };
    for inner in avp::parse(a.data)? {
        match inner.code {
            code::SESSION_ID => info.id = inner.text(),
            code::SESSION_FROM => info.from = inner.text(),
            code::SESSION_TIME => {
                if let Ok(bytes) = <[u8; 8]>::try_from(inner.data) {
                    info.since_unix = u64::from_be_bytes(bytes);
                }
            }
            _ => {}
        }
    }
    if info.id.is_empty() {
        return Err(PulseError::bad(STEP, "a session without an id"));
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeServer, Script};
    use crate::ift::Decoder;

    fn client() -> Client {
        Client {
            computer: "pc".into(),
            user_agent: "UA".into(),
            os: "Linux",
        }
    }

    fn tcg(kind: u32, eap: Vec<u8>) -> Message {
        let mut body = eap::AUTH_TYPE.to_vec();
        body.extend(eap);
        Message {
            vendor: VENDOR_TCG,
            kind,
            body,
        }
    }

    fn request(avps: &[u8]) -> Message {
        tcg(
            AUTH_CHALLENGE,
            eap::juniper(eap::REQUEST, 7, eap::JUNIPER_AVPS, avps),
        )
    }

    /// A sign-in that has passed the version, the challenge and (with `info`) the server's
    /// first attribute list.
    fn started(info: bool) -> SignIn {
        let mut s = SignIn::new(client());
        s.start();
        let version = Message {
            vendor: VENDOR_TCG,
            kind: crate::ift::VERSION_RESPONSE,
            body: vec![0, 0, 0, 2],
        };
        assert!(matches!(s.on_message(version), Ok(Step::Send(_))));
        let challenge = Message {
            vendor: VENDOR_TCG,
            kind: AUTH_CHALLENGE,
            body: eap::AUTH_TYPE.to_vec(),
        };
        assert!(matches!(s.on_message(challenge), Ok(Step::Send(_))));
        if info {
            assert!(matches!(s.on_message(request(&[])), Ok(Step::Send(_))));
        }
        s
    }

    /// Runs a cookie sign-in against the fake server: the cookie, or the error.
    fn resume(script: Script, cookie: &str) -> (Result<Secret, PulseError>, FakeServer) {
        let mut server = FakeServer::new(script);
        let mut s = SignIn::resume(client(), Secret::new(cookie));
        let mut decoder = Decoder::default();
        let head = server.feed(&crate::ift::upgrade_request("vpn.example.com", "/", "UA"));
        let head = String::from_utf8_lossy(&head).into_owned();
        crate::ift::check_upgrade(&head).unwrap();
        decoder.feed(&server.feed(&s.start()));
        loop {
            let Some(message) = decoder.next_message().unwrap() else {
                return (
                    Err(PulseError::bad("test", "the server went quiet")),
                    server,
                );
            };
            match s.on_message(message) {
                Ok(Step::Send(bytes)) => decoder.feed(&server.feed(&bytes)),
                Ok(Step::Done(cookie)) => return (Ok(cookie), server),
                Ok(Step::Ask(q)) => panic!("asked {q:?}"),
                Err(e) => return (Err(e), server),
            }
        }
    }

    #[test]
    fn coming_back_with_the_cookie() {
        let not_used = ["not", "used"].join("-");
        let mut script = Script::new("a.user", &not_used, "FAKE-dsid-0100");
        script.realms = vec!["Staff".into()];
        let (result, server) = resume(script.clone(), "FAKE-dsid-0100");
        assert_eq!(result.unwrap().expose(), "FAKE-dsid-0100");
        assert_eq!(server.seen.cookie.as_deref(), Some("FAKE-dsid-0100"));
        assert!(server.seen.signed_in && server.seen.realm.is_none());

        let (result, server) = resume(script, "FAKE-dsid-0999");
        assert_eq!(result, Err(PulseError::SessionRejected));
        assert!(!server.seen.signed_in);
    }

    #[test]
    fn a_question_when_coming_back_means_the_session_is_gone() {
        let mut s = SignIn::resume(client(), Secret::new("FAKE-dsid-0101"));
        s.start();
        for m in [
            Message {
                vendor: VENDOR_TCG,
                kind: crate::ift::VERSION_RESPONSE,
                body: vec![0, 0, 0, 2],
            },
            Message {
                vendor: VENDOR_TCG,
                kind: AUTH_CHALLENGE,
                body: eap::AUTH_TYPE.to_vec(),
            },
            request(&[]),
        ] {
            assert!(matches!(s.on_message(m), Ok(Step::Send(_))));
        }
        let mut avps = Vec::new();
        avp::put_str(&mut avps, code::REALM_CHOICE, "Staff");
        assert_eq!(
            s.on_message(request(&avps)),
            Err(PulseError::SessionRejected)
        );
    }

    #[test]
    fn what_is_not_supported_yet_says_so() {
        // EAP-TTLS (certificates inside the sign-in).
        let mut s = started(false);
        let ttls = tcg(
            AUTH_CHALLENGE,
            eap::simple(eap::REQUEST, 2, eap::TYPE_TTLS, &[0x20]),
        );
        let e = s.on_message(ttls).unwrap_err();
        assert!(
            matches!(&e, PulseError::Unsupported(m) if m.contains("EAP-TTLS")),
            "{e}"
        );

        // A certificate required.
        let mut s = started(true);
        let mut avps = Vec::new();
        avp::put_u32(&mut avps, code::FAILURE, avp::FAILURE_CERTIFICATE_REQUIRED);
        let e = s.on_message(request(&avps)).unwrap_err();
        assert!(
            matches!(&e, PulseError::Unsupported(m) if m.contains("certificate")),
            "{e}"
        );

        // The host checker.
        let mut s = started(true);
        let mut avps = Vec::new();
        avp::put_eap(
            &mut avps,
            &eap::juniper(eap::REQUEST, 3, eap::JUNIPER_HOST_CHECK, &[1]),
        );
        let e = s.on_message(request(&avps)).unwrap_err();
        assert!(
            matches!(&e, PulseError::Unsupported(m) if m.contains("host checker")),
            "{e}"
        );

        // A mandatory attribute nobody knows (single sign-on, say).
        let mut s = started(true);
        let mut avps = Vec::new();
        avps.extend_from_slice(&[0, 0, 0x0d, 0x99, 0xc0, 0, 0, 12, 0, 0, 5, 0x83]);
        let e = s.on_message(request(&avps)).unwrap_err();
        assert!(
            matches!(&e, PulseError::Unsupported(m) if m.contains("single sign-on")),
            "{e}"
        );

        // A password change.
        let mut s = started(true);
        let mut avps = Vec::new();
        avp::put_eap(
            &mut avps,
            &eap::juniper(
                eap::REQUEST,
                3,
                eap::JUNIPER_PASSWORD,
                &[eap::PASSWORD_CHANGE],
            ),
        );
        let e = s.on_message(request(&avps)).unwrap_err();
        assert!(
            matches!(&e, PulseError::Unsupported(m) if m.contains("new password")),
            "{e}"
        );

        // A locked account.
        let mut s = started(true);
        let mut avps = Vec::new();
        avp::put_u32(&mut avps, code::FAILURE, avp::FAILURE_LOCKED_OUT);
        assert_eq!(
            s.on_message(request(&avps)),
            Err(PulseError::AuthFailed("the account is locked out".into()))
        );
    }

    #[test]
    fn answers_are_checked_and_encoded() {
        // The fixed-size password form, with the server's second-step labels.
        let mut s = started(true);
        let mut avps = Vec::new();
        avp::put_u32(&mut avps, code::PROMPT_MODE, 1);
        avp::put_str(&mut avps, code::SECOND_STEP_FIELD1_LABEL, "Second user:");
        let mut data = vec![eap::PASSWORD_ASK];
        data.extend_from_slice(&[0; 5]);
        avp::put_eap(
            &mut avps,
            &eap::juniper(eap::REQUEST, 9, eap::JUNIPER_PASSWORD_FIXED, &data),
        );
        let Ok(Step::Ask(Question::Password(c))) = s.on_message(request(&avps)) else {
            panic!("a password question");
        };
        assert!(c.username && c.second);
        assert_eq!(c.username_label, "Second user");
        assert_eq!(c.secret_label, "Password");
        assert!(
            s.answer(Answer::Choice("x".into())).is_err(),
            "wrong kind of answer"
        );

        let mut s = started(true);
        let mut avps = Vec::new();
        avp::put_eap(
            &mut avps,
            &eap::juniper(eap::REQUEST, 9, eap::JUNIPER_PASSWORD, &[eap::PASSWORD_ASK]),
        );
        assert!(matches!(s.on_message(request(&avps)), Ok(Step::Ask(_))));
        let missing = s.answer(Answer::Login {
            username: None,
            secret: Secret::new(["a", "b"].concat()),
        });
        assert_eq!(
            missing,
            Err(PulseError::AuthFailed("the server needs a username".into()))
        );
    }

    #[test]
    fn the_default_user_agent_names_pulse() {
        let c = Client::new("pc", None);
        assert!(
            c.user_agent.starts_with("Pulse-Secure/"),
            "{}",
            c.user_agent
        );
        assert_eq!(Client::new("pc", Some("Mine".into())).user_agent, "Mine");
        assert_eq!(host_name("my pc\t1"), "mypc1");
        assert_eq!(host_name("  "), "localhost");
    }
}
