//! A scripted Pulse server, for tests (here and in the service): the server's side of the
//! upgrade, the sign-in, the configuration and the tunnel, without I/O. Feed it what the
//! client sends; it returns what the server answers and keeps what it saw.
//!
//! It is written from the same protocol notes as the client, so it proves the two sides agree
//! with each other and with those notes, not with a real server.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;

use crate::avp::{self, code};
use crate::config::{self, EspCipher, EspHmac, EspKeys};
use crate::eap;
use crate::ift::{
    AUTH_CHALLENGE, AUTH_RESPONSE, AUTH_SUCCESS, CLIENT_INFO, CONFIG, CONFIG_DONE, Decoder,
    ESP_READY, Encoder, FATAL, LOGOUT, Message, PACKET, VENDOR_JUNIPER, VENDOR_TCG,
    VERSION_REQUEST, VERSION_RESPONSE,
};

/// What the server asks and accepts.
#[derive(Debug, Clone)]
pub struct Script {
    /// Realms to choose from (none: no realm question).
    pub realms: Vec<String>,
    /// Roles to choose from (none: no role question).
    pub roles: Vec<String>,
    /// A notice shown before the password.
    pub notice: Option<String>,
    pub username: String,
    pub password: String,
    /// A one-time code asked after the password.
    pub code: Option<String>,
    /// The user's other sessions (ids): too many, one is to end.
    pub sessions: Vec<String>,
    pub cookie: String,
    /// ESP offered with these algorithms and keys.
    pub esp: Option<(EspCipher, EspHmac, EspKeys)>,
    pub esp_port: u16,
}

impl Script {
    /// A plain sign-in: username and password, nothing else.
    pub fn new(username: &str, password: &str, cookie: &str) -> Script {
        Script {
            realms: Vec::new(),
            roles: Vec::new(),
            notice: None,
            username: username.into(),
            password: password.into(),
            code: None,
            sessions: Vec::new(),
            cookie: cookie.into(),
            esp: None,
            esp_port: 4500,
        }
    }
}

/// What the server saw.
#[derive(Debug, Default)]
pub struct Seen {
    pub user_agent: Option<String>,
    pub os: Option<String>,
    pub client_info: Option<String>,
    pub realm: Option<String>,
    pub role: Option<String>,
    pub username: Option<String>,
    pub wrong_passwords: u32,
    pub code: Option<String>,
    pub ended_session: Option<String>,
    /// The client came back with this cookie.
    pub cookie: Option<String>,
    pub signed_in: bool,
    pub client_esp: Option<EspKeys>,
    pub esp_ready: bool,
    pub packets: Vec<Vec<u8>>,
    pub logged_out: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    Notice,
    Realm,
    Role,
    Password,
    Code,
    Sessions,
    Cookie,
}

/// The fake server's side of one connection.
pub struct FakeServer {
    script: Script,
    head: Vec<u8>,
    upgraded: bool,
    decoder: Decoder,
    enc: Encoder,
    id: u8,
    asks: VecDeque<Ask>,
    asking: Option<Ask>,
    pub seen: Seen,
}

impl FakeServer {
    pub fn new(script: Script) -> FakeServer {
        let mut asks = VecDeque::new();
        if script.notice.is_some() {
            asks.push_back(Ask::Notice);
        }
        if !script.realms.is_empty() {
            asks.push_back(Ask::Realm);
        }
        if !script.roles.is_empty() {
            asks.push_back(Ask::Role);
        }
        asks.push_back(Ask::Password);
        if script.code.is_some() {
            asks.push_back(Ask::Code);
        }
        if !script.sessions.is_empty() {
            asks.push_back(Ask::Sessions);
        }
        asks.push_back(Ask::Cookie);
        FakeServer {
            script,
            head: Vec::new(),
            upgraded: false,
            decoder: Decoder::default(),
            enc: Encoder::default(),
            id: 0,
            asks,
            asking: None,
            seen: Seen::default(),
        }
    }

    /// Takes the client's bytes; returns the server's answer (possibly nothing yet).
    pub fn feed(&mut self, mut bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.upgraded {
            while let Some((&b, rest)) = bytes.split_first() {
                self.head.push(b);
                bytes = rest;
                if self.head.ends_with(b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&self.head).into_owned();
                    if !head.contains("Upgrade: IF-T/TLS 1.0") {
                        out.extend_from_slice(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                        );
                        return out;
                    }
                    out.extend_from_slice(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                          Upgrade: IF-T/TLS 1.0\r\n\r\n",
                    );
                    self.upgraded = true;
                    break;
                }
            }
            if !self.upgraded {
                return out;
            }
        }
        self.decoder.feed(bytes);
        while let Ok(Some(message)) = self.decoder.next_message() {
            self.message(message, &mut out);
        }
        out
    }

    /// An IP packet from the server.
    pub fn packet(&mut self, packet: &[u8]) -> Vec<u8> {
        self.enc.packet(packet)
    }

    /// The server ends the session (type `0x93`).
    pub fn end_session(&mut self, error_type: u32, text: &str) -> Vec<u8> {
        let body = format!("errorType={error_type} errorString={text}\0");
        self.enc.encode(VENDOR_JUNIPER, FATAL, body.as_bytes())
    }

    /// New ESP keys from the server (a rekey).
    pub fn rekey(&mut self, keys: &EspKeys) -> Vec<u8> {
        let body = esp_body(keys);
        self.enc.encode(VENDOR_JUNIPER, CONFIG, &body)
    }

    fn message(&mut self, m: Message, out: &mut Vec<u8>) {
        match (m.vendor, m.kind) {
            (VENDOR_TCG, VERSION_REQUEST) => {
                out.extend(self.enc.encode(VENDOR_TCG, VERSION_RESPONSE, &[0, 0, 0, 2]));
            }
            (VENDOR_JUNIPER, CLIENT_INFO) => {
                self.seen.client_info = Some(String::from_utf8_lossy(&m.body).into_owned());
                out.extend(self.enc.encode(VENDOR_TCG, AUTH_CHALLENGE, &eap::AUTH_TYPE));
            }
            (VENDOR_TCG, AUTH_RESPONSE) => self.auth(&m.body, out),
            (VENDOR_JUNIPER, CONFIG) => {
                self.seen.client_esp = config::parse_esp_reply(&m.body).ok();
            }
            (VENDOR_JUNIPER, ESP_READY) => {
                self.seen.esp_ready = m.body.as_slice() == config::ESP_READY;
            }
            (VENDOR_JUNIPER, PACKET) => {
                // Echoed back.
                out.extend(self.enc.packet(&m.body));
                self.seen.packets.push(m.body);
            }
            (VENDOR_JUNIPER, LOGOUT) => self.seen.logged_out = true,
            _ => {}
        }
    }

    fn request(&mut self, avps: &[u8]) -> Vec<u8> {
        self.id = self.id.wrapping_add(1);
        let mut body = eap::AUTH_TYPE.to_vec();
        body.extend(eap::juniper(eap::REQUEST, self.id, eap::JUNIPER_AVPS, avps));
        self.enc.encode(VENDOR_TCG, AUTH_CHALLENGE, &body)
    }

    fn failure(&mut self) -> Vec<u8> {
        let mut body = eap::AUTH_TYPE.to_vec();
        body.extend(eap::outcome(eap::FAILURE, self.id));
        self.enc.encode(VENDOR_TCG, AUTH_CHALLENGE, &body)
    }

    fn auth(&mut self, body: &[u8], out: &mut Vec<u8>) {
        let Some(packet) = body.strip_prefix(&eap::AUTH_TYPE[..]) else {
            return;
        };
        let Ok(eap) = eap::parse(packet) else {
            return;
        };
        if eap.kind == Some(eap::TYPE_IDENTITY) {
            // The server's details first (nothing the client needs).
            let mut avps = Vec::new();
            avp::put_u32(&mut avps, code::AUTH_EXPIRY, 3600);
            out.extend(self.request(&avps));
            return;
        }
        if !eap.is_juniper(eap::JUNIPER_AVPS) {
            return;
        }
        let Ok(avps) = avp::parse(eap.data) else {
            out.extend(self.failure());
            return;
        };
        let text = |c: u32| avps.iter().find(|a| a.is(c)).map(|a| a.text());
        let inner = avps
            .iter()
            .find(|a| a.code == avp::EAP_MESSAGE)
            .map(|a| a.data.to_vec());
        match self.asking {
            None => {
                self.seen.os = text(code::OS);
                self.seen.user_agent = text(code::USER_AGENT);
                if let Some(cookie) = text(code::COOKIE) {
                    self.seen.cookie = Some(cookie.clone());
                    if cookie == self.script.cookie {
                        self.asks = VecDeque::from([Ask::Cookie]);
                    } else {
                        out.extend(self.failure());
                        return;
                    }
                }
            }
            Some(Ask::Notice) => {
                if avps
                    .iter()
                    .find(|a| a.is(code::NOTICE_SEEN))
                    .and_then(|a| a.u32())
                    != Some(1)
                {
                    out.extend(self.failure());
                    return;
                }
            }
            Some(Ask::Realm) => {
                let realm = text(code::REALM).unwrap_or_default();
                if !self.script.realms.contains(&realm) {
                    out.extend(self.failure());
                    return;
                }
                self.seen.realm = Some(realm);
            }
            Some(Ask::Role) => {
                let role = text(code::ROLE).unwrap_or_default();
                if !self.script.roles.contains(&role) {
                    out.extend(self.failure());
                    return;
                }
                self.seen.role = Some(role);
            }
            Some(Ask::Password) => {
                self.seen.username = text(code::USERNAME);
                let password = inner.as_deref().and_then(password_of);
                let right = self.seen.username.as_deref() == Some(self.script.username.as_str())
                    && password.as_deref() == Some(self.script.password.as_bytes());
                if !right {
                    self.seen.wrong_passwords += 1;
                    let again = if self.seen.wrong_passwords >= 3 {
                        eap::PASSWORD_FAILED
                    } else {
                        eap::PASSWORD_AGAIN
                    };
                    let msg = self.password_request(again);
                    out.extend(msg);
                    return;
                }
            }
            Some(Ask::Code) => {
                let code = inner.as_deref().and_then(|p| {
                    let e = eap::parse(p).ok()?;
                    (e.kind == Some(eap::TYPE_GTC))
                        .then(|| String::from_utf8_lossy(e.data).into_owned())
                });
                if code != self.script.code {
                    let msg = self.code_request();
                    out.extend(msg);
                    return;
                }
                self.seen.code = code;
            }
            Some(Ask::Sessions) => {
                let id = text(code::END_SESSION).unwrap_or_default();
                if !self.script.sessions.contains(&id) {
                    out.extend(self.failure());
                    return;
                }
                self.seen.ended_session = Some(id);
            }
            Some(Ask::Cookie) => {
                // The client's empty acknowledgement: signed in.
                self.seen.signed_in = true;
                let mut body = eap::AUTH_TYPE.to_vec();
                body.extend(eap::outcome(eap::SUCCESS, self.id));
                out.extend(self.enc.encode(VENDOR_TCG, AUTH_SUCCESS, &body));
                self.configuration(out);
                self.asking = None;
                return;
            }
        }
        let Some(next) = self.asks.pop_front() else {
            return;
        };
        self.asking = Some(next);
        let msg = self.ask(next);
        out.extend(msg);
    }

    fn password_request(&mut self, kind: u8) -> Vec<u8> {
        let mut avps = Vec::new();
        avp::put_str(&mut avps, code::USERNAME_LABEL, "User name");
        avp::put_str(&mut avps, code::PASSWORD_LABEL, "Password:");
        let mut data = vec![kind];
        if kind == eap::PASSWORD_FAILED {
            data.extend_from_slice(&[0x01, 2 + 14]);
            data.extend_from_slice(b"Account locked");
        }
        avp::put_eap(
            &mut avps,
            &eap::juniper(eap::REQUEST, 0x41, eap::JUNIPER_PASSWORD, &data),
        );
        self.request(&avps)
    }

    fn code_request(&mut self) -> Vec<u8> {
        let mut avps = Vec::new();
        avp::put_u32(&mut avps, code::PROMPT_MODE, 3);
        avp::put_str(&mut avps, code::SECOND_PASSWORD_LABEL, "Token code");
        avp::put_eap(
            &mut avps,
            &eap::simple(
                eap::REQUEST,
                0x42,
                eap::TYPE_GTC,
                b"Enter the code from your app",
            ),
        );
        self.request(&avps)
    }

    fn ask(&mut self, ask: Ask) -> Vec<u8> {
        let mut avps = Vec::new();
        match ask {
            Ask::Notice => {
                let text = self.script.notice.clone().unwrap_or_default();
                avp::put_str(&mut avps, code::NOTICE, &text);
            }
            Ask::Realm => {
                for realm in &self.script.realms {
                    avp::put_str(&mut avps, code::REALM_CHOICE, realm);
                }
            }
            Ask::Role => {
                for role in &self.script.roles {
                    avp::put_str(&mut avps, code::ROLE_CHOICE, role);
                }
            }
            Ask::Password => return self.password_request(eap::PASSWORD_ASK),
            Ask::Code => return self.code_request(),
            Ask::Sessions => {
                for (i, id) in self.script.sessions.iter().enumerate() {
                    let mut nested = Vec::new();
                    avp::put_str(&mut nested, code::SESSION_ID, id);
                    avp::put_str(
                        &mut nested,
                        code::SESSION_FROM,
                        &format!("192.0.2.{}", i + 10),
                    );
                    avp::put(
                        &mut nested,
                        code::SESSION_TIME,
                        &1_700_000_000u64.to_be_bytes(),
                    );
                    avp::put(&mut avps, code::SESSION, &nested);
                }
            }
            Ask::Cookie => avp::put_str(&mut avps, code::COOKIE, &self.script.cookie),
        }
        self.request(&avps)
    }

    /// The settings, the ESP keys when offered, and the end of the configuration.
    fn configuration(&mut self, out: &mut Vec<u8>) {
        let body = settings_body(&self.script);
        out.extend(self.enc.encode(VENDOR_JUNIPER, CONFIG, &body));
        if let Some((_, _, keys)) = &self.script.esp {
            let body = esp_body(keys);
            out.extend(self.enc.encode(VENDOR_JUNIPER, CONFIG, &body));
        }
        out.extend(self.enc.encode(VENDOR_JUNIPER, CONFIG_DONE, &[0; 4]));
    }
}

/// The password in a Juniper password answer.
fn password_of(packet: &[u8]) -> Option<Vec<u8>> {
    let e = eap::parse(packet).ok()?;
    if e.is_juniper(eap::JUNIPER_PASSWORD) {
        let [0x02, 0x02, len, rest @ ..] = e.data else {
            return None;
        };
        return rest
            .get(..usize::from(*len).checked_sub(2)?)
            .map(<[u8]>::to_vec);
    }
    if e.is_juniper(eap::JUNIPER_PASSWORD_FIXED) {
        let field = e.data.get(1..1 + eap::FIXED_SECRET)?;
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        return Some(field[..end].to_vec());
    }
    None
}

/// The network the fake server gives: 10.20.30.40/24, DNS 10.0.0.53, 10.0.0.0/8 through the
/// tunnel, 2001:db8:1::5/64, MTU 1400.
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 20, 30, 40);

fn settings_body(script: &Script) -> Vec<u8> {
    let mut body = vec![0u8; 16];
    body.extend_from_slice(&0x2c20_f000u32.to_be_bytes());
    body.extend_from_slice(&[0; 8]);
    body.extend_from_slice(&0x2e00u16.to_be_bytes());
    body.extend_from_slice(&24u16.to_be_bytes());
    body.extend_from_slice(&[1, 0, 0, 0]);
    body.extend_from_slice(&0x0700_0010u32.to_be_bytes());
    body.extend_from_slice(&0x0000_ffffu32.to_be_bytes());
    body.extend_from_slice(&[10, 0, 0, 0, 10, 255, 255, 255]);
    let attr = |out: &mut Vec<u8>, kind: u16, value: &[u8]| {
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    };
    let mut attrs = 0x0300_0000u32.to_be_bytes().to_vec();
    attr(&mut attrs, 0x0001, &ADDRESS.octets());
    attr(&mut attrs, 0x0002, &[255, 255, 255, 0]);
    attr(&mut attrs, 0x0003, &[10, 0, 0, 53]);
    let mut v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5].to_vec();
    v6.push(64);
    attr(&mut attrs, 0x0008, &v6);
    attr(&mut attrs, 0x4006, b"corp.example.com\0");
    attr(&mut attrs, 0x4005, &1400u32.to_be_bytes());
    if let Some((cipher, hmac, _)) = &script.esp {
        attr(&mut attrs, 0x4010, &cipher.id().to_be_bytes());
        attr(&mut attrs, 0x4011, &hmac.id().to_be_bytes());
        attr(&mut attrs, 0x4016, &script.esp_port.to_be_bytes());
        attr(&mut attrs, 0x4012, &3600u32.to_be_bytes());
    }
    body.extend_from_slice(&((attrs.len() + 4) as u32).to_be_bytes());
    body.extend_from_slice(&attrs);
    let len = body.len() as u32;
    body[0x18..0x1c].copy_from_slice(&len.to_be_bytes());
    body
}

fn esp_body(keys: &EspKeys) -> Vec<u8> {
    let mut body = config::esp_reply(keys, keys);
    body.truncate(0x2a + keys.secrets().len());
    let len = body.len() as u32;
    body[0x18..0x1c].copy_from_slice(&len.to_be_bytes());
    body[0x1c..0x20].copy_from_slice(&(len - 0x1c).to_be_bytes());
    body
}

/// A blocking "connection" to a [`FakeServer`] in the same thread: what is written goes to
/// the server, and its answers are what is read.
pub struct Loopback {
    pub server: FakeServer,
    answers: VecDeque<u8>,
}

impl Loopback {
    pub fn new(script: Script) -> Loopback {
        Loopback {
            server: FakeServer::new(script),
            answers: VecDeque::new(),
        }
    }
}

impl Read for Loopback {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.answers.len());
        for (slot, byte) in buf.iter_mut().zip(self.answers.drain(..n)) {
            *slot = byte;
        }
        Ok(n)
    }
}

impl Write for Loopback {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let answer = self.server.feed(buf);
        self.answers.extend(answer);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use polytunnel_core::Secret;

    use super::*;
    use crate::auth::{Answer, Client, Question};
    use crate::error::PulseError;
    use crate::login::{Preset, Prompter, Target, login};

    fn secret() -> String {
        ["not", "real"].join("-")
    }

    fn wrong() -> String {
        ["also", "wrong"].join("-")
    }

    fn client() -> Client {
        Client {
            computer: "test pc".into(),
            user_agent: "Pulse-Secure/0 (test)".into(),
            os: "Windows",
        }
    }

    const TARGET: Target<'static> = Target {
        host: "vpn.example.com",
        path: "/",
    };

    /// Answers from a list, and records the questions.
    #[derive(Default)]
    struct Scripted {
        answers: VecDeque<Answer>,
        asked: Vec<Question>,
        lines: Vec<String>,
    }

    impl Prompter for Scripted {
        fn ask(&mut self, question: &Question) -> Result<Answer, PulseError> {
            self.asked.push(question.clone());
            self.answers.pop_front().ok_or(PulseError::Cancelled)
        }

        fn progress(&mut self, line: &str) {
            self.lines.push(line.to_string());
        }
    }

    fn login_as(username: &str, secret: String) -> Answer {
        Answer::Login {
            username: Some(username.into()),
            secret: Secret::new(secret),
        }
    }

    #[test]
    fn password_sign_in() {
        let mut conn = Loopback::new(Script::new("a.user", &secret(), "FAKE-dsid-0001"));
        let mut prompter = Scripted {
            answers: VecDeque::from([login_as("a.user", secret())]),
            ..Default::default()
        };
        let cookie = login(
            &mut conn,
            TARGET,
            &client(),
            Preset::default(),
            &mut prompter,
        )
        .unwrap();
        assert_eq!(cookie.expose(), "FAKE-dsid-0001");
        let seen = &conn.server.seen;
        assert!(seen.signed_in);
        assert_eq!(seen.username.as_deref(), Some("a.user"));
        assert_eq!(seen.os.as_deref(), Some("Windows"));
        assert_eq!(seen.user_agent.as_deref(), Some("Pulse-Secure/0 (test)"));
        assert_eq!(
            seen.client_info.as_deref(),
            Some("clientHostName=testpc clientCapabilities={}\n\0")
        );
        let [Question::Password(c)] = prompter.asked.as_slice() else {
            panic!("{:?}", prompter.asked);
        };
        assert!(c.username && !c.retry && !c.second);
        assert_eq!(c.username_label, "User name");
        assert_eq!(
            c.secret_label,
            ["Pass", "word"].concat(),
            "the trailing colon goes"
        );
    }

    #[test]
    fn realm_role_notice_wrong_password_code_and_sessions() {
        let mut script = Script::new("a.user", &secret(), "FAKE-dsid-0002");
        script.realms = vec!["Staff".into(), "Contractors".into()];
        script.roles = vec!["Europe".into(), "Americas".into()];
        script.notice = Some("Authorised use only".into());
        let code = ["12", "34", "56"].concat();
        script.code = Some(code.clone());
        script.sessions = vec!["sid-1".into(), "sid-2".into()];
        let mut conn = Loopback::new(script);
        let mut prompter = Scripted {
            answers: VecDeque::from([
                // The role (the realm comes from the profile).
                Answer::Choice("2".into()),
                login_as("a.user", wrong()),
                login_as("a.user", secret()),
                Answer::Login {
                    username: None,
                    secret: Secret::new(code.clone()),
                },
                Answer::EndSession("sid-2".into()),
            ]),
            ..Default::default()
        };
        let preset = Preset {
            realm: Some("staff"),
            role: None,
        };
        let cookie = login(&mut conn, TARGET, &client(), preset, &mut prompter).unwrap();
        assert_eq!(cookie.expose(), "FAKE-dsid-0002");
        let seen = &conn.server.seen;
        assert_eq!(seen.realm.as_deref(), Some("Staff"), "matched in any case");
        assert_eq!(seen.role.as_deref(), Some("Americas"), "chosen by number");
        assert_eq!(seen.wrong_passwords, 1);
        assert_eq!(seen.code.as_deref(), Some(code.as_str()));
        assert_eq!(seen.ended_session.as_deref(), Some("sid-2"));
        assert!(prompter.lines.iter().any(|l| l == "Authorised use only"));
        assert!(
            prompter
                .lines
                .iter()
                .any(|l| l.contains("Choosing the realm staff"))
        );
        let kinds: Vec<&str> = prompter
            .asked
            .iter()
            .map(|q| match q {
                Question::Realm { .. } => "realm",
                Question::Role { .. } => "role",
                Question::Password(c) if c.retry => "password again",
                Question::Password(_) => "password",
                Question::Code(c) => {
                    assert!(!c.username && c.second);
                    assert_eq!(c.secret_label, "Token code");
                    assert_eq!(c.message.as_deref(), Some("Enter the code from your app"));
                    "code"
                }
                Question::Session { sessions } => {
                    assert_eq!(sessions.len(), 2);
                    assert_eq!(sessions[1].from, "192.0.2.11");
                    "session"
                }
            })
            .collect();
        assert_eq!(
            kinds,
            ["role", "password", "password again", "code", "session"]
        );
    }

    #[test]
    fn a_realm_the_server_lacks_and_a_locked_account() {
        let mut script = Script::new("a.user", &secret(), "FAKE-dsid-0003");
        script.realms = vec!["Staff".into()];
        let mut conn = Loopback::new(script);
        let preset = Preset {
            realm: Some("Guests"),
            role: None,
        };
        let e = login(
            &mut conn,
            TARGET,
            &client(),
            preset,
            &mut Scripted::default(),
        )
        .unwrap_err();
        assert_eq!(
            e,
            PulseError::AuthFailed("the server has no realm \"Guests\" (it has Staff)".into())
        );

        let mut conn = Loopback::new(Script::new("a.user", &secret(), "FAKE-dsid-0004"));
        let mut prompter = Scripted {
            answers: (0..3).map(|_| login_as("a.user", wrong())).collect(),
            ..Default::default()
        };
        let e = login(
            &mut conn,
            TARGET,
            &client(),
            Preset::default(),
            &mut prompter,
        )
        .unwrap_err();
        assert_eq!(e, PulseError::AuthFailed("Account locked".into()));
    }

    #[test]
    fn cancelling_stops_the_sign_in() {
        let mut conn = Loopback::new(Script::new("a.user", &secret(), "FAKE-dsid-0005"));
        let e = login(
            &mut conn,
            TARGET,
            &client(),
            Preset::default(),
            &mut Scripted::default(),
        )
        .unwrap_err();
        assert_eq!(e, PulseError::Cancelled);
        assert!(!conn.server.seen.signed_in);
    }
}
