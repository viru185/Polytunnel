//! The sign-in over a blocking connection, asking a [`Prompter`].

use std::io::{Read, Write};

use polytunnel_core::Secret;

use crate::auth::{Answer, Client, Question, SignIn, Step};
use crate::error::PulseError;
use crate::ift::{self, Decoder, MAX_HEAD, Message};

/// More steps than this and the server is going round in circles.
const MAX_STEPS: usize = 48;

/// Asks the user.
pub trait Prompter {
    fn ask(&mut self, question: &Question) -> Result<Answer, PulseError>;

    /// A line of progress, or a notice from the server.
    fn progress(&mut self, _line: &str) {}
}

/// Answers the profile already holds: the realm and role to choose.
#[derive(Debug, Clone, Copy, Default)]
pub struct Preset<'a> {
    pub realm: Option<&'a str>,
    pub role: Option<&'a str>,
}

/// Where to sign in: the `Host` header (`host[:port]`) and the sign-in URL's path.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub host: &'a str,
    pub path: &'a str,
}

/// Reads the upgrade's answer, up to the blank line (byte by byte, so nothing after it is
/// consumed).
pub fn read_head<S: Read>(stream: &mut S) -> Result<String, PulseError> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > MAX_HEAD {
            return Err(PulseError::bad("upgrade", "the answer is too long"));
        }
        if stream.read(&mut byte)? == 0 {
            return Err(PulseError::Network(
                "the server closed the connection".into(),
            ));
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// The next whole message.
fn next_message<S: Read>(
    stream: &mut S,
    decoder: &mut Decoder,
    buf: &mut [u8],
) -> Result<Message, PulseError> {
    loop {
        if let Some(message) = decoder.next_message()? {
            return Ok(message);
        }
        let n = stream.read(buf)?;
        if n == 0 {
            return Err(PulseError::Network(
                "the server closed the connection".into(),
            ));
        }
        decoder.feed(&buf[..n]);
    }
}

/// Signs in on `stream` (TLS to the server, nothing sent yet) and returns the session cookie.
/// The connection is not needed afterwards: the tunnel comes back with the cookie.
pub fn login<S: Read + Write>(
    stream: &mut S,
    target: Target<'_>,
    client: &Client,
    preset: Preset<'_>,
    prompter: &mut dyn Prompter,
) -> Result<Secret, PulseError> {
    stream.write_all(&ift::upgrade_request(
        target.host,
        target.path,
        &client.user_agent,
    ))?;
    stream.flush()?;
    ift::check_upgrade(&read_head(stream)?)?;
    let mut sign_in = SignIn::new(client.clone());
    stream.write_all(&sign_in.start())?;
    stream.flush()?;
    let mut decoder = Decoder::default();
    let mut buf = vec![0u8; 16 * 1024];
    // Each preset goes in once; asked again, the user decides.
    let (mut realm, mut role) = (preset.realm, preset.role);
    for _ in 0..MAX_STEPS {
        let message = next_message(stream, &mut decoder, &mut buf)?;
        let step = sign_in.on_message(message);
        for notice in sign_in.notices() {
            prompter.progress(&notice);
        }
        let bytes = match step? {
            Step::Send(bytes) => bytes,
            Step::Done(cookie) => return Ok(cookie),
            Step::Ask(question) => {
                let preset = match &question {
                    Question::Realm { .. } => realm.take(),
                    Question::Role { .. } => role.take(),
                    _ => None,
                };
                let answer = match preset.filter(|p| !p.trim().is_empty()) {
                    Some(value) => {
                        if let Question::Realm { .. } = question {
                            prompter.progress(&format!("Choosing the realm {value}..."));
                        } else {
                            prompter.progress(&format!("Choosing the role {value}..."));
                        }
                        Answer::Choice(value.to_string())
                    }
                    None => prompter.ask(&question)?,
                };
                sign_in.answer(answer)?
            }
        };
        stream.write_all(&bytes)?;
        stream.flush()?;
    }
    Err(PulseError::bad(
        "sign-in",
        "too many steps; the server keeps asking",
    ))
}
