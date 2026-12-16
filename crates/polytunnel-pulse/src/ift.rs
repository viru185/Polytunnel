//! IF-T/TLS (TCG "IF-T: Binding to TLS"): the HTTP upgrade that starts it, the 16-byte message
//! header, and version negotiation.
//!
//! Every message after the upgrade is a header (all big-endian) and a body:
//!
//! ```text
//! 0      reserved (1 byte) + vendor (3 bytes)
//! 4      message type
//! 8      length, header included
//! 12     sequence number (counts the sender's messages from 0)
//! 16     body
//! ```
//!
//! TCG messages carry the version exchange and the sign-in; Juniper's (the vendor behind Pulse)
//! carry the configuration, IP packets and the rest of the tunnel.

use crate::error::PulseError;

/// The Trusted Computing Group: version negotiation and the sign-in exchange.
pub const VENDOR_TCG: u32 = 0x00_5597;
/// Juniper Networks, Pulse's original maker: everything in the tunnel.
pub const VENDOR_JUNIPER: u32 = 0x00_0a4c;

// TCG message types.
pub const VERSION_REQUEST: u32 = 1;
pub const VERSION_RESPONSE: u32 = 2;
pub const AUTH_CHALLENGE: u32 = 5;
pub const AUTH_RESPONSE: u32 = 6;
pub const AUTH_SUCCESS: u32 = 7;

// Juniper message types.
/// Network settings, and the ESP keys.
pub const CONFIG: u32 = 1;
/// One IP packet.
pub const PACKET: u32 = 4;
/// `ncmo=1`: the client is ready for ESP.
pub const ESP_READY: u32 = 5;
/// The client's name and capabilities, before the sign-in.
pub const CLIENT_INFO: u32 = 0x88;
/// The client leaves (signs out).
pub const LOGOUT: u32 = 0x89;
/// The end of the configuration.
pub const CONFIG_DONE: u32 = 0x8f;
/// The server ends the session, with a reason.
pub const FATAL: u32 = 0x93;
/// Licence details (sent once the tunnel is up; nothing to do with them).
pub const LICENCE: u32 = 0x96;

pub const HEADER_LEN: usize = 16;
/// The largest message accepted (a configuration with many routes is a few kilobytes).
pub const MAX_MESSAGE: usize = 256 * 1024;
/// The longest upgrade answer read.
pub const MAX_HEAD: usize = 16 * 1024;

const STEP: &str = "IF-T";

/// One IF-T message.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub vendor: u32,
    pub kind: u32,
    pub body: Vec<u8>,
}

impl Message {
    pub fn is(&self, vendor: u32, kind: u32) -> bool {
        self.vendor == vendor && self.kind == kind
    }
}

/// Bodies carry passwords and keys: only the vendor, type and size are shown.
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Message({:#x}/{:#x}, {} bytes)",
            self.vendor,
            self.kind,
            self.body.len()
        )
    }
}

/// Frames messages, numbering them in order.
#[derive(Debug, Default)]
pub struct Encoder {
    next: u32,
}

impl Encoder {
    pub fn encode(&mut self, vendor: u32, kind: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&(vendor & 0x00ff_ffff).to_be_bytes());
        out.extend_from_slice(&kind.to_be_bytes());
        let len = u32::try_from(HEADER_LEN + body.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.next.to_be_bytes());
        out.extend_from_slice(body);
        self.next = self.next.wrapping_add(1);
        out
    }

    /// One IP packet for the TLS tunnel.
    pub fn packet(&mut self, packet: &[u8]) -> Vec<u8> {
        self.encode(VENDOR_JUNIPER, PACKET, packet)
    }
}

/// Splits a byte stream into messages.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    start: usize,
}

impl Decoder {
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.start > 0 && self.start >= self.buf.len() / 2 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes received but not yet part of a whole message.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.start
    }

    pub fn next_message(&mut self) -> Result<Option<Message>, PulseError> {
        let rest = &self.buf[self.start..];
        if rest.len() < HEADER_LEN {
            return Ok(None);
        }
        let word =
            |at: usize| u32::from_be_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
        let len = word(8) as usize;
        if !(HEADER_LEN..=MAX_MESSAGE).contains(&len) {
            return Err(PulseError::bad(STEP, format!("a message of {len} bytes")));
        }
        if rest.len() < len {
            return Ok(None);
        }
        let message = Message {
            vendor: word(0) & 0x00ff_ffff,
            kind: word(4),
            body: rest[HEADER_LEN..len].to_vec(),
        };
        self.start += len;
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
        Ok(Some(message))
    }
}

/// The request that turns the HTTPS connection into IF-T. `host`: the `Host` header
/// (`host[:port]`); `path`: the sign-in URL's path (`/` or a realm's own sign-in URL).
pub fn upgrade_request(host: &str, path: &str, user_agent: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\n\
         Content-Type: EAP\r\nUpgrade: IF-T/TLS 1.0\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// Checks the answer to [`upgrade_request`]: `101 Switching Protocols`, or why not.
pub fn check_upgrade(head: &str) -> Result<(), PulseError> {
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| PulseError::bad("upgrade", "not an HTTP answer"))?;
    match status {
        101 => Ok(()),
        301 | 302 | 303 | 307 | 308 => {
            let location = head
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("location")
                        .then(|| value.trim().to_string())
                })
                .unwrap_or_default();
            Err(PulseError::Unsupported(format!(
                "the server sends the sign-in elsewhere ({location}); use that address in the \
                 profile, or the server may not offer Pulse Connect Secure here"
            )))
        }
        _ => Err(PulseError::Unsupported(format!(
            "the server did not start the Pulse sign-in (HTTP {status}); check the address, \
             or the server may not offer Pulse Connect Secure here"
        ))),
    }
}

/// The version request's body: versions 1 to 2, preferring 2 (servers offer HMAC-SHA-256 for
/// ESP only to version 2 clients).
pub const VERSION_OFFER: [u8; 4] = [0, 1, 2, 2];

/// The version the server chose.
pub fn chosen_version(message: &Message) -> Result<u8, PulseError> {
    if !message.is(VENDOR_TCG, VERSION_RESPONSE) || message.body.len() != 4 {
        return Err(PulseError::bad(
            "version",
            format!("{message:?} instead of the version answer"),
        ));
    }
    match message.body[3] {
        v @ 1..=2 => Ok(v),
        v => Err(PulseError::Unsupported(format!(
            "the server speaks IF-T/TLS version {v}, which Polytunnel doesn't know"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_in_pieces() {
        let mut enc = Encoder::default();
        let mut bytes = enc.encode(VENDOR_TCG, VERSION_REQUEST, &VERSION_OFFER);
        assert_eq!(
            bytes,
            [
                0, 0, 0x55, 0x97, 0, 0, 0, 1, 0, 0, 0, 0x14, 0, 0, 0, 0, 0, 1, 2, 2
            ]
        );
        let second = enc.packet(&[0x45, 1, 2, 3]);
        assert_eq!(&second[12..16], &[0, 0, 0, 1], "numbered in order");
        bytes.extend_from_slice(&second);
        let mut dec = Decoder::default();
        dec.feed(&bytes[..7]);
        assert_eq!(dec.next_message().unwrap(), None);
        dec.feed(&bytes[7..25]);
        let first = dec.next_message().unwrap().unwrap();
        assert!(first.is(VENDOR_TCG, VERSION_REQUEST));
        assert_eq!(first.body, VERSION_OFFER);
        assert_eq!(dec.next_message().unwrap(), None);
        dec.feed(&bytes[25..]);
        let packet = dec.next_message().unwrap().unwrap();
        assert!(packet.is(VENDOR_JUNIPER, PACKET));
        assert_eq!(packet.body, [0x45, 1, 2, 3]);
        assert_eq!(dec.pending(), 0);
    }

    #[test]
    fn a_damaged_length_is_an_error() {
        let mut dec = Decoder::default();
        dec.feed(&[0, 0, 0x0a, 0x4c, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0, 0]);
        assert!(dec.next_message().is_err());
    }

    #[test]
    fn the_upgrade() {
        let req = String::from_utf8(upgrade_request("vpn.example.com", "/", "UA")).unwrap();
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: vpn.example.com\r\n"));
        assert!(req.contains("Upgrade: IF-T/TLS 1.0\r\n"));
        assert!(req.contains("Content-Type: EAP\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
        assert_eq!(
            check_upgrade("HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            Ok(())
        );
        let moved =
            check_upgrade("HTTP/1.1 302 Found\r\nLocation: https://vpn2.example.com/\r\n\r\n")
                .unwrap_err();
        assert!(moved.to_string().contains("vpn2.example.com"), "{moved}");
        assert!(check_upgrade("HTTP/1.1 404 Not Found\r\n\r\n").is_err());
        assert!(check_upgrade("garbage").is_err());
    }

    #[test]
    fn versions() {
        let answer = |body: Vec<u8>| Message {
            vendor: VENDOR_TCG,
            kind: VERSION_RESPONSE,
            body,
        };
        assert_eq!(chosen_version(&answer(vec![0, 0, 0, 2])), Ok(2));
        assert_eq!(chosen_version(&answer(vec![0, 0, 0, 1])), Ok(1));
        assert!(chosen_version(&answer(vec![0, 0, 0, 3])).is_err());
        assert!(chosen_version(&answer(vec![0, 0, 2])).is_err());
    }
}
