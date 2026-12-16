//! EAP packets (RFC 3748) as Pulse uses them: Juniper's expanded types (RFC 3748 §5.7) and
//! Generic Token Card for codes.
//!
//! ```text
//! 0  code (1 request, 2 response, 3 success, 4 failure)
//! 1  identifier (a response repeats its request's)
//! 2  length (2 bytes, the whole packet)
//! 4  type; expanded (0xfe): vendor (3 bytes) and vendor type (4 bytes) follow
//! ```

use crate::error::PulseError;
use crate::ift::VENDOR_JUNIPER;

pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;

pub const TYPE_IDENTITY: u8 = 1;
/// Generic Token Card: a one-time code.
pub const TYPE_GTC: u8 = 6;
/// EAP-TTLS: a TLS session inside the sign-in (servers use it for certificates).
pub const TYPE_TTLS: u8 = 0x15;
pub const TYPE_EXPANDED: u8 = 0xfe;

// Juniper's expanded types.
/// A list of attributes ([`crate::avp`]): the sign-in's questions and answers.
pub const JUNIPER_AVPS: u32 = 1;
/// A password question.
pub const JUNIPER_PASSWORD: u32 = 2;
/// The host checker.
pub const JUNIPER_HOST_CHECK: u32 = 3;
/// A password question in the newer, fixed-size form.
pub const JUNIPER_PASSWORD_FIXED: u32 = 5;

/// The authentication type every sign-in message starts with: Juniper's type 1.
pub const AUTH_TYPE: [u8; 4] = [0x00, 0x0a, 0x4c, 0x01];

// Password questions (the first byte of a Juniper password request).
pub const PASSWORD_ASK: u8 = 0x01;
pub const PASSWORD_AGAIN: u8 = 0x81;
pub const PASSWORD_CHANGE: u8 = 0x43;
pub const PASSWORD_FAILED: u8 = 0xc5;

/// The longest password or code a response can carry (a 1-byte length that counts itself and
/// its tag).
pub const MAX_SECRET: usize = 253;
/// The fixed-size password form's field.
pub const FIXED_SECRET: usize = 18;

/// One EAP packet, borrowed from the message it came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eap<'a> {
    pub code: u8,
    pub id: u8,
    /// `None` for success and failure, which have no type.
    pub kind: Option<u8>,
    /// For expanded types: (vendor, vendor type).
    pub expanded: Option<(u32, u32)>,
    /// What follows the type (and the expanded type's vendor fields).
    pub data: &'a [u8],
}

impl Eap<'_> {
    /// Juniper's expanded type `subtype`?
    pub fn is_juniper(&self, subtype: u32) -> bool {
        self.expanded == Some((VENDOR_JUNIPER, subtype))
    }
}

pub fn parse(bytes: &[u8]) -> Result<Eap<'_>, PulseError> {
    let bad = |detail: &str| PulseError::bad("sign-in", format!("EAP: {detail}"));
    if bytes.len() < 4 {
        return Err(bad("too short"));
    }
    let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if len < 4 || len > bytes.len() {
        return Err(bad("bad length"));
    }
    let bytes = &bytes[..len];
    let (code, id) = (bytes[0], bytes[1]);
    if matches!(code, SUCCESS | FAILURE) || len == 4 {
        return Ok(Eap {
            code,
            id,
            kind: None,
            expanded: None,
            data: &[],
        });
    }
    let kind = bytes[4];
    if kind == TYPE_EXPANDED {
        if len < 12 {
            return Err(bad("cut-off expanded type"));
        }
        let vendor = u32::from_be_bytes([0, bytes[5], bytes[6], bytes[7]]);
        let subtype = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        return Ok(Eap {
            code,
            id,
            kind: Some(kind),
            expanded: Some((vendor, subtype)),
            data: &bytes[12..],
        });
    }
    Ok(Eap {
        code,
        id,
        kind: Some(kind),
        expanded: None,
        data: &bytes[5..],
    })
}

fn with_length(mut packet: Vec<u8>) -> Vec<u8> {
    let len = u16::try_from(packet.len()).unwrap_or(u16::MAX);
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}

/// A packet of an ordinary type (identity, GTC).
pub fn simple(code: u8, id: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![code, id, 0, 0, kind];
    packet.extend_from_slice(data);
    with_length(packet)
}

/// A packet of Juniper's expanded type `subtype`.
pub fn juniper(code: u8, id: u8, subtype: u32, data: &[u8]) -> Vec<u8> {
    let vendor = VENDOR_JUNIPER.to_be_bytes();
    let mut packet = vec![
        code,
        id,
        0,
        0,
        TYPE_EXPANDED,
        vendor[1],
        vendor[2],
        vendor[3],
    ];
    packet.extend_from_slice(&subtype.to_be_bytes());
    packet.extend_from_slice(data);
    with_length(packet)
}

/// A success or failure packet.
pub fn outcome(code: u8, id: u8) -> Vec<u8> {
    vec![code, id, 0, 4]
}

/// The answer to a password question: the tag `02`, then the password as a field of type 2
/// (its length counts the type and length bytes).
pub fn password_answer(id: u8, password: &[u8]) -> Result<Vec<u8>, PulseError> {
    if password.len() > MAX_SECRET {
        return Err(PulseError::AuthFailed("the password is too long".into()));
    }
    let mut data = vec![0x02, 0x02, password.len() as u8 + 2];
    data.extend_from_slice(password);
    Ok(juniper(RESPONSE, id, JUNIPER_PASSWORD, &data))
}

/// The answer to a fixed-size password question: `01`, then the password cut or padded with
/// zeros to 18 bytes (what the official client sends).
pub fn fixed_password_answer(id: u8, password: &[u8]) -> Vec<u8> {
    let mut data = vec![0x01];
    let mut field = [0u8; FIXED_SECRET];
    let n = password.len().min(FIXED_SECRET);
    field[..n].copy_from_slice(&password[..n]);
    data.extend_from_slice(&field);
    juniper(RESPONSE, id, JUNIPER_PASSWORD_FIXED, &data)
}

/// The text of a failed-password message: fields after the request byte, type 1 holding the
/// text.
pub fn password_failure_text(data: &[u8]) -> Option<String> {
    let mut rest = data.get(1..)?;
    while rest.len() >= 2 {
        let (kind, len) = (rest[0], usize::from(rest[1]));
        if len < 2 || len > rest.len() {
            return None;
        }
        if kind == 0x01 {
            let text = String::from_utf8_lossy(&rest[2..len])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            return (!text.is_empty()).then_some(text);
        }
        rest = &rest[len..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_expanded_packets() {
        let identity = simple(RESPONSE, 1, TYPE_IDENTITY, b"anonymous");
        assert_eq!(&identity[..5], &[2, 1, 0, 14, 1]);
        let parsed = parse(&identity).unwrap();
        assert_eq!(parsed.kind, Some(TYPE_IDENTITY));
        assert_eq!(parsed.data, b"anonymous");

        let packet = juniper(REQUEST, 9, JUNIPER_AVPS, &[1, 2, 3, 4]);
        assert_eq!(
            packet,
            [1, 9, 0, 16, 0xfe, 0, 0x0a, 0x4c, 0, 0, 0, 1, 1, 2, 3, 4]
        );
        let parsed = parse(&packet).unwrap();
        assert!(parsed.is_juniper(JUNIPER_AVPS));
        assert_eq!(parsed.data, &[1, 2, 3, 4]);
        assert_eq!(parse(&outcome(SUCCESS, 3)).unwrap().code, SUCCESS);
        assert!(parse(&[1, 2, 0, 9, 4]).is_err());
    }

    #[test]
    fn password_answers() {
        let secret = ["pa", "ss"].concat();
        let answer = password_answer(4, secret.as_bytes()).unwrap();
        let parsed = parse(&answer).unwrap();
        assert!(parsed.is_juniper(JUNIPER_PASSWORD));
        assert_eq!(parsed.data, [&[2u8, 2, 6][..], secret.as_bytes()].concat());
        assert_eq!(answer.len(), 15 + secret.len());
        assert!(password_answer(4, &[b'x'; 254]).is_err());

        let fixed = fixed_password_answer(5, secret.as_bytes());
        assert_eq!(fixed.len(), 12 + 1 + FIXED_SECRET);
        let parsed = parse(&fixed).unwrap();
        assert_eq!(parsed.data[0], 1);
        assert_eq!(&parsed.data[1..5], secret.as_bytes());
        assert!(parsed.data[5..].iter().all(|&b| b == 0));
    }

    #[test]
    fn failure_text() {
        let mut data = vec![PASSWORD_FAILED, 0x01, 9];
        data.extend_from_slice(b"Locked\0");
        assert_eq!(password_failure_text(&data).as_deref(), Some("Locked"));
        assert_eq!(password_failure_text(&[PASSWORD_FAILED]), None);
    }
}
