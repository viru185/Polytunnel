//! Attribute-value pairs, laid out like Diameter's (RFC 6733 §4.1, as used by EAP-TTLS,
//! RFC 5281):
//!
//! ```text
//! 0      code (4 bytes)
//! 4      flags (1 byte): 0x80 a vendor follows, 0x40 mandatory
//! 5      length (3 bytes): header, vendor and data, not the padding
//! 8      vendor (4 bytes, when flagged)
//! 8/12   data, then zeros up to a multiple of 4
//! ```
//!
//! Pulse's own attributes carry vendor 0x583; the EAP-Message attribute (79) carries a whole
//! EAP packet and has no vendor.

use crate::error::PulseError;

pub const FLAG_VENDOR: u8 = 0x80;
pub const FLAG_MANDATORY: u8 = 0x40;
/// The vendor on Pulse's attributes.
pub const VENDOR_PULSE: u32 = 0x583;
/// EAP-Message: a whole EAP packet.
pub const EAP_MESSAGE: u32 = 79;

/// Pulse's attribute codes (vendor 0x583).
pub mod code {
    /// A realm the user may choose (one attribute per realm).
    pub const REALM_CHOICE: u32 = 0xd4e;
    /// The server wants the realm typed.
    pub const REALM_ENTRY: u32 = 0xd4f;
    /// The client's realm.
    pub const REALM: u32 = 0xd50;
    /// A role the user may choose (one per role). OpenConnect calls this list a "region".
    pub const ROLE_CHOICE: u32 = 0xd51;
    /// The client's role.
    pub const ROLE: u32 = 0xd52;
    /// The session cookie (`DSID`): the server's last word in a sign-in, and the client's
    /// first when it comes back with a session.
    pub const COOKIE: u32 = 0xd53;
    /// How long the sign-in lasts, in seconds.
    pub const AUTH_EXPIRY: u32 = 0xd5c;
    /// The client's operating system.
    pub const OS: u32 = 0xd5e;
    /// The sign-in failed: a 4-byte reason code.
    pub const FAILURE: u32 = 0xd60;
    /// One of the user's sessions, when there are too many (nested attributes).
    pub const SESSION: u32 = 0xd65;
    pub const SESSION_ID: u32 = 0xd66;
    pub const SESSION_FROM: u32 = 0xd67;
    /// When the session started: 8 bytes, Unix seconds.
    pub const SESSION_TIME: u32 = 0xd68;
    /// The session the client chose to end.
    pub const END_SESSION: u32 = 0xd69;
    pub const USERNAME: u32 = 0xd6d;
    pub const USER_AGENT: u32 = 0xd70;
    /// What the next answer holds: 1 username and password, 3 or 15 the password only,
    /// 5 the username only.
    pub const PROMPT_MODE: u32 = 0xd73;
    pub const IDLE_TIMEOUT: u32 = 0xd75;
    /// A sign-in notice to show the user.
    pub const NOTICE: u32 = 0xd7b;
    /// The client has shown the notice (4 bytes: 1).
    pub const NOTICE_SEEN: u32 = 0xd7c;
    /// The labels of the first sign-in step's username and password fields.
    pub const FIELD1_LABEL: u32 = 0xd80;
    pub const FIELD2_LABEL: u32 = 0xd81;
    /// The labels of the second step's fields.
    pub const SECOND_STEP_FIELD1_LABEL: u32 = 0xd82;
    pub const SECOND_STEP_FIELD2_LABEL: u32 = 0xd83;
}

/// Failure reasons in [`code::FAILURE`].
pub const FAILURE_LOCKED_OUT: u32 = 0x0d;
pub const FAILURE_CERTIFICATE_REQUIRED: u32 = 0x0e;

/// One attribute, borrowed from the message it came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Avp<'a> {
    pub code: u32,
    pub flags: u8,
    /// 0 when no vendor is given.
    pub vendor: u32,
    pub data: &'a [u8],
}

impl<'a> Avp<'a> {
    /// One of Pulse's attributes called `code`?
    pub fn is(&self, code: u32) -> bool {
        self.code == code && self.vendor == VENDOR_PULSE
    }

    pub fn mandatory(&self) -> bool {
        self.flags & FLAG_MANDATORY != 0
    }

    /// The data as text (trailing NULs dropped, invalid UTF-8 replaced).
    pub fn text(&self) -> String {
        let end = self.data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        String::from_utf8_lossy(&self.data[..end]).into_owned()
    }

    pub fn u32(&self) -> Option<u32> {
        let bytes: [u8; 4] = self.data.try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }
}

/// Every attribute in `bytes`.
pub fn parse(bytes: &[u8]) -> Result<Vec<Avp<'_>>, PulseError> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.len() < 8 {
            if rest.iter().all(|&b| b == 0) {
                break;
            }
            return Err(PulseError::bad("sign-in", "a cut-off attribute"));
        }
        let code = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let flags = rest[4];
        let len = usize::from(rest[5]) << 16 | usize::from(rest[6]) << 8 | usize::from(rest[7]);
        let header = if flags & FLAG_VENDOR != 0 { 12 } else { 8 };
        if len < header || len > rest.len() {
            return Err(PulseError::bad(
                "sign-in",
                format!("attribute {code:#x} has a bad length ({len})"),
            ));
        }
        let vendor = if header == 12 {
            u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]])
        } else {
            0
        };
        out.push(Avp {
            code,
            flags,
            vendor,
            data: &rest[header..len],
        });
        let padded = len.div_ceil(4) * 4;
        rest = &rest[padded.min(rest.len())..];
    }
    Ok(out)
}

fn put_header(out: &mut Vec<u8>, code: u32, flags: u8, len: usize) {
    out.extend_from_slice(&code.to_be_bytes());
    out.push(flags);
    let len = u32::try_from(len).unwrap_or(0x00ff_ffff).min(0x00ff_ffff);
    out.extend_from_slice(&len.to_be_bytes()[1..]);
}

fn pad(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// Appends one of Pulse's attributes.
pub fn put(out: &mut Vec<u8>, code: u32, data: &[u8]) {
    put_header(out, code, FLAG_VENDOR, 12 + data.len());
    out.extend_from_slice(&VENDOR_PULSE.to_be_bytes());
    out.extend_from_slice(data);
    pad(out);
}

pub fn put_str(out: &mut Vec<u8>, code: u32, text: &str) {
    put(out, code, text.as_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, code: u32, value: u32) {
    put(out, code, &value.to_be_bytes());
}

/// Appends an EAP-Message attribute holding `eap`.
pub fn put_eap(out: &mut Vec<u8>, eap: &[u8]) {
    put_header(out, EAP_MESSAGE, FLAG_MANDATORY, 8 + eap.len());
    out.extend_from_slice(eap);
    pad(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_round_trip_with_padding() {
        let mut out = Vec::new();
        put_str(&mut out, code::REALM, "Staff");
        put_u32(&mut out, code::NOTICE_SEEN, 1);
        put_eap(&mut out, &[2, 7, 0, 5, 6]);
        assert_eq!(
            &out[..12],
            &[0, 0, 0x0d, 0x50, 0x80, 0, 0, 17, 0, 0, 5, 0x83]
        );
        assert_eq!(out.len() % 4, 0);
        let avps = parse(&out).unwrap();
        assert_eq!(avps.len(), 3);
        assert!(avps[0].is(code::REALM));
        assert_eq!(avps[0].text(), "Staff");
        assert_eq!(avps[1].u32(), Some(1));
        assert_eq!(avps[2].code, EAP_MESSAGE);
        assert!(avps[2].mandatory());
        assert_eq!(avps[2].vendor, 0);
        assert_eq!(avps[2].data, &[2, 7, 0, 5, 6]);
    }

    #[test]
    fn damaged_attributes_are_errors() {
        assert!(parse(&[0, 0, 0x0d, 0x50, 0x80, 0, 0, 40, 0, 0, 5, 0x83]).is_err());
        assert!(parse(&[0, 0, 0x0d, 0x50, 0x80, 0, 0, 4, 0, 0, 5, 0x83]).is_err());
        assert!(parse(&[1, 2, 3]).is_err());
        assert_eq!(parse(&[0, 0, 0]).unwrap(), Vec::new(), "trailing padding");
    }

    #[test]
    fn text_drops_trailing_nuls() {
        let avp = Avp {
            code: code::NOTICE,
            flags: FLAG_VENDOR,
            vendor: VENDOR_PULSE,
            data: b"Hello\0\0",
        };
        assert_eq!(avp.text(), "Hello");
    }
}
