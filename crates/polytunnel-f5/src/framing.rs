//! How PPP frames travel in the BIG-IP tunnel, which carries PPP over TLS in one of two ways
//! (the tunnel settings' `hdlc_framing` says which):
//!
//! * **F5 framing** (the usual one): each PPP frame comes after a 4-byte header, `F5 00` and
//!   the frame's length (16 bits, big-endian).
//! * **HDLC-like framing** (RFC 1662, as on a serial line): each frame ends with its FCS-16,
//!   control characters, `7E` and `7D` are escaped (`7D`, then the byte XOR `20`), and `7E`
//!   flags separate frames. Polytunnel escapes every control character it sends, which every
//!   peer accepts, and sends a flag before and after each frame.
//!
//! The PPP frames themselves start with the address/control field `FF 03` (which a peer may
//! leave out) and the protocol (two bytes, or one when compressed).

use crate::error::F5Error;

/// The first two bytes of an F5 frame header.
pub const F5_MAGIC: [u8; 2] = [0xf5, 0x00];
const FLAG: u8 = 0x7e;
const ESCAPE: u8 = 0x7d;
/// An HDLC frame longer than this without its closing flag is not a frame.
const MAX_FRAME: usize = 64 * 1024;
/// The FCS of a frame followed by its own (complemented) FCS.
const GOOD_FCS: u16 = 0xf0b8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    F5,
    Hdlc,
}

impl Framing {
    /// From the tunnel settings' `hdlc_framing`.
    pub fn of(hdlc: bool) -> Framing {
        if hdlc { Framing::Hdlc } else { Framing::F5 }
    }

    /// One PPP frame as it goes on the wire.
    pub fn encode(self, frame: &[u8]) -> Vec<u8> {
        match self {
            Framing::F5 => {
                let mut out = Vec::with_capacity(frame.len() + 4);
                out.extend_from_slice(&F5_MAGIC);
                out.extend_from_slice(
                    &(frame.len().min(usize::from(u16::MAX)) as u16).to_be_bytes(),
                );
                out.extend_from_slice(frame);
                out
            }
            Framing::Hdlc => {
                let fcs = !fcs16(0xffff, frame);
                let mut out = Vec::with_capacity(frame.len() * 2 + 6);
                out.push(FLAG);
                for &b in frame.iter().chain(&fcs.to_le_bytes()) {
                    if b < 0x20 || b == FLAG || b == ESCAPE {
                        out.push(ESCAPE);
                        out.push(b ^ 0x20);
                    } else {
                        out.push(b);
                    }
                }
                out.push(FLAG);
                out
            }
        }
    }
}

/// The PPP frame check sequence (RFC 1662's FCS-16), continued from `fcs`.
pub fn fcs16(mut fcs: u16, data: &[u8]) -> u16 {
    for &b in data {
        fcs ^= u16::from(b);
        for _ in 0..8 {
            fcs = if fcs & 1 == 1 {
                (fcs >> 1) ^ 0x8408
            } else {
                fcs >> 1
            };
        }
    }
    fcs
}

/// Splits the byte stream from the server into PPP frames.
#[derive(Debug)]
pub struct Decoder {
    framing: Framing,
    buf: Vec<u8>,
    /// Bytes before this have been read.
    start: usize,
    /// HDLC frames dropped for a bad check sequence.
    pub dropped: u64,
}

fn bad(detail: &str) -> F5Error {
    F5Error::BadResponse {
        step: "tunnel",
        detail: detail.into(),
    }
}

impl Decoder {
    pub fn new(framing: Framing) -> Decoder {
        Decoder {
            framing,
            buf: Vec::new(),
            start: 0,
            dropped: 0,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        if self.start > 0 && self.start * 2 >= self.buf.len() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole PPP frame, if one has arrived.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, F5Error> {
        match self.framing {
            Framing::F5 => self.next_f5(),
            Framing::Hdlc => Ok(self.next_hdlc()),
        }
    }

    fn next_f5(&mut self) -> Result<Option<Vec<u8>>, F5Error> {
        loop {
            let rest = &self.buf[self.start..];
            if rest.len() < 4 {
                return Ok(None);
            }
            if rest[..2] != F5_MAGIC {
                return Err(bad("the server's data is not in F5 frames"));
            }
            let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
            if rest.len() < 4 + len {
                return Ok(None);
            }
            let frame = rest[4..4 + len].to_vec();
            self.start += 4 + len;
            if !frame.is_empty() {
                return Ok(Some(frame));
            }
        }
    }

    fn next_hdlc(&mut self) -> Option<Vec<u8>> {
        loop {
            let rest = &self.buf[self.start..];
            let Some(begin) = rest.iter().position(|&b| b != FLAG) else {
                // Only flags so far.
                self.start = self.buf.len();
                return None;
            };
            let Some(len) = rest[begin..].iter().position(|&b| b == FLAG) else {
                if rest.len() - begin > MAX_FRAME {
                    // No closing flag in sight: drop what came and wait for the next flag.
                    self.dropped += 1;
                    self.start = self.buf.len();
                }
                return None;
            };
            let raw = &rest[begin..begin + len];
            // The closing flag stays: it can open the next frame too.
            self.start += begin + len;
            let mut frame = Vec::with_capacity(raw.len());
            let mut escaped = false;
            for &b in raw {
                if escaped {
                    frame.push(b ^ 0x20);
                    escaped = false;
                } else if b == ESCAPE {
                    escaped = true;
                } else {
                    frame.push(b);
                }
            }
            if escaped || frame.len() < 4 || fcs16(0xffff, &frame) != GOOD_FCS {
                self.dropped += 1;
                continue;
            }
            frame.truncate(frame.len() - 2);
            return Some(frame);
        }
    }
}

/// The protocol of a PPP frame and what follows it: the address/control field `FF 03` may
/// be left out, and the protocol may be one byte (odd) instead of two.
pub fn protocol(frame: &[u8]) -> Option<(u16, &[u8])> {
    let frame = frame.strip_prefix(&[0xff, 0x03]).unwrap_or(frame);
    match frame {
        [first, rest @ ..] if first & 1 == 1 => Some((u16::from(*first), rest)),
        [hi, lo, rest @ ..] => Some((u16::from_be_bytes([*hi, *lo]), rest)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LCP_REQUEST: [u8; 14] = [
        0xff, 0x03, 0xc0, 0x21, 0x01, 0x01, 0x00, 0x0a, 0x05, 0x06, 0x7e, 0x7d, 0x00, 0x01,
    ];

    #[test]
    fn f5_frames() {
        let wire = Framing::F5.encode(&LCP_REQUEST);
        assert_eq!(&wire[..4], &[0xf5, 0x00, 0x00, 14]);
        let mut d = Decoder::new(Framing::F5);
        // In pieces, with an empty frame in between, and two frames in one read.
        d.feed(&wire[..3]);
        assert_eq!(d.next_frame().unwrap(), None);
        d.feed(&wire[3..]);
        d.feed(&[0xf5, 0x00, 0x00, 0x00]);
        d.feed(&wire);
        assert_eq!(d.next_frame().unwrap().unwrap(), LCP_REQUEST);
        assert_eq!(d.next_frame().unwrap().unwrap(), LCP_REQUEST);
        assert_eq!(d.next_frame().unwrap(), None);
        d.feed(b"HTTP/1.1 400");
        assert!(d.next_frame().is_err());
    }

    #[test]
    fn hdlc_frames() {
        let wire = Framing::Hdlc.encode(&LCP_REQUEST);
        assert_eq!(wire[0], FLAG);
        assert_eq!(*wire.last().unwrap(), FLAG);
        // Control characters, 7E and 7D never appear inside.
        assert!(
            wire[1..wire.len() - 1]
                .iter()
                .all(|&b| b >= 0x20 && b != FLAG)
        );
        let mut d = Decoder::new(Framing::Hdlc);
        for chunk in wire.chunks(3) {
            d.feed(chunk);
        }
        // Back to back, sharing a flag.
        d.feed(&wire[1..]);
        assert_eq!(d.next_frame().unwrap().unwrap(), LCP_REQUEST);
        assert_eq!(d.next_frame().unwrap().unwrap(), LCP_REQUEST);
        assert_eq!(d.next_frame().unwrap(), None);

        // A damaged frame is dropped; the next one still comes through.
        let mut damaged = wire.clone();
        damaged[5] ^= 0x01;
        d.feed(&damaged);
        d.feed(&wire);
        assert_eq!(d.next_frame().unwrap().unwrap(), LCP_REQUEST);
        assert_eq!(d.dropped, 1);
    }

    #[test]
    fn the_check_sequence_matches_rfc_1662() {
        // RFC 1662's check: the FCS over data and its own complemented FCS is 0xf0b8.
        let data = b"123456789";
        let fcs = !fcs16(0xffff, data);
        assert_eq!(fcs, 0x906e);
        let mut both = data.to_vec();
        both.extend_from_slice(&fcs.to_le_bytes());
        assert_eq!(fcs16(0xffff, &both), GOOD_FCS);
    }

    #[test]
    fn protocols() {
        assert_eq!(protocol(&LCP_REQUEST).unwrap().0, 0xc021);
        assert_eq!(protocol(&[0x21, 0x45]), Some((0x21, &[0x45][..])));
        assert_eq!(protocol(&[0x00, 0x57, 0x60]), Some((0x57, &[0x60][..])));
        assert_eq!(protocol(&[0xff, 0x03]), None);
    }
}
