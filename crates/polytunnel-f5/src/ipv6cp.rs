//! IPv6CP (RFC 5072): what lets IPv6 packets through the PPP link. Sans I/O, like the
//! LCP/IPCP state machine it runs next to: feed it the peer's IPv6CP packets, send what it
//! returns.
//!
//! The only option is the interface identifier (64 bits). Polytunnel asks with its own (from
//! the address the server named, or random), accepts the peer's, takes a different one when
//! the peer suggests it, and gives IPv6 up when the peer rejects the option or the protocol.
//! The tunnel's IPv6 address itself comes from the server (`X-VPN-client-IPv6`), not from
//! IPv6CP.

use crate::error::F5Error;

pub const PROTO_IPV6CP: u16 = 0x8057;

const CONF_REQ: u8 = 1;
const CONF_ACK: u8 = 2;
const CONF_NAK: u8 = 3;
const CONF_REJ: u8 = 4;
const TERM_REQ: u8 = 5;
const TERM_ACK: u8 = 6;
const CODE_REJ: u8 = 7;
const INTERFACE_ID: u8 = 1;

/// One IPv6CP packet (address/control field and protocol included).
fn packet(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff, 0x03];
    out.extend_from_slice(&PROTO_IPV6CP.to_be_bytes());
    out.push(code);
    out.push(id);
    out.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn bad(detail: &str) -> F5Error {
    F5Error::BadResponse {
        step: "IPv6CP",
        detail: detail.into(),
    }
}

/// `(type, value)` pairs of a configuration packet.
fn options(mut data: &[u8]) -> Result<Vec<(u8, &[u8])>, F5Error> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let len = usize::from(*data.get(1).ok_or_else(|| bad("malformed option"))?);
        if len < 2 || len > data.len() {
            return Err(bad("malformed option"));
        }
        out.push((data[0], &data[2..len]));
        data = &data[len..];
    }
    Ok(out)
}

#[derive(Debug)]
pub struct Ipv6cp {
    interface_id: [u8; 8],
    next_id: u8,
    request_id: u8,
    started: bool,
    acked_by_peer: bool,
    acked_peer: bool,
    refused: bool,
}

impl Ipv6cp {
    /// `interface_id`: ours (never all zeros).
    pub fn new(interface_id: [u8; 8]) -> Ipv6cp {
        let mut interface_id = interface_id;
        if interface_id == [0; 8] {
            interface_id[7] = 1;
        }
        Ipv6cp {
            interface_id,
            next_id: 0,
            request_id: 0,
            started: false,
            acked_by_peer: false,
            acked_peer: false,
            refused: false,
        }
    }

    /// Both sides agreed: IPv6 may flow.
    pub fn is_open(&self) -> bool {
        self.acked_by_peer && self.acked_peer && !self.refused
    }

    /// The peer turned IPv6 down.
    pub fn is_refused(&self) -> bool {
        self.refused
    }

    pub fn interface_id(&self) -> [u8; 8] {
        self.interface_id
    }

    fn request(&mut self) -> Vec<u8> {
        self.next_id = self.next_id.wrapping_add(1);
        self.request_id = self.next_id;
        self.started = true;
        let mut data = vec![INTERFACE_ID, 10];
        data.extend_from_slice(&self.interface_id);
        packet(CONF_REQ, self.request_id, &data)
    }

    /// Our request (call once LCP is open).
    pub fn start(&mut self) -> Vec<u8> {
        self.request()
    }

    /// Our request again while it is unanswered.
    pub fn retransmit(&mut self) -> Option<Vec<u8>> {
        (self.started && !self.acked_by_peer && !self.refused).then(|| self.request())
    }

    /// The peer's IPv6CP packet (after the protocol field); returns the packets to send.
    pub fn receive(&mut self, body: &[u8]) -> Result<Vec<Vec<u8>>, F5Error> {
        if body.len() < 4 {
            return Err(bad("short packet"));
        }
        let len = usize::from(u16::from_be_bytes([body[2], body[3]]));
        if len < 4 || len > body.len() {
            return Err(bad("bad packet length"));
        }
        let (code, id, data) = (body[0], body[1], &body[4..len]);
        let mut out = Vec::new();
        match code {
            CONF_REQ => {
                let opts = options(data)?;
                let unknown: Vec<u8> = opts
                    .iter()
                    .filter(|(kind, value)| !(*kind == INTERFACE_ID && value.len() == 8))
                    .flat_map(|(kind, value)| {
                        let mut o = vec![*kind, (value.len() + 2) as u8];
                        o.extend_from_slice(value);
                        o
                    })
                    .collect();
                let theirs = opts
                    .iter()
                    .find(|(kind, value)| *kind == INTERFACE_ID && value.len() == 8)
                    .map(|(_, value)| *value);
                if !unknown.is_empty() {
                    out.push(packet(CONF_REJ, id, &unknown));
                } else if theirs.is_some_and(|t| t == self.interface_id || t == [0; 8]) {
                    // The same identifier as ours (or none): suggest another.
                    let mut other = self.interface_id;
                    other[7] ^= 0x01;
                    other[0] ^= 0x02;
                    let mut nak = vec![INTERFACE_ID, 10];
                    nak.extend_from_slice(&other);
                    out.push(packet(CONF_NAK, id, &nak));
                } else {
                    out.push(packet(CONF_ACK, id, data));
                    self.acked_peer = true;
                }
            }
            // Any Configure-Ack counts, as for LCP (some servers reuse ids).
            CONF_ACK => self.acked_by_peer = true,
            CONF_NAK if id == self.request_id => {
                for (kind, value) in options(data)? {
                    if kind == INTERFACE_ID
                        && let Ok(suggested) = <[u8; 8]>::try_from(value)
                        && suggested != [0; 8]
                    {
                        self.interface_id = suggested;
                    }
                }
                out.push(self.request());
            }
            // Our only option rejected, whichever request it answers: no IPv6.
            CONF_REJ => self.refused = true,
            TERM_REQ => {
                out.push(packet(TERM_ACK, id, &[]));
                self.refused = true;
            }
            CODE_REJ => self.refused = true,
            _ => {}
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(packet: &[u8]) -> &[u8] {
        &packet[4..]
    }

    #[test]
    fn negotiates_with_the_peer() {
        let ours = [0x02, 0, 0, 0, 0, 0, 0, 0x05];
        let mut v6 = Ipv6cp::new(ours);
        let request = v6.start();
        assert_eq!(&request[..5], &[0xff, 0x03, 0x80, 0x57, CONF_REQ]);
        assert_eq!(&request[8..10], &[INTERFACE_ID, 10]);
        assert_eq!(&request[10..], &ours);
        // The peer suggests another identifier: we ask with it.
        let suggested = [0x0a, 0, 0, 0, 0, 0, 0, 0x09];
        let mut nak = vec![CONF_NAK, request[5], 0, 14, INTERFACE_ID, 10];
        nak.extend_from_slice(&suggested);
        let again = v6.receive(&nak).unwrap();
        assert_eq!(&again[0][10..], &suggested);
        assert_eq!(v6.interface_id(), suggested);
        // The peer's own request is acknowledged.
        let mut theirs = vec![CONF_REQ, 7, 0, 14, INTERFACE_ID, 10];
        theirs.extend_from_slice(&[0x01; 8]);
        let reply = v6.receive(&theirs).unwrap();
        assert_eq!(&reply[0][4..6], &[CONF_ACK, 7]);
        assert!(!v6.is_open());
        v6.receive(&[CONF_ACK, again[0][5], 0, 4]).unwrap();
        assert!(v6.is_open());
        assert_eq!(v6.retransmit(), None);
    }

    #[test]
    fn rejections_and_clashes() {
        let mut v6 = Ipv6cp::new([0; 8]);
        assert_ne!(v6.interface_id(), [0; 8], "never all zeros");
        let request = v6.start();
        assert!(v6.retransmit().is_some());
        // The peer uses our identifier: Nak with another.
        let mut clash = vec![CONF_REQ, 3, 0, 14, INTERFACE_ID, 10];
        clash.extend_from_slice(&v6.interface_id());
        let reply = v6.receive(&clash).unwrap();
        assert_eq!(body(&reply[0])[0], CONF_NAK);
        // An unknown option is rejected.
        let reply = v6.receive(&[CONF_REQ, 4, 0, 8, 2, 4, 0, 0]).unwrap();
        assert_eq!(body(&reply[0])[..4], [CONF_REJ, 4, 0, 8]);
        // The peer rejects our request: IPv6 is off.
        let mut rej = vec![CONF_REJ, request[5], 0, 14];
        rej.extend_from_slice(&request[8..]);
        v6.receive(&rej).unwrap();
        assert!(v6.is_refused() && !v6.is_open());
        assert_eq!(v6.retransmit(), None);
        assert!(v6.receive(&[CONF_REQ, 1, 0, 99]).is_err());
        assert!(v6.receive(&[CONF_REQ, 1, 0, 7, 1, 9, 0]).is_err());
    }
}
