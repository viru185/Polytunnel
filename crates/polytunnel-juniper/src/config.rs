//! The configuration the server sends (KMP 301, and new ESP keys in 302): groups of
//! attributes.
//!
//! A group is a 2-byte id and a 4-byte length (big-endian), then its attributes; an
//! attribute is a 2-byte id, a 4-byte length and the value.
//!
//! | Group | Attribute | Value |
//! |---|---|---|
//! | 1 | 1, 2, 3 | address, netmask, gateway (4 bytes each) |
//! | 2 | 1 / 2 | DNS server (4 bytes) / search domains (text) |
//! | 3 | 3 / 4 | network through / outside the tunnel (address and mask, 8 bytes) |
//! | 4 | 1 | WINS server |
//! | 6 | 2 | MTU (4 bytes) |
//! | 7 | 1 / 2 | ESP: the SPI to send with / the 64-byte key block for sending |
//! | 8 | 1 ... 10 | ESP: cipher, HMAC, compression, UDP port, lifetimes, TLS fallback, replay check |

use std::net::Ipv4Addr;

use zeroize::Zeroize;

use crate::error::JuniperError;

/// The groups the client writes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Group {
    Client = 6,
    EspKeys = 7,
}

/// A group of `(attribute, value)`.
pub(crate) fn group(id: Group, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let body_len: usize = attrs.iter().map(|(_, v)| 6 + v.len()).sum();
    let mut out = Vec::with_capacity(6 + body_len);
    out.extend_from_slice(&(id as u16).to_be_bytes());
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    for (attr, value) in attrs {
        out.extend_from_slice(&attr.to_be_bytes());
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
    out
}

/// The ESP cipher (group 8, attribute 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspCipher {
    Aes128Cbc,
    Aes256Cbc,
}

impl EspCipher {
    pub fn key_len(self) -> usize {
        match self {
            EspCipher::Aes128Cbc => 16,
            EspCipher::Aes256Cbc => 32,
        }
    }
}

/// The ESP integrity check (group 8, attribute 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspHmac {
    Md5,
    Sha1,
}

impl EspHmac {
    pub fn key_len(self) -> usize {
        match self {
            EspHmac::Md5 => 16,
            EspHmac::Sha1 => 20,
        }
    }
}

/// ESP as the server offers it.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct EspOffer {
    /// The SPI the client sends with (group 7, attribute 1).
    pub spi: Option<[u8; 4]>,
    /// The key block for what the client sends: the cipher key, then the HMAC key.
    pub keys: Option<Box<[u8; 64]>>,
    /// The cipher and HMAC ids as sent (unknown ids are kept, to say which).
    pub cipher: Option<u8>,
    pub hmac: Option<u8>,
    /// The server compresses what it sends over ESP.
    pub compression: bool,
    pub port: Option<u16>,
    pub lifetime_bytes: Option<u32>,
    pub lifetime_secs: Option<u32>,
    /// Seconds without ESP traffic before going back to TLS.
    pub fallback_secs: Option<u32>,
    pub replay_check: bool,
}

impl EspOffer {
    pub fn cipher(&self) -> Option<EspCipher> {
        match self.cipher? {
            0x02 => Some(EspCipher::Aes128Cbc),
            0x05 => Some(EspCipher::Aes256Cbc),
            _ => None,
        }
    }

    pub fn hmac(&self) -> Option<EspHmac> {
        match self.hmac? {
            0x01 => Some(EspHmac::Md5),
            0x02 => Some(EspHmac::Sha1),
            _ => None,
        }
    }

    /// Why ESP can't be used with this offer, if it can't.
    pub fn unusable(&self) -> Option<String> {
        if self.port.is_none() {
            return Some("the server named no ESP port".into());
        }
        if self.spi.is_none() || self.keys.is_none() {
            return Some("the server sent no ESP keys".into());
        }
        if self.cipher().is_none() {
            return Some(format!(
                "the server chose an ESP cipher Polytunnel doesn't use ({:#04x})",
                self.cipher.unwrap_or(0)
            ));
        }
        if self.hmac().is_none() {
            return Some(format!(
                "the server chose an ESP integrity check Polytunnel doesn't use ({:#04x})",
                self.hmac.unwrap_or(0)
            ));
        }
        if self.compression {
            return Some(
                "the server compresses ESP packets, which Polytunnel doesn't do yet".into(),
            );
        }
        None
    }

    /// Takes new keys (and any new settings) from a rekey.
    pub fn update(&mut self, mut newer: EspOffer) {
        self.spi = newer.spi.or(self.spi);
        if let Some(keys) = newer.keys.take() {
            self.keys = Some(keys);
        }
        self.cipher = newer.cipher.or(self.cipher);
        self.hmac = newer.hmac.or(self.hmac);
        self.compression |= newer.compression;
        self.port = newer.port.or(self.port);
        self.lifetime_bytes = newer.lifetime_bytes.or(self.lifetime_bytes);
        self.lifetime_secs = newer.lifetime_secs.or(self.lifetime_secs);
        self.fallback_secs = newer.fallback_secs.or(self.fallback_secs);
        self.replay_check |= newer.replay_check;
    }
}

impl Drop for EspOffer {
    fn drop(&mut self) {
        if let Some(keys) = &mut self.keys {
            keys.zeroize();
        }
    }
}

/// Keys stay out of logs.
impl std::fmt::Debug for EspOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EspOffer")
            .field("cipher", &self.cipher)
            .field("hmac", &self.hmac)
            .field("port", &self.port)
            .field("compression", &self.compression)
            .field("fallback_secs", &self.fallback_secs)
            .field("keys", &self.keys.as_ref().map(|_| "***"))
            .finish_non_exhaustive()
    }
}

/// The tunnel's settings from the server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelSettings {
    pub address: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    pub wins: Vec<Ipv4Addr>,
    /// (network, mask) through the tunnel; none: everything.
    pub routes: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// (network, mask) kept outside.
    pub exclude_routes: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub mtu: Option<u16>,
    pub esp: EspOffer,
}

fn bad(detail: String) -> JuniperError {
    JuniperError::BadResponse {
        step: "tunnel configuration",
        detail,
    }
}

fn ipv4(value: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(value[0], value[1], value[2], value[3])
}

fn be32(value: &[u8]) -> u32 {
    u32::from_be_bytes([value[0], value[1], value[2], value[3]])
}

/// One `(group, attribute, value)` of a configuration payload.
type Attribute<'a> = (u16, u16, &'a [u8]);

/// Every attribute of a configuration payload.
fn attributes(payload: &[u8]) -> Result<Vec<Attribute<'_>>, JuniperError> {
    let mut out = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        if rest.len() < 6 {
            return Err(bad("a group header is cut short".into()));
        }
        let id = u16::from_be_bytes([rest[0], rest[1]]);
        let len = be32(&rest[2..6]) as usize;
        let Some(mut body) = rest.get(6..6usize.saturating_add(len)) else {
            return Err(bad(format!("group {id} is longer than the message")));
        };
        rest = &rest[6 + len..];
        while !body.is_empty() {
            if body.len() < 6 {
                return Err(bad(format!("an attribute of group {id} is cut short")));
            }
            let attr = u16::from_be_bytes([body[0], body[1]]);
            let alen = be32(&body[2..6]) as usize;
            let Some(value) = body.get(6..6usize.saturating_add(alen)) else {
                return Err(bad(format!(
                    "attribute {id}/{attr} is longer than its group"
                )));
            };
            out.push((id, attr, value));
            body = &body[6 + alen..];
        }
    }
    Ok(out)
}

/// Reads a configuration (301) or new keys (302).
pub fn parse(payload: &[u8]) -> Result<TunnelSettings, JuniperError> {
    let mut s = TunnelSettings::default();
    for (group, attr, value) in attributes(payload)? {
        let want = |len: usize| {
            if value.len() == len {
                Ok(())
            } else {
                Err(bad(format!(
                    "attribute {group}/{attr} has {} bytes, not {len}",
                    value.len()
                )))
            }
        };
        match (group, attr) {
            (1, 1) => {
                want(4)?;
                s.address = Some(ipv4(value));
            }
            (1, 2) => {
                want(4)?;
                s.netmask = Some(ipv4(value));
            }
            (2, 1) => {
                want(4)?;
                let ip = ipv4(value);
                if !s.dns.contains(&ip) {
                    s.dns.push(ip);
                }
            }
            (2, 2) => {
                let text = String::from_utf8_lossy(value);
                for domain in text.split([',', ';', ' ']).map(str::trim) {
                    let domain = domain.trim_end_matches('\0');
                    if !domain.is_empty() && !s.domains.iter().any(|d| d == domain) {
                        s.domains.push(domain.to_string());
                    }
                }
            }
            (3, 3) | (3, 4) => {
                want(8)?;
                let route = (ipv4(&value[..4]), ipv4(&value[4..]));
                if attr == 3 {
                    s.routes.push(route);
                } else {
                    s.exclude_routes.push(route);
                }
            }
            (4, 1) => {
                want(4)?;
                s.wins.push(ipv4(value));
            }
            (6, 2) => {
                want(4)?;
                s.mtu = Some(be32(value).clamp(576, 65535) as u16);
            }
            (7, 1) => {
                want(4)?;
                s.esp.spi = Some([value[0], value[1], value[2], value[3]]);
            }
            (7, 2) => {
                want(64)?;
                let mut keys = Box::new([0u8; 64]);
                keys.copy_from_slice(value);
                s.esp.keys = Some(keys);
            }
            (8, 1) => {
                want(1)?;
                s.esp.cipher = Some(value[0]);
            }
            (8, 2) => {
                want(1)?;
                s.esp.hmac = Some(value[0]);
            }
            (8, 3) => {
                want(1)?;
                s.esp.compression = value[0] != 0;
            }
            (8, 4) => {
                want(2)?;
                s.esp.port = Some(u16::from_be_bytes([value[0], value[1]]));
            }
            (8, 5) => {
                want(4)?;
                s.esp.lifetime_bytes = Some(be32(value));
            }
            (8, 6) => {
                want(4)?;
                s.esp.lifetime_secs = Some(be32(value));
            }
            (8, 9) => {
                want(4)?;
                s.esp.fallback_secs = Some(be32(value));
            }
            (8, 10) => {
                want(4)?;
                s.esp.replay_check = be32(value) != 0;
            }
            _ => {}
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grp(id: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let body: Vec<u8> = attrs
            .iter()
            .flat_map(|(attr, value)| {
                let mut a = attr.to_be_bytes().to_vec();
                a.extend_from_slice(&(value.len() as u32).to_be_bytes());
                a.extend_from_slice(value);
                a
            })
            .collect();
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend(body);
        out
    }

    fn sample() -> Vec<u8> {
        let keys: Vec<u8> = (0u8..64).collect();
        [
            grp(
                1,
                &[
                    (1, &[10, 20, 30, 40]),
                    (2, &[255, 255, 255, 0]),
                    (3, &[10, 20, 30, 1]),
                ],
            ),
            grp(
                2,
                &[
                    (1, &[10, 0, 0, 53]),
                    (1, &[10, 0, 0, 54]),
                    (2, b"corp.example.com, lab.example.com;corp.example.com"),
                ],
            ),
            grp(
                3,
                &[
                    (3, &[10, 0, 0, 0, 255, 0, 0, 0]),
                    (3, &[172, 16, 0, 0, 255, 240, 0, 0]),
                    (4, &[10, 9, 0, 0, 255, 255, 0, 0]),
                ],
            ),
            grp(4, &[(1, &[10, 0, 0, 2])]),
            grp(6, &[(2, &[0, 0, 0x05, 0x6c])]),
            grp(7, &[(1, &[0xde, 0xad, 0xbe, 0xef]), (2, &keys)]),
            grp(
                8,
                &[
                    (1, &[0x02]),
                    (2, &[0x02]),
                    (3, &[0x00]),
                    (4, &[0x11, 0x94]),
                    (5, &[0, 0, 0, 0]),
                    (6, &[0, 0, 0x0e, 0x10]),
                    (7, &[1, 2]),
                    (9, &[0, 0, 0, 30]),
                    (10, &[0, 0, 0, 1]),
                ],
            ),
            grp(99, &[(1, b"unknown groups are skipped")]),
        ]
        .concat()
    }

    #[test]
    fn a_configuration() {
        let s = parse(&sample()).unwrap();
        assert_eq!(s.address, Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(s.netmask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(s.dns.len(), 2);
        assert_eq!(s.domains, vec!["corp.example.com", "lab.example.com"]);
        assert_eq!(s.routes.len(), 2);
        assert_eq!(
            s.exclude_routes,
            vec![(Ipv4Addr::new(10, 9, 0, 0), Ipv4Addr::new(255, 255, 0, 0))]
        );
        assert_eq!(s.wins, vec![Ipv4Addr::new(10, 0, 0, 2)]);
        assert_eq!(s.mtu, Some(1388));
        let esp = &s.esp;
        assert_eq!(esp.spi, Some([0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(esp.keys.as_ref().unwrap()[63], 63);
        assert_eq!(esp.cipher(), Some(EspCipher::Aes128Cbc));
        assert_eq!(esp.hmac(), Some(EspHmac::Sha1));
        assert_eq!(esp.port, Some(4500));
        assert_eq!(esp.lifetime_secs, Some(3600));
        assert_eq!(esp.fallback_secs, Some(30));
        assert!(esp.replay_check);
        assert!(esp.unusable().is_none());
        assert!(!format!("{esp:?}").contains("63"), "keys stay out of logs");
    }

    #[test]
    fn broken_or_unusable_configurations() {
        assert!(parse(&grp(1, &[(1, &[10, 0, 0])])).is_err());
        let mut cut = sample();
        cut.truncate(cut.len() - 3);
        assert!(parse(&cut).is_err());
        assert!(parse(&[0, 1, 0]).is_err());

        let mut s = parse(&sample()).unwrap();
        s.esp.hmac = Some(0x03);
        assert!(s.esp.unusable().unwrap().contains("integrity"));
        s.esp.hmac = Some(0x01);
        assert_eq!(s.esp.hmac(), Some(EspHmac::Md5));
        s.esp.compression = true;
        assert!(s.esp.unusable().unwrap().contains("compresses"));
        let mut offer = EspOffer::default();
        assert!(offer.unusable().unwrap().contains("port"));
        offer.update(parse(&sample()).unwrap().esp.clone());
        assert!(offer.unusable().is_none());
        assert_eq!(EspCipher::Aes256Cbc.key_len(), 32);
        assert_eq!(EspHmac::Md5.key_len(), 16);
    }
}
