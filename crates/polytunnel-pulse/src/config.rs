//! The tunnel's settings and ESP keys (Juniper messages of type 1 after the sign-in, up to
//! type `0x8f`), the client's ESP keys in return, and the server's reasons for ending a
//! session.
//!
//! Offsets below count from the start of the IF-T message, header included.
//!
//! Settings (`0x20` = `2c20f000`, or `2e20f000` on newer servers):
//!
//! ```text
//! 0x28   length of the message less 16
//! 0x2c   (newer servers) attribute blocks: flag 2e00 or 2c00, length (with this header),
//!        03000000, attributes; the 2c00 block is the last
//!        routes block: 2e00, length (8 + 16 per route), count (1 byte), 3 bytes, routes:
//!          type (07000010 include, f1000010 exclude), 0000ffff, first, last address
//!        length of the rest (4 bytes), 03000000, attributes to the end
//! ```
//!
//! Each attribute is a 2-byte type, a 2-byte length and the value, with nothing in between.
//!
//! ESP keys (`0x20` = `21202400`): at `0x34` the server's SPI (little-endian), at `0x38` the
//! length of the secrets (2 bytes, `0x40`), then the secrets: the encryption key, then the
//! HMAC key, then zeros. The client answers with its own SPI and secrets in the same layout,
//! followed by a copy of the server's, then sends `ncmo=1` (type 5).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zeroize::Zeroize;

use crate::error::PulseError;
use crate::ift::{CONFIG, CONFIG_DONE, Message, VENDOR_JUNIPER};

const STEP: &str = "configuration";

const MAGIC_SETTINGS: u32 = 0x2c20_f000;
const MAGIC_SETTINGS_NEW: u32 = 0x2e20_f000;
const MAGIC_ESP: u32 = 0x2120_2400;
const BLOCK_ATTRIBUTES: u16 = 0x2c00;
const BLOCK_ROUTES: u16 = 0x2e00;
const ATTRIBUTES_START: u32 = 0x0300_0000;
const ESP_START: u32 = 0x0100_0000;
const ROUTE_INCLUDE: u32 = 0x0700_0010;
const ROUTE_EXCLUDE: u32 = 0xf100_0010;

/// The size of the ESP secrets block.
pub const SECRETS_LEN: usize = 0x40;

/// The body of the "ready for ESP" message (type 5).
pub const ESP_READY: &[u8] = b"ncmo=1\n\0";

/// The ESP probe's payload: one zero byte, sealed with the outer address family's next
/// header. The server answers with the same.
pub const PROBE: [u8; 1] = [0];

// Attribute types.
const ATTR_IPV4: u16 = 0x0001;
const ATTR_NETMASK: u16 = 0x0002;
const ATTR_DNS: u16 = 0x0003;
const ATTR_WINS: u16 = 0x0004;
const ATTR_IPV6: u16 = 0x0008;
const ATTR_DNS6: u16 = 0x000a;
const ATTR_INCLUDE6: u16 = 0x000f;
const ATTR_EXCLUDE6: u16 = 0x0010;
const ATTR_MTU: u16 = 0x4005;
const ATTR_DOMAINS: u16 = 0x4006;
const ATTR_ESP_CIPHER: u16 = 0x4010;
const ATTR_ESP_HMAC: u16 = 0x4011;
const ATTR_ESP_LIFETIME: u16 = 0x4012;
const ATTR_ESP_LIFETIME_BYTES: u16 = 0x4013;
const ATTR_ESP_REPLAY: u16 = 0x4014;
const ATTR_ESP_PORT: u16 = 0x4016;
const ATTR_ESP_FALLBACK: u16 = 0x4017;
const ATTR_ESP_BOTH_FAMILIES: u16 = 0x4024;

/// ESP encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspCipher {
    Aes128Cbc,
    Aes256Cbc,
}

impl EspCipher {
    pub fn from_id(id: u16) -> Option<EspCipher> {
        match id {
            2 => Some(EspCipher::Aes128Cbc),
            5 => Some(EspCipher::Aes256Cbc),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            EspCipher::Aes128Cbc => 2,
            EspCipher::Aes256Cbc => 5,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            EspCipher::Aes128Cbc => 16,
            EspCipher::Aes256Cbc => 32,
        }
    }
}

/// ESP integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspHmac {
    Md5,
    Sha1,
    Sha256,
}

impl EspHmac {
    pub fn from_id(id: u16) -> Option<EspHmac> {
        match id {
            1 => Some(EspHmac::Md5),
            2 => Some(EspHmac::Sha1),
            3 => Some(EspHmac::Sha256),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            EspHmac::Md5 => 1,
            EspHmac::Sha1 => 2,
            EspHmac::Sha256 => 3,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            EspHmac::Md5 => 16,
            EspHmac::Sha1 => 20,
            EspHmac::Sha256 => 32,
        }
    }
}

/// What the server says about ESP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EspSettings {
    /// The encryption and HMAC numbers as sent.
    pub cipher_id: Option<u16>,
    pub hmac_id: Option<u16>,
    pub port: Option<u16>,
    /// Rekeying, by time and by volume.
    pub lifetime_secs: Option<u32>,
    pub lifetime_bytes: Option<u32>,
    pub replay_protection: Option<bool>,
    /// How long the server waits for ESP before it falls back to TLS.
    pub fallback_secs: Option<u32>,
    /// ESP may carry both address families; otherwise packets of the other family than the
    /// UDP connection's go over TLS.
    pub both_families: bool,
}

impl EspSettings {
    /// The algorithms, when the server named ones Polytunnel has.
    pub fn algorithms(&self) -> Result<(EspCipher, EspHmac), String> {
        let (Some(cipher), Some(hmac)) = (self.cipher_id, self.hmac_id) else {
            return Err("the server offers no ESP".into());
        };
        match (EspCipher::from_id(cipher), EspHmac::from_id(hmac)) {
            (Some(c), Some(h)) => Ok((c, h)),
            _ => Err(format!(
                "the server's ESP algorithms ({cipher}, {hmac}) aren't ones Polytunnel has"
            )),
        }
    }
}

/// The tunnel's settings from the server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelSettings {
    pub address_v4: Option<Ipv4Addr>,
    pub netmask_v4: Option<Ipv4Addr>,
    pub address_v6: Option<(Ipv6Addr, u8)>,
    pub dns: Vec<IpAddr>,
    pub wins: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    /// Networks through the tunnel (none: everything).
    pub routes: Vec<(IpAddr, u8)>,
    pub exclude_routes: Vec<(IpAddr, u8)>,
    pub mtu: Option<u16>,
    pub esp: EspSettings,
}

/// One configuration message, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigPart {
    /// Settings, now in the [`TunnelSettings`].
    Settings,
    /// The server's ESP keys.
    Esp(EspKeys),
    /// The end of the configuration.
    Done,
    /// Not a configuration message.
    Other,
}

/// One direction's ESP SPI and secrets (the encryption key, then the HMAC key, then zeros).
#[derive(Clone, PartialEq, Eq)]
pub struct EspKeys {
    pub spi: u32,
    secrets: Vec<u8>,
}

impl EspKeys {
    pub fn new(spi: u32, secrets: Vec<u8>) -> EspKeys {
        EspKeys { spi, secrets }
    }

    /// Fresh keys for the client's side: a random SPI, random keys of the algorithms'
    /// sizes, zeros to fill.
    pub fn generate(cipher: EspCipher, hmac: EspHmac) -> Result<EspKeys, PulseError> {
        let no_randomness = || PulseError::Network("no randomness for the ESP keys".into());
        let mut spi = [0u8; 4];
        let spi = loop {
            getrandom::fill(&mut spi).map_err(|_| no_randomness())?;
            // SPIs below 256 are reserved.
            let value = u32::from_be_bytes(spi);
            if value >= 256 {
                break value;
            }
        };
        let mut secrets = vec![0u8; SECRETS_LEN];
        let used = cipher.key_len() + hmac.key_len();
        getrandom::fill(&mut secrets[..used]).map_err(|_| no_randomness())?;
        Ok(EspKeys { spi, secrets })
    }

    pub fn secrets(&self) -> &[u8] {
        &self.secrets
    }

    /// The encryption key.
    pub fn enc_key(&self, cipher: EspCipher) -> Result<&[u8], PulseError> {
        self.secrets
            .get(..cipher.key_len())
            .ok_or_else(|| PulseError::bad(STEP, "ESP secrets too short"))
    }

    /// The HMAC key, after the encryption key.
    pub fn hmac_key(&self, cipher: EspCipher, hmac: EspHmac) -> Result<&[u8], PulseError> {
        let start = cipher.key_len();
        self.secrets
            .get(start..start + hmac.key_len())
            .ok_or_else(|| PulseError::bad(STEP, "ESP secrets too short"))
    }

    /// SPI (little-endian), length, secrets: as both sides write them.
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.spi.to_le_bytes());
        let len = u16::try_from(self.secrets.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.secrets);
    }
}

impl Drop for EspKeys {
    fn drop(&mut self) {
        self.secrets.zeroize();
    }
}

impl std::fmt::Debug for EspKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EspKeys({:#010x}, ***)", self.spi)
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Body offset of a message offset (the body starts after the 16-byte header).
const fn at(message_offset: usize) -> usize {
    message_offset - crate::ift::HEADER_LEN
}

impl TunnelSettings {
    /// Reads one message of the configuration phase.
    pub fn take(&mut self, message: &Message) -> Result<ConfigPart, PulseError> {
        if message.is(VENDOR_JUNIPER, CONFIG_DONE) {
            return Ok(ConfigPart::Done);
        }
        if !message.is(VENDOR_JUNIPER, CONFIG) {
            return Ok(ConfigPart::Other);
        }
        let body = &message.body;
        let bad = |detail: &str| PulseError::bad(STEP, detail.to_string());
        if be32(body, at(0x28)) != Some(body.len() as u32) {
            return Err(bad("a configuration message with a wrong length"));
        }
        match be32(body, at(0x20)) {
            Some(MAGIC_SETTINGS) => self.settings(body, at(0x2c), false),
            Some(MAGIC_SETTINGS_NEW) => self.settings(body, at(0x2c), true),
            Some(MAGIC_ESP) => esp_keys(body).map(ConfigPart::Esp),
            other => Err(PulseError::bad(
                STEP,
                format!("an unknown configuration message ({other:?})"),
            )),
        }
    }

    fn settings(
        &mut self,
        body: &[u8],
        mut offset: usize,
        blocks: bool,
    ) -> Result<ConfigPart, PulseError> {
        let bad = |detail: &str| PulseError::bad(STEP, detail.to_string());
        if blocks {
            // Attribute blocks, up to the one flagged 2c00.
            loop {
                let flag = be16(body, offset).ok_or_else(|| bad("cut-off attribute block"))?;
                let len = usize::from(
                    be16(body, offset + 2).ok_or_else(|| bad("cut-off attribute block"))?,
                );
                if len < 8 || offset + len > body.len() {
                    return Err(bad("an attribute block with a bad length"));
                }
                self.attributes(body, offset + 4, offset + len)?;
                offset += len;
                if flag == BLOCK_ATTRIBUTES {
                    break;
                }
            }
        }
        // The routes.
        if be16(body, offset) != Some(BLOCK_ROUTES) {
            return Err(bad("no routes block"));
        }
        let routes_len = usize::from(be16(body, offset + 2).ok_or_else(|| bad("cut-off routes"))?);
        let count = usize::from(*body.get(offset + 4).ok_or_else(|| bad("cut-off routes"))?);
        if routes_len != 8 + 16 * count || offset + routes_len > body.len() {
            return Err(bad("a routes block with a bad length"));
        }
        for i in 0..count {
            let route = &body[offset + 8 + 16 * i..offset + 8 + 16 * (i + 1)];
            let kind = be32(route, 0).unwrap_or_default();
            let first = Ipv4Addr::new(route[8], route[9], route[10], route[11]);
            let last = Ipv4Addr::new(route[12], route[13], route[14], route[15]);
            let Some(prefix) = range_prefix(first, last) else {
                continue;
            };
            match kind {
                ROUTE_INCLUDE => self.routes.push(prefix),
                ROUTE_EXCLUDE => self.exclude_routes.push(prefix),
                _ => return Err(bad("a route of an unknown kind")),
            }
        }
        offset += routes_len;
        // The attributes after the routes.
        if offset < body.len() {
            let len = be32(body, offset).ok_or_else(|| bad("cut-off attributes"))? as usize;
            if len < 8 || offset + len > body.len() {
                return Err(bad("attributes with a bad length"));
            }
            self.attributes(body, offset + 4, offset + len)?;
        }
        Ok(ConfigPart::Settings)
    }

    /// `03000000`, then attributes, from `start` to `end`.
    fn attributes(&mut self, body: &[u8], start: usize, end: usize) -> Result<(), PulseError> {
        if be32(body, start) != Some(ATTRIBUTES_START) {
            return Err(PulseError::bad(STEP, "attributes without their start mark"));
        }
        let mut offset = start + 4;
        while offset < end {
            let (Some(kind), Some(len)) = (be16(body, offset), be16(body, offset + 2)) else {
                return Err(PulseError::bad(STEP, "a cut-off attribute"));
            };
            let len = usize::from(len);
            if offset + 4 + len > end {
                return Err(PulseError::bad(STEP, "an attribute past the end"));
            }
            self.attribute(kind, &body[offset + 4..offset + 4 + len]);
            offset += 4 + len;
        }
        Ok(())
    }

    /// One attribute; unknown ones, and known ones of the wrong size, are skipped.
    fn attribute(&mut self, kind: u16, value: &[u8]) {
        let v4 = || <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from);
        let v6 = || {
            <[u8; 16]>::try_from(value.get(..16)?)
                .ok()
                .map(Ipv6Addr::from)
        };
        let num16 = || <[u8; 2]>::try_from(value).ok().map(u16::from_be_bytes);
        let num32 = || <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes);
        let flag = || (value.len() == 1).then(|| value[0] != 0);
        let v6_prefix = || {
            if value.len() != 17 || value[16] > 128 {
                return None;
            }
            Some((IpAddr::V6(v6()?), value[16]))
        };
        match kind {
            ATTR_IPV4 => self.address_v4 = v4().or(self.address_v4),
            ATTR_NETMASK => self.netmask_v4 = v4().or(self.netmask_v4),
            ATTR_DNS => self.dns.extend(v4().map(IpAddr::V4)),
            ATTR_WINS => self.wins.extend(v4()),
            ATTR_IPV6 => {
                if let Some((IpAddr::V6(ip), len)) = v6_prefix() {
                    self.address_v6 = Some((ip, len));
                }
            }
            ATTR_DNS6 if value.len() == 16 => self.dns.extend(v6().map(IpAddr::V6)),
            ATTR_INCLUDE6 => self.routes.extend(v6_prefix()),
            ATTR_EXCLUDE6 => self.exclude_routes.extend(v6_prefix()),
            ATTR_MTU => {
                if let Some(mtu) = num32().and_then(|m| u16::try_from(m).ok()) {
                    self.mtu = Some(mtu);
                }
            }
            ATTR_DOMAINS => {
                let text = String::from_utf8_lossy(value);
                for domain in text
                    .trim_end_matches('\0')
                    .split([',', ' ', ';'])
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                {
                    if !self.domains.iter().any(|d| d == domain) {
                        self.domains.push(domain.to_string());
                    }
                }
            }
            ATTR_ESP_CIPHER => self.esp.cipher_id = num16().or(self.esp.cipher_id),
            ATTR_ESP_HMAC => self.esp.hmac_id = num16().or(self.esp.hmac_id),
            ATTR_ESP_LIFETIME => self.esp.lifetime_secs = num32(),
            ATTR_ESP_LIFETIME_BYTES => self.esp.lifetime_bytes = num32(),
            ATTR_ESP_REPLAY => self.esp.replay_protection = num32().map(|v| v != 0),
            ATTR_ESP_PORT => self.esp.port = num16().filter(|p| *p != 0),
            ATTR_ESP_FALLBACK => self.esp.fallback_secs = num32(),
            ATTR_ESP_BOTH_FAMILIES => self.esp.both_families = flag().unwrap_or(false),
            _ => {}
        }
    }
}

/// `first..=last` as a prefix, when it is one.
fn range_prefix(first: Ipv4Addr, last: Ipv4Addr) -> Option<(IpAddr, u8)> {
    let mask = !(u32::from(first) ^ u32::from(last));
    let len = mask.leading_ones();
    if mask.checked_shl(len).unwrap_or(0) != 0 {
        return None;
    }
    let network = u32::from(first) & mask;
    Some((IpAddr::V4(Ipv4Addr::from(network)), len as u8))
}

fn esp_keys(body: &[u8]) -> Result<EspKeys, PulseError> {
    let bad = |detail: &str| PulseError::bad(STEP, format!("ESP keys: {detail}"));
    if be32(body, at(0x2c)) != Some((body.len() - at(0x2c)) as u32) {
        return Err(bad("wrong inner length"));
    }
    if be32(body, at(0x30)) != Some(ESP_START) {
        return Err(bad("no start mark"));
    }
    let spi = body
        .get(at(0x34)..at(0x38))
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| bad("cut off"))?;
    let len = usize::from(be16(body, at(0x38)).ok_or_else(|| bad("cut off"))?);
    let secrets = body
        .get(at(0x3a)..at(0x3a) + len)
        .ok_or_else(|| bad("cut off"))?;
    if len < SECRETS_LEN {
        return Err(bad("too few secrets"));
    }
    Ok(EspKeys {
        spi,
        secrets: secrets.to_vec(),
    })
}

/// The client's answer to the server's ESP keys: its own, then the server's (type 1).
pub fn esp_reply(ours: &EspKeys, theirs: &EspKeys) -> Vec<u8> {
    let mut keys = Vec::new();
    ours.put(&mut keys);
    theirs.put(&mut keys);
    let mut body = vec![0u8; 16];
    body.extend_from_slice(&MAGIC_ESP.to_be_bytes());
    body.extend_from_slice(&[0; 4]);
    let total = at(0x34) + keys.len();
    body.extend_from_slice(&(total as u32).to_be_bytes());
    body.extend_from_slice(&((total - at(0x2c)) as u32).to_be_bytes());
    body.extend_from_slice(&ESP_START.to_be_bytes());
    body.extend_from_slice(&keys);
    body
}

/// The client's keys from an [`esp_reply`] (for the fake server and tests).
pub fn parse_esp_reply(body: &[u8]) -> Result<EspKeys, PulseError> {
    if be32(body, at(0x20)) != Some(MAGIC_ESP) || be32(body, at(0x28)) != Some(body.len() as u32) {
        return Err(PulseError::bad(STEP, "not an ESP answer"));
    }
    esp_keys(body)
}

/// The server's reason for ending the session (a type `0x93` message:
/// `errorType=N errorString=...`).
pub fn fatal_reason(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let text = text.trim_end_matches(['\0', '\n', '\r', ' ']);
    let kind = text
        .split_whitespace()
        .find_map(|w| w.strip_prefix("errorType="))
        .and_then(|n| n.parse::<u32>().ok());
    let detail = text
        .split_once("errorString=")
        .map(|(_, s)| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reason = match kind {
        Some(6) => "another sign-in with the same account took over the session",
        Some(7) => "the session was ended",
        Some(8) => "the session was idle for too long",
        _ => "the server ended the session",
    };
    match detail {
        Some(detail) => format!("{reason} ({detail})"),
        None => reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A settings message the way servers write it (old layout), built by hand.
    pub(crate) fn settings_message(new_layout: bool) -> Message {
        let mut body = vec![0u8; 16];
        let magic = if new_layout {
            MAGIC_SETTINGS_NEW
        } else {
            MAGIC_SETTINGS
        };
        body.extend_from_slice(&magic.to_be_bytes());
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(&[0; 4]); // length, filled in below
        let attr = |out: &mut Vec<u8>, kind: u16, value: &[u8]| {
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        };
        if new_layout {
            let mut block = Vec::new();
            block.extend_from_slice(&ATTRIBUTES_START.to_be_bytes());
            attr(&mut block, ATTR_MTU, &1380u32.to_be_bytes());
            body.extend_from_slice(&BLOCK_ATTRIBUTES.to_be_bytes());
            body.extend_from_slice(&((block.len() + 4) as u16).to_be_bytes());
            body.extend_from_slice(&block);
        }
        let routes: [(u32, [u8; 4], [u8; 4]); 3] = [
            (ROUTE_INCLUDE, [10, 0, 0, 0], [10, 255, 255, 255]),
            (ROUTE_EXCLUDE, [10, 9, 0, 0], [10, 9, 255, 255]),
            // Not a prefix: skipped.
            (ROUTE_INCLUDE, [192, 0, 2, 0], [192, 0, 3, 0]),
        ];
        body.extend_from_slice(&BLOCK_ROUTES.to_be_bytes());
        body.extend_from_slice(&((8 + 16 * routes.len()) as u16).to_be_bytes());
        body.extend_from_slice(&[routes.len() as u8, 0, 0, 0]);
        for (kind, first, last) in routes {
            body.extend_from_slice(&kind.to_be_bytes());
            body.extend_from_slice(&0x0000_ffffu32.to_be_bytes());
            body.extend_from_slice(&first);
            body.extend_from_slice(&last);
        }
        let mut attrs = ATTRIBUTES_START.to_be_bytes().to_vec();
        attr(&mut attrs, ATTR_IPV4, &[10, 20, 30, 40]);
        attr(&mut attrs, ATTR_NETMASK, &[255, 255, 255, 0]);
        attr(&mut attrs, ATTR_DNS, &[10, 0, 0, 53]);
        attr(&mut attrs, ATTR_DNS, &[10, 0, 0, 54]);
        let mut v6 = "2001:db8:1::5"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec();
        v6.push(64);
        attr(&mut attrs, ATTR_IPV6, &v6);
        let mut inc6 = "2001:db8:2::"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec();
        inc6.push(48);
        attr(&mut attrs, ATTR_INCLUDE6, &inc6);
        attr(
            &mut attrs,
            ATTR_DOMAINS,
            b"corp.example.com,lab.example.com\0",
        );
        if !new_layout {
            attr(&mut attrs, ATTR_MTU, &1400u32.to_be_bytes());
        }
        attr(&mut attrs, ATTR_ESP_CIPHER, &2u16.to_be_bytes());
        attr(&mut attrs, ATTR_ESP_HMAC, &3u16.to_be_bytes());
        attr(&mut attrs, ATTR_ESP_PORT, &4500u16.to_be_bytes());
        attr(&mut attrs, ATTR_ESP_BOTH_FAMILIES, &[1]);
        attr(&mut attrs, 0x4999, b"unknown");
        body.extend_from_slice(&((attrs.len() + 4) as u32).to_be_bytes());
        body.extend_from_slice(&attrs);
        let len = body.len() as u32;
        body[at(0x28)..at(0x2c)].copy_from_slice(&len.to_be_bytes());
        Message {
            vendor: VENDOR_JUNIPER,
            kind: CONFIG,
            body,
        }
    }

    pub(crate) fn esp_message(keys: &EspKeys) -> Message {
        let mut body = esp_reply(keys, keys);
        // The server sends only its own keys.
        body.truncate(at(0x3a) + keys.secrets.len());
        let len = body.len() as u32;
        body[at(0x28)..at(0x2c)].copy_from_slice(&len.to_be_bytes());
        body[at(0x2c)..at(0x30)].copy_from_slice(&(len - at(0x2c) as u32).to_be_bytes());
        Message {
            vendor: VENDOR_JUNIPER,
            kind: CONFIG,
            body,
        }
    }

    #[test]
    fn settings_in_both_layouts() {
        for new_layout in [false, true] {
            let mut s = TunnelSettings::default();
            assert_eq!(
                s.take(&settings_message(new_layout)).unwrap(),
                ConfigPart::Settings
            );
            assert_eq!(s.address_v4, Some(Ipv4Addr::new(10, 20, 30, 40)));
            assert_eq!(s.netmask_v4, Some(Ipv4Addr::new(255, 255, 255, 0)));
            assert_eq!(s.dns.len(), 2);
            assert_eq!(s.address_v6, Some(("2001:db8:1::5".parse().unwrap(), 64)));
            assert_eq!(
                s.routes,
                vec![
                    ("10.0.0.0".parse().unwrap(), 8),
                    ("2001:db8:2::".parse().unwrap(), 48)
                ]
            );
            assert_eq!(s.exclude_routes, vec![("10.9.0.0".parse().unwrap(), 16)]);
            assert_eq!(s.domains, ["corp.example.com", "lab.example.com"]);
            assert_eq!(s.mtu, Some(if new_layout { 1380 } else { 1400 }));
            assert_eq!(
                s.esp.algorithms(),
                Ok((EspCipher::Aes128Cbc, EspHmac::Sha256))
            );
            assert_eq!(s.esp.port, Some(4500));
            assert!(s.esp.both_families);
        }
    }

    #[test]
    fn damaged_settings_are_errors() {
        let mut message = settings_message(false);
        message.body.truncate(message.body.len() - 3);
        assert!(TunnelSettings::default().take(&message).is_err());
        let mut message = settings_message(false);
        message.body[at(0x2c) + 3] = 0x99; // the routes block's length
        assert!(TunnelSettings::default().take(&message).is_err());
        let mut message = settings_message(false);
        message.body[at(0x20)] = 0x77; // an unknown kind of message
        assert!(TunnelSettings::default().take(&message).is_err());
    }

    #[test]
    fn esp_keys_and_the_reply() {
        let theirs = EspKeys::generate(EspCipher::Aes256Cbc, EspHmac::Sha1).unwrap();
        let mut s = TunnelSettings::default();
        let ConfigPart::Esp(read) = s.take(&esp_message(&theirs)).unwrap() else {
            panic!("ESP keys expected");
        };
        assert_eq!(read, theirs);
        assert_eq!(
            read.enc_key(EspCipher::Aes256Cbc).unwrap(),
            &theirs.secrets()[..32]
        );
        assert_eq!(
            read.hmac_key(EspCipher::Aes256Cbc, EspHmac::Sha1).unwrap(),
            &theirs.secrets()[32..52]
        );
        assert!(theirs.secrets()[52..].iter().all(|&b| b == 0));

        let ours = EspKeys::generate(EspCipher::Aes256Cbc, EspHmac::Sha1).unwrap();
        let reply = esp_reply(&ours, &theirs);
        assert_eq!(reply.len() + 16, 0x34 + 2 * (SECRETS_LEN + 6));
        assert_eq!(&reply[at(0x34)..at(0x38)], &ours.spi.to_le_bytes());
        assert_eq!(parse_esp_reply(&reply).unwrap(), ours);
        assert_eq!(
            &reply[at(0x3a) + SECRETS_LEN..at(0x3a) + SECRETS_LEN + 4],
            &theirs.spi.to_le_bytes(),
            "the server's keys follow"
        );
        assert!(format!("{ours:?}").contains("***"));
    }

    #[test]
    fn the_end_and_other_messages() {
        let mut s = TunnelSettings::default();
        let done = Message {
            vendor: VENDOR_JUNIPER,
            kind: CONFIG_DONE,
            body: vec![0; 4],
        };
        assert_eq!(s.take(&done).unwrap(), ConfigPart::Done);
        let licence = Message {
            vendor: VENDOR_JUNIPER,
            kind: crate::ift::LICENCE,
            body: vec![],
        };
        assert_eq!(s.take(&licence).unwrap(), ConfigPart::Other);
    }

    #[test]
    fn prefixes_from_ranges() {
        let p = |a: [u8; 4], b: [u8; 4]| range_prefix(Ipv4Addr::from(a), Ipv4Addr::from(b));
        assert_eq!(
            p([0, 0, 0, 0], [255, 255, 255, 255]),
            Some(("0.0.0.0".parse().unwrap(), 0))
        );
        assert_eq!(
            p([192, 0, 2, 7], [192, 0, 2, 7]),
            Some(("192.0.2.7".parse().unwrap(), 32))
        );
        assert_eq!(
            p([192, 0, 2, 0], [192, 0, 2, 127]),
            Some(("192.0.2.0".parse().unwrap(), 25))
        );
        assert_eq!(p([192, 0, 2, 0], [192, 0, 3, 0]), None);
    }

    #[test]
    fn reasons() {
        assert_eq!(
            fatal_reason(b"errorType=8 errorString=Idle timeout\0"),
            "the session was idle for too long (Idle timeout)"
        );
        assert_eq!(fatal_reason(b"errorType=7"), "the session was ended");
        assert_eq!(fatal_reason(b""), "the server ended the session");
    }
}
