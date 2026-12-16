//! The TLS tunnel (CSTP): the `CONNECT` request, the server's settings in its answer, and the
//! 8-byte `STF` packet frames.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use polytunnel_core::Secret;

use crate::auth::Client;
use crate::error::AcError;

/// DTLS 1.2 ciphers offered for the resumed session (AES-GCM only).
pub const DTLS12_CIPHERS: &str = "AES256-GCM-SHA384:AES128-GCM-SHA256";

/// What the client offers for DTLS: the master secret it picked.
pub struct DtlsOffer<'a> {
    pub master_secret: &'a [u8; 48],
}

/// The `CONNECT` that opens the tunnel. `host`: the `Host` header (`host[:port]`).
/// `base_mtu`: the MTU of this computer's own link; `mtu`: the tunnel MTU the profile asks
/// for, if it does.
pub fn connect_request(
    host: &str,
    cookie: &Secret,
    client: &Client,
    (base_mtu, mtu): (u16, Option<u16>),
    ipv6: bool,
    dtls: Option<DtlsOffer>,
) -> Vec<u8> {
    let mut head = format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\n\
         Cookie: webvpn={}\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: {}\r\n\
         X-CSTP-Base-MTU: {base_mtu}\r\nX-CSTP-Address-Type: {}\r\n",
        client.user_agent,
        cookie.expose(),
        header_safe(&client.computer),
        if ipv6 { "IPv6,IPv4" } else { "IPv4" },
    );
    if ipv6 {
        head.push_str("X-CSTP-Full-IPv6-Capability: true\r\n");
    }
    if let Some(mtu) = mtu {
        head.push_str(&format!("X-CSTP-MTU: {mtu}\r\n"));
    }
    if let Some(dtls) = dtls {
        head.push_str(&format!(
            "X-DTLS-Master-Secret: {}\r\nX-DTLS12-CipherSuite: {DTLS12_CIPHERS}\r\n",
            hex(dtls.master_secret)
        ));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

fn header_safe(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// What the server offers for DTLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtlsSettings {
    pub session_id: Vec<u8>,
    /// The cipher the server picked (`AES128-GCM-SHA256`...).
    pub cipher: String,
    pub port: u16,
    pub dpd: Option<u32>,
    pub keepalive: Option<u32>,
    pub mtu: Option<u16>,
}

/// The tunnel's settings, from the answer's headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelSettings {
    pub address_v4: Option<(Ipv4Addr, u8)>,
    pub address_v6: Option<(Ipv6Addr, u8)>,
    pub dns: Vec<IpAddr>,
    pub domains: Vec<String>,
    /// Networks through the tunnel (`0.0.0.0/0` and `::/0` when the server splits nothing).
    pub routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub mtu: Option<u16>,
    /// Dead-peer detection interval, seconds.
    pub dpd: Option<u32>,
    pub keepalive: Option<u32>,
    pub banner: Option<String>,
    pub dtls: Option<DtlsSettings>,
}

const STEP: &str = "tunnel";

/// Parses the server's answer to the `CONNECT` (the head, up to the blank line).
pub fn parse_connect_response(head: &str) -> Result<TunnelSettings, AcError> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    let status: u16 =
        parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| AcError::BadResponse {
                step: STEP,
                detail: format!("{:?}", status_line.chars().take(40).collect::<String>()),
            })?;
    let reason = parts.next().unwrap_or_default().trim().to_string();
    if status != 200 {
        return Err(match status {
            401 | 403 => AcError::AuthFailed(
                "the server no longer accepts this session; connect again to sign in".into(),
            ),
            _ => AcError::BadResponse {
                step: STEP,
                detail: format!("the server refused the tunnel: {status} {reason}"),
            },
        });
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let one = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let all = |name: &'static str| {
        headers
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let mut s = TunnelSettings::default();
    if let Some(addr) = one("x-cstp-address").and_then(|a| a.parse::<IpAddr>().ok()) {
        match addr {
            IpAddr::V4(v4) => {
                let prefix = one("x-cstp-netmask")
                    .and_then(|m| m.parse::<Ipv4Addr>().ok())
                    .map_or(32, |m| u32::from(m).count_ones() as u8);
                s.address_v4 = Some((v4, prefix));
            }
            IpAddr::V6(v6) => s.address_v6 = Some((v6, 128)),
        }
    }
    if let Some(v6) = one("x-cstp-address-ip6").and_then(parse_v6_prefix) {
        s.address_v6 = Some(v6);
    }
    s.dns = all("x-cstp-dns")
        .flat_map(|v| v.split([',', ' ']))
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    s.dns.extend(
        all("x-cstp-dns-ip6")
            .filter_map(|v| v.trim().parse::<IpAddr>().ok())
            .filter(|ip| !s.dns.contains(ip))
            .collect::<Vec<_>>(),
    );
    s.domains = all("x-cstp-default-domain")
        .chain(all("x-cstp-split-dns"))
        .flat_map(|v| v.split([',', ' ']))
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .collect();
    s.domains.dedup();
    s.routes = all("x-cstp-split-include")
        .chain(all("x-cstp-split-include-ip6"))
        .filter_map(network)
        .collect();
    s.exclude_routes = all("x-cstp-split-exclude")
        .chain(all("x-cstp-split-exclude-ip6"))
        .filter_map(network)
        .collect();
    // Nothing split: everything goes through the tunnel.
    if !s.routes.iter().any(|r| !r.contains(':')) && s.address_v4.is_some() {
        s.routes.push("0.0.0.0/0".into());
    }
    if !s.routes.iter().any(|r| r.contains(':')) && s.address_v6.is_some() {
        s.routes.push("::/0".into());
    }
    s.mtu = one("x-cstp-mtu").and_then(|m| m.parse().ok());
    s.dpd = one("x-cstp-dpd").and_then(|m| m.parse().ok());
    s.keepalive = one("x-cstp-keepalive").and_then(|m| m.parse().ok());
    s.banner = one("x-cstp-banner")
        .map(percent_decode)
        .filter(|b| !b.trim().is_empty());
    if let (Some(id), Some(cipher)) = (
        one("x-dtls-session-id").and_then(unhex),
        one("x-dtls-ciphersuite").or_else(|| one("x-dtls12-ciphersuite")),
    ) {
        s.dtls = Some(DtlsSettings {
            session_id: id,
            cipher: cipher.to_string(),
            port: one("x-dtls-port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(443),
            dpd: one("x-dtls-dpd").and_then(|m| m.parse().ok()),
            keepalive: one("x-dtls-keepalive").and_then(|m| m.parse().ok()),
            mtu: one("x-dtls-mtu").and_then(|m| m.parse().ok()),
        });
    }
    Ok(s)
}

fn parse_v6_prefix(text: &str) -> Option<(Ipv6Addr, u8)> {
    let (addr, prefix) = text.split_once('/').unwrap_or((text, "128"));
    Some((addr.trim().parse().ok()?, prefix.trim().parse().ok()?))
}

/// `10.0.0.0/255.0.0.0` or `10.0.0.0/8` (or IPv6) as CIDR.
fn network(text: &str) -> Option<String> {
    let (addr, mask) = text.trim().split_once('/')?;
    let addr: IpAddr = addr.trim().parse().ok()?;
    let prefix: u8 = match mask.trim().parse::<Ipv4Addr>() {
        Ok(m) => u32::from(m).count_ones() as u8,
        Err(_) => mask.trim().parse().ok()?,
    };
    Some(format!("{addr}/{prefix}"))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = text
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Frame (and DTLS payload) types.
pub const DATA: u8 = 0x00;
pub const DPD_REQUEST: u8 = 0x03;
pub const DPD_RESPONSE: u8 = 0x04;
pub const DISCONNECT: u8 = 0x05;
pub const KEEPALIVE: u8 = 0x07;
pub const COMPRESSED: u8 = 0x08;
pub const TERMINATE: u8 = 0x09;

/// One CSTP frame: `STF\x01`, the payload length, the type, a zero byte, the payload.
pub fn encode(kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(b"STF\x01");
    frame.extend_from_slice(&len.to_be_bytes());
    frame.push(kind);
    frame.push(0);
    frame.extend_from_slice(&payload[..usize::from(len)]);
    frame
}

/// The disconnect the client sends when it leaves.
pub fn encode_disconnect() -> Vec<u8> {
    let mut payload = vec![0xb0];
    payload.extend_from_slice(b"Client disconnected");
    encode(DISCONNECT, &payload)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Packet(Vec<u8>),
    DpdRequest(Vec<u8>),
    DpdResponse,
    Keepalive,
    /// The server ends the session, with its reason.
    Disconnect(String),
    Terminate,
}

/// Turns the byte stream into frames.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn next_frame(&mut self) -> Result<Option<Frame>, AcError> {
        if self.buf.len() < 8 {
            return Ok(None);
        }
        if &self.buf[..4] != b"STF\x01" {
            return Err(AcError::BadResponse {
                step: STEP,
                detail: "a damaged frame".into(),
            });
        }
        let len = usize::from(u16::from_be_bytes([self.buf[4], self.buf[5]]));
        if self.buf.len() < 8 + len {
            return Ok(None);
        }
        let kind = self.buf[6];
        let payload = self.buf[8..8 + len].to_vec();
        self.buf.drain(..8 + len);
        Ok(Some(match kind {
            DATA => Frame::Packet(payload),
            DPD_REQUEST => Frame::DpdRequest(payload),
            DPD_RESPONSE => Frame::DpdResponse,
            KEEPALIVE => Frame::Keepalive,
            DISCONNECT => Frame::Disconnect(reason(&payload)),
            TERMINATE => Frame::Terminate,
            COMPRESSED => {
                return Err(AcError::Unsupported(
                    "the server compresses the tunnel, which Polytunnel didn't ask for".into(),
                ));
            }
            // Unknown control frames are skipped.
            _ => return self.next_frame(),
        }))
    }
}

/// A disconnect's text (after its reason byte, if it has one).
pub fn reason(payload: &[u8]) -> String {
    let text = match payload.first() {
        Some(b) if !b.is_ascii_graphic() && *b != b' ' => &payload[1..],
        _ => payload,
    };
    String::from_utf8_lossy(text).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Platform;

    #[test]
    fn the_connect_request() {
        let client = Client {
            platform: Platform::Linux,
            user_agent: "Open AnyConnect VPN Agent Polytunnel 0.0.0".into(),
            computer: "lap\r\ntop".into(),
        };
        let secret = [0xabu8; 48];
        let head = String::from_utf8(connect_request(
            "vpn.example.com:8443",
            &Secret::new("TOKEN"),
            &client,
            (1500, Some(1300)),
            true,
            Some(DtlsOffer {
                master_secret: &secret,
            }),
        ))
        .unwrap();
        assert!(
            head.starts_with("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: vpn.example.com:8443\r\n")
        );
        assert!(head.contains("Cookie: webvpn=TOKEN\r\n"));
        assert!(head.contains("X-CSTP-Hostname: laptop\r\n"));
        assert!(head.contains("X-CSTP-Address-Type: IPv6,IPv4\r\n"));
        assert!(head.contains("X-CSTP-MTU: 1300\r\n"));
        assert!(head.contains(&format!("X-DTLS-Master-Secret: {}\r\n", "AB".repeat(48))));
        assert!(head.ends_with("\r\n\r\n"));
    }

    #[test]
    fn the_servers_settings() {
        let head = "HTTP/1.1 200 CONNECTED\r\n\
            X-CSTP-Version: 1\r\n\
            X-CSTP-Address: 192.0.2.10\r\n\
            X-CSTP-Netmask: 255.255.255.0\r\n\
            X-CSTP-Address-IP6: 2001:db8::10/64\r\n\
            X-CSTP-DNS: 192.0.2.1\r\n\
            X-CSTP-DNS: 2001:db8::1\r\n\
            X-CSTP-Default-Domain: corp.example.com example.com\r\n\
            X-CSTP-Split-Include: 10.0.0.0/255.0.0.0\r\n\
            X-CSTP-Split-Include: 198.51.100.0/24\r\n\
            X-CSTP-Split-Exclude: 10.9.0.0/255.255.0.0\r\n\
            X-CSTP-MTU: 1399\r\n\
            X-CSTP-DPD: 90\r\n\
            X-CSTP-Keepalive: 32\r\n\
            X-CSTP-Banner: Welcome%20to%20the%20lab\r\n\
            X-DTLS-Session-ID: 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF\r\n\
            X-DTLS-Port: 4443\r\n\
            X-DTLS-CipherSuite: AES128-GCM-SHA256\r\n\
            X-DTLS-DPD: 90\r\n";
        let s = parse_connect_response(head).unwrap();
        assert_eq!(s.address_v4, Some((Ipv4Addr::new(192, 0, 2, 10), 24)));
        assert_eq!(s.address_v6, Some(("2001:db8::10".parse().unwrap(), 64)));
        assert_eq!(s.dns.len(), 2);
        assert_eq!(s.domains, ["corp.example.com", "example.com"]);
        // IPv4 is split; IPv6 isn't, so all of it goes through the tunnel.
        assert_eq!(s.routes, ["10.0.0.0/8", "198.51.100.0/24", "::/0"]);
        assert_eq!(s.exclude_routes, ["10.9.0.0/16"]);
        assert_eq!(
            (s.mtu, s.dpd, s.keepalive),
            (Some(1399), Some(90), Some(32))
        );
        assert_eq!(s.banner.as_deref(), Some("Welcome to the lab"));
        let dtls = s.dtls.unwrap();
        assert_eq!(dtls.session_id.len(), 32);
        assert_eq!(
            (dtls.port, dtls.cipher.as_str()),
            (4443, "AES128-GCM-SHA256")
        );

        let full =
            parse_connect_response("HTTP/1.1 200 OK\r\nX-CSTP-Address: 192.0.2.10\r\n").unwrap();
        assert_eq!(full.routes, ["0.0.0.0/0"]);
        assert_eq!(full.address_v4, Some((Ipv4Addr::new(192, 0, 2, 10), 32)));
        assert!(matches!(
            parse_connect_response("HTTP/1.1 401 Cookie is not acceptable\r\n"),
            Err(AcError::AuthFailed(_))
        ));
    }

    #[test]
    fn frames() {
        let mut d = Decoder::default();
        let mut stream = encode(DATA, &[0x45, 0, 0, 20]);
        stream.extend(encode(DPD_REQUEST, b""));
        stream.extend(encode(0x42, b"??"));
        stream.extend(encode(KEEPALIVE, b""));
        stream.extend(encode(DISCONNECT, b"\xb0Idle timeout"));
        let (a, b) = stream.split_at(5);
        d.feed(a);
        assert_eq!(d.next_frame().unwrap(), None);
        d.feed(b);
        assert_eq!(
            d.next_frame().unwrap(),
            Some(Frame::Packet(vec![0x45, 0, 0, 20]))
        );
        assert_eq!(d.next_frame().unwrap(), Some(Frame::DpdRequest(vec![])));
        assert_eq!(d.next_frame().unwrap(), Some(Frame::Keepalive));
        assert_eq!(
            d.next_frame().unwrap(),
            Some(Frame::Disconnect("Idle timeout".into()))
        );
        assert_eq!(d.next_frame().unwrap(), None);
        let mut bad = Decoder::default();
        bad.feed(b"HTTP/1.1 ");
        assert!(bad.next_frame().is_err());
        assert_eq!(&encode_disconnect()[..8], b"STF\x01\x00\x14\x05\x00");
    }
}
