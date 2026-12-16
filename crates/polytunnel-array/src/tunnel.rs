//! The tunnel: the HTTP request that starts it, the two settings exchanges (16-byte
//! requests, each answered by a 16-byte header and a JSON object), and the packet stream
//! (IP packets back to back, with the server's control packets among them).

use std::net::Ipv4Addr;

use polytunnel_core::Secret;
use serde_json::Value;

use crate::ArrayError;

/// The first settings request (the tunnel's options).
pub const OPTIONS_REQUEST: [u8; 16] = [0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// The second settings request (the network settings).
pub const NETWORK_REQUEST: [u8; 48] = [
    0x54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, //
    0x01, 0, 0, 0, 0x0a, 0, 0x02, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0x52, 0x54, 0, 0xde, 0xa2, 0xa6, 0, 0,
];

/// The length of the header before each settings answer's JSON.
pub const ANSWER_HEADER: usize = 16;

/// The protocol number of the server's control packets (an IPv4 header with nothing after).
const CONTROL_PROTOCOL: u8 = 0xff;

/// The keepalive the client sends when the tunnel has been quiet.
pub const KEEPALIVE: [u8; 20] = [
    0x45,
    0,
    0,
    0x14,
    0,
    0,
    0,
    0,
    0,
    CONTROL_PROTOCOL,
    0,
    0,
    0,
    0x01,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// The longest packet taken from the stream.
const MAX_PACKET: usize = 65_535;

/// This run's client id: 16 random bytes as `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
pub fn client_id() -> Result<String, ArrayError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| ArrayError::Http("no randomness from the system".into()))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// The request that starts the tunnel on a new TLS connection. `authority`: `host[:port]`.
pub fn tunnel_request(
    authority: &str,
    cookies: &Secret,
    user_agent: &str,
    client_id: &str,
    computer: &str,
) -> Vec<u8> {
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let computer: String = computer
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    let computer = if computer.is_empty() {
        "localhost".to_string()
    } else {
        computer
    };
    format!(
        "GET /vpntunnel HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nCookie: {}\r\n\
         appid: SSPVPN\r\nclientid: {client_id}\r\ncpuid: {client_id}\r\nhostname: {computer}\r\n\
         payload-ip-version: 6\r\nx-devtype: 6\r\n\r\n",
        cookies.expose()
    )
    .into_bytes()
}

/// The answer to the tunnel request: `Ok(n)` to go on after reading `n` bytes of body.
pub fn check_tunnel_response(head: &str) -> Result<usize, ArrayError> {
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ArrayError::BadResponse {
            step: "tunnel",
            detail: "not an HTTP answer".into(),
        })?;
    match status {
        200 | 201 => Ok(head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse().ok())
            .unwrap_or(0)),
        // The server sends a session it doesn't know to its sign-in page.
        301 | 302 | 303 | 307 | 401 | 403 => Err(ArrayError::SessionGone(format!(
            "it answered the tunnel request with {status}"
        ))),
        status => Err(ArrayError::Status {
            step: "tunnel",
            status,
        }),
    }
}

/// What the first settings answer says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelOptions {
    /// Seconds of quiet before a keepalive (0: none).
    pub keepalive_secs: u32,
    /// The server offers its UDP tunnel (which Polytunnel doesn't use).
    pub speed_tunnel: bool,
}

/// The network settings from the second answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkSettings {
    pub address: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
    /// `(network, netmask)`
    pub routes: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub exclude_routes: Vec<(Ipv4Addr, Ipv4Addr)>,
}

/// The server writes IPv4 addresses as numbers whose bytes are the address in little-endian
/// order (`10.0.0.1` is `0x0100000a`).
fn address(value: &Value) -> Option<Ipv4Addr> {
    let n = u32::try_from(value.as_u64()?).ok()?;
    Some(Ipv4Addr::from(n.to_le_bytes()))
}

fn u32_of(value: &Value) -> u32 {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

/// The first answer's object.
pub fn parse_options(value: &Value) -> Result<TunnelOptions, ArrayError> {
    if !value.is_object() {
        return Err(ArrayError::BadResponse {
            step: "tunnel settings",
            detail: "the options are not an object".into(),
        });
    }
    Ok(TunnelOptions {
        keepalive_secs: value.get("keepalive_interval").map_or(0, u32_of),
        speed_tunnel: value.get("allow_speed_tunnel").map_or(0, u32_of) != 0,
    })
}

/// `{"ipv4": [{"ip": n, "mask": n}, ...], "ipv6": [...]}`: the IPv4 routes.
fn routes(value: Option<&Value>) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    value
        .and_then(|v| v.get("ipv4"))
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|r| Some((address(r.get("ip")?)?, address(r.get("mask")?)?)))
                .collect()
        })
        .unwrap_or_default()
}

/// The second answer's object.
pub fn parse_network(value: &Value) -> Result<NetworkSettings, ArrayError> {
    if !value.is_object() {
        return Err(ArrayError::BadResponse {
            step: "tunnel settings",
            detail: "the network settings are not an object".into(),
        });
    }
    let dns = value
        .get("dns_servers")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|entry| entry.get("ipv4")?.as_array())
                .flatten()
                .filter_map(address)
                .collect()
        })
        .unwrap_or_default();
    let domains = value
        .get("search_domains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(NetworkSettings {
        address: value.get("client_ipv4").and_then(address),
        netmask: value.get("client_ipv4_mask").and_then(address),
        dns,
        domains,
        routes: routes(value.get("include_network_resource")),
        exclude_routes: routes(value.get("exclude_network_resource")),
    })
}

/// Reads a settings answer from bytes as they arrive: the 16-byte header, then one JSON
/// object.
#[derive(Debug, Default)]
pub struct AnswerReader {
    buf: Vec<u8>,
}

impl AnswerReader {
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The answer's JSON once it is whole; `None`: more bytes are needed.
    pub fn answer(&mut self) -> Result<Option<Value>, ArrayError> {
        if self.buf.len() <= ANSWER_HEADER {
            return Ok(None);
        }
        if self.buf[ANSWER_HEADER] != b'{' {
            return Err(ArrayError::BadResponse {
                step: "tunnel settings",
                detail: "the answer holds no settings".into(),
            });
        }
        let mut values =
            serde_json::Deserializer::from_slice(&self.buf[ANSWER_HEADER..]).into_iter::<Value>();
        match values.next() {
            Some(Ok(value)) => {
                let used = ANSWER_HEADER + values.byte_offset();
                self.buf.drain(..used);
                // Padding after the object.
                let padding = self.buf.iter().take_while(|b| is_padding(**b)).count();
                self.buf.drain(..padding);
                Ok(Some(value))
            }
            Some(Err(e)) if e.is_eof() => {
                if self.buf.len() > 256 * 1024 {
                    return Err(ArrayError::BadResponse {
                        step: "tunnel settings",
                        detail: "the settings are too long".into(),
                    });
                }
                Ok(None)
            }
            Some(Err(e)) => Err(ArrayError::BadResponse {
                step: "tunnel settings",
                detail: format!("the settings are not JSON ({e})"),
            }),
            None => Ok(None),
        }
    }

    /// What came after the answer (the start of the packet stream).
    pub fn into_rest(self) -> Vec<u8> {
        self.buf
    }
}

/// Zero bytes and whitespace between answers and packets: never the start of a packet.
fn is_padding(b: u8) -> bool {
    b == 0 || b.is_ascii_whitespace()
}

/// One thing from the packet stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// An IPv4 packet.
    Packet(Vec<u8>),
    /// An IPv6 packet (the tunnel carries none; dropped).
    Ipv6(Vec<u8>),
    /// The server's control packet, by type.
    Control(u16),
}

/// Takes the packet stream apart, whatever the TLS reads cut it into.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn new(start: Vec<u8>) -> Self {
        Decoder { buf: start }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn next_item(&mut self) -> Result<Option<Item>, ArrayError> {
        let padding = self.buf.iter().take_while(|b| is_padding(**b)).count();
        self.buf.drain(..padding);
        let Some(first) = self.buf.first() else {
            return Ok(None);
        };
        let version = first >> 4;
        let len = match version {
            4 if self.buf.len() >= 4 => usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]])),
            6 if self.buf.len() >= 6 => {
                usize::from(u16::from_be_bytes([self.buf[4], self.buf[5]])) + 40
            }
            4 | 6 => return Ok(None),
            _ => {
                return Err(ArrayError::BadResponse {
                    step: "tunnel",
                    detail: format!("a packet starts with {first:#04x}"),
                });
            }
        };
        if !(20..=MAX_PACKET).contains(&len) {
            return Err(ArrayError::BadResponse {
                step: "tunnel",
                detail: format!("a packet of {len} bytes"),
            });
        }
        if self.buf.len() < len {
            return Ok(None);
        }
        let packet: Vec<u8> = self.buf.drain(..len).collect();
        Ok(Some(match version {
            4 if packet[9] == CONTROL_PROTOCOL => {
                Item::Control(u16::from_be_bytes([packet[12], packet[13]]))
            }
            4 => Item::Packet(packet),
            _ => Item::Ipv6(packet),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(len: u16, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; usize::from(len)];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[9] = 6;
        p
    }

    #[test]
    fn the_tunnel_request() {
        let id = client_id().unwrap();
        assert_eq!(id.len(), 36);
        assert!(
            id.chars()
                .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_lowercase())
        );
        assert_ne!(id, client_id().unwrap());
        let text = String::from_utf8(tunnel_request(
            "vpn.example.com:443",
            &Secret::new("ANsession1=abc"),
            "UA",
            &id,
            "my laptop",
        ))
        .unwrap();
        assert!(text.starts_with("GET /vpntunnel HTTP/1.1\r\nHost: vpn.example.com\r\n"));
        assert!(text.contains(&format!("\r\nclientid: {id}\r\ncpuid: {id}\r\n")));
        assert!(text.contains("\r\nhostname: mylaptop\r\n"));
        assert!(text.contains("\r\nCookie: ANsession1=abc\r\n"));
        assert!(text.ends_with("x-devtype: 6\r\n\r\n"));
        assert_eq!(check_tunnel_response("HTTP/1.1 200 OK\r\n\r\n"), Ok(0));
        assert_eq!(
            check_tunnel_response("HTTP/1.1 201 Created\r\nContent-Length: 12\r\n\r\n"),
            Ok(12)
        );
        assert!(matches!(
            check_tunnel_response(
                "HTTP/1.1 302 Found\r\nLocation: /prx/000/http/localhost/cookietest\r\n\r\n"
            ),
            Err(ArrayError::SessionGone(_))
        ));
        assert!(check_tunnel_response("HTTP/1.1 500 Oops\r\n\r\n").is_err());
    }

    fn answer(json: &str) -> Vec<u8> {
        let mut out = vec![0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(json.as_bytes());
        out
    }

    #[test]
    fn settings_answers() {
        let mut reader = AnswerReader::default();
        let bytes = answer(
            r#"{"allow_speed_tunnel": 1, "speed_tunnel_encryption": 0, "keepalive_interval": 30}"#,
        );
        // Byte by byte: nothing depends on how TLS cuts the stream.
        let mut got = None;
        for b in &bytes {
            reader.feed(&[*b]);
            if let Some(v) = reader.answer().unwrap() {
                got = Some(v);
            }
        }
        let options = parse_options(&got.unwrap()).unwrap();
        assert_eq!(options.keepalive_secs, 30);
        assert!(options.speed_tunnel);

        // 10.20.30.40 is 0x281e140a; 255.255.255.0 is 0x00ffffff.
        let json = r#"{"client_ipv4": 673059850, "client_ipv4_mask": 16777215,
            "include_network_resource": {"ipv4": [{"ip": 10, "mask": 255}], "ipv6": []},
            "exclude_network_resource": {"ipv4": [{"ip": 2314, "mask": 65535}]},
            "dns_servers": [{"ipv4": [889192458], "ipv6": ["2001:db8::53"]}],
            "search_domains": ["corp.example.com", ""], "proxy_script": {}}"#;
        let mut reader = AnswerReader::default();
        let mut bytes = answer(json);
        bytes.extend_from_slice(&[0, 0, b'\n']);
        bytes.extend_from_slice(&packet(20, 1));
        reader.feed(&bytes);
        let settings = parse_network(&reader.answer().unwrap().unwrap()).unwrap();
        assert_eq!(settings.address, Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(settings.netmask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(
            settings.routes,
            vec![(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0))]
        );
        assert_eq!(
            settings.exclude_routes,
            vec![(Ipv4Addr::new(10, 9, 0, 0), Ipv4Addr::new(255, 255, 0, 0))]
        );
        assert_eq!(settings.dns, vec![Ipv4Addr::new(10, 0, 0, 53)]);
        assert_eq!(settings.domains, vec!["corp.example.com"]);
        assert_eq!(reader.into_rest(), packet(20, 1));

        let mut reader = AnswerReader::default();
        reader.feed(&answer("not json at all"));
        assert!(reader.answer().is_err());
        assert!(parse_options(&Value::Null).is_err());
    }

    #[test]
    fn the_packet_stream() {
        let mut ipv6 = vec![0x60, 0, 0, 0, 0, 4, 17, 64];
        ipv6.resize(44, 7);
        let control = {
            let mut c = KEEPALIVE.to_vec();
            c[13] = 2;
            c
        };
        let bytes = [
            packet(24, 1),
            vec![0, 0],
            control,
            ipv6.clone(),
            packet(20, 2),
        ]
        .concat();
        let mut decoder = Decoder::new(Vec::new());
        let mut items = Vec::new();
        for b in bytes {
            decoder.feed(&[b]);
            while let Some(item) = decoder.next_item().unwrap() {
                items.push(item);
            }
        }
        assert_eq!(
            items,
            vec![
                Item::Packet(packet(24, 1)),
                Item::Control(2),
                Item::Ipv6(ipv6),
                Item::Packet(packet(20, 2)),
            ]
        );
        let mut decoder = Decoder::new(vec![0x12, 0, 0, 0]);
        assert!(decoder.next_item().is_err());
        let mut decoder = Decoder::new(vec![0x45, 0, 0, 3]);
        assert!(decoder.next_item().is_err());
        assert_eq!(KEEPALIVE[9], 0xff);
        assert_eq!(&NETWORK_REQUEST[..4], &[0x54, 0, 0, 0]);
    }
}
