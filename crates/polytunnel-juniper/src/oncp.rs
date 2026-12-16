//! oNCP, the Network Connect tunnel over TLS.
//!
//! After `POST /dana/js?prot=1&svc=4` with the session cookie, the TLS connection carries
//! three layers, all built and taken apart here:
//!
//! 1. **Records:** a 2-byte little-endian length, then that many bytes. Their boundaries mean
//!    nothing (a message or a packet may be split between two); a record of length 0 followed
//!    by one byte is the server ending the session, that byte its reason.
//! 2. **KMP messages** in the bytes of the records: a 20-byte header (the type at bytes 6-7
//!    and the length of what follows at bytes 18-19, both big-endian), then the payload.
//! 3. **IP packets** in data messages (type 300), several back to back.
//!
//! The client starts with a "hostname" record; the server answers with a status byte and
//! sends its configuration (type 301); the client answers with its MTU (303) and its ESP keys
//! (302).

use polytunnel_core::Secret;

use crate::config::{Group, group};
use crate::error::JuniperError;

/// KMP message types.
pub const KMP_DATA: u16 = 300;
pub const KMP_CONFIG: u16 = 301;
pub const KMP_ESP_KEYS: u16 = 302;
pub const KMP_CLIENT: u16 = 303;

const KMP_HEADER: usize = 20;
/// The longest record the format can express.
const MAX_RECORD: usize = 0xffff;

/// Why the server ended the session (the byte after an empty record).
pub fn end_reason(code: u8) -> &'static str {
    match code {
        0x01 => "the session expired",
        0x08 => "the session was idle for too long",
        _ => "the server ended the session",
    }
}

/// The request that turns the TLS connection into the tunnel. `cookies`: the session's
/// (`DSID=...`). The server answers `200` and switches the connection to oNCP (it stays
/// open despite `Connection: close`); no body is sent.
pub fn tunnel_request(authority: &str, cookies: &Secret, user_agent: &str) -> Vec<u8> {
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    format!(
        "POST /dana/js?prot=1&svc=4 HTTP/1.1\r\nConnection: close\r\nHost: {host}\r\n\
         User-Agent: {user_agent}\r\nCookie: {}\r\nNCP-Version: 3\r\nContent-Length: 256\r\n\r\n",
        cookies.expose()
    )
    .into_bytes()
}

/// Checks the answer's status line.
pub fn check_tunnel_response(head: &str) -> Result<(), JuniperError> {
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| JuniperError::BadResponse {
            step: "tunnel",
            detail: "no HTTP status".into(),
        })?;
    match status {
        200 => Ok(()),
        302 | 401 | 403 => Err(JuniperError::SessionGone(format!("HTTP {status}"))),
        status => Err(JuniperError::Status {
            step: "tunnel",
            status,
        }),
    }
}

/// The first record: this computer's name.
pub fn hostname_record(computer: &str) -> Vec<u8> {
    let name: String = computer
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(255)
        .collect();
    let name = if name.is_empty() { "localhost" } else { &name };
    let mut body = vec![0x00, 0x04, 0x00, 0x00, 0x00];
    body.extend_from_slice(&(name.len() as u16).to_le_bytes());
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&[0xbb, 0x01, 0x00, 0x00, 0x00, 0x00]);
    record(&body)
}

/// The handshake's status byte, explained.
pub fn check_status(status: u8) -> Result<(), JuniperError> {
    match status {
        0 => Ok(()),
        8 => Err(JuniperError::Unsupported(
            "the server has turned Network Connect off and only takes the newer Pulse \
             protocol"
                .into(),
        )),
        other => Err(JuniperError::BadResponse {
            step: "tunnel",
            detail: format!("the server refused the tunnel (status {other:#04x})"),
        }),
    }
}

/// `contents` in one record.
pub fn record(contents: &[u8]) -> Vec<u8> {
    debug_assert!(contents.len() <= MAX_RECORD);
    let mut out = Vec::with_capacity(contents.len() + 2);
    out.extend_from_slice(&(contents.len() as u16).to_le_bytes());
    out.extend_from_slice(contents);
    out
}

/// A KMP message as the client sends it.
pub fn kmp(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KMP_HEADER + payload.len());
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&[0x01, 0, 0, 0, 0x01, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// An IP packet for the server.
pub fn data_record(packet: &[u8]) -> Vec<u8> {
    record(&kmp(KMP_DATA, packet))
}

/// The client's ESP keys: the SPI the server sends with, and its encryption and HMAC keys
/// (random, in one 64-byte block). Wiped when dropped.
pub struct ClientKeys {
    pub spi: [u8; 4],
    pub block: [u8; 64],
}

impl ClientKeys {
    /// A new random SPI and key block.
    pub fn generate() -> Result<ClientKeys, JuniperError> {
        let mut keys = ClientKeys {
            spi: [0; 4],
            block: [0; 64],
        };
        let random = |buf: &mut [u8]| {
            getrandom::fill(buf)
                .map_err(|_| JuniperError::Http("no randomness from the system".into()))
        };
        // SPIs 0-255 are reserved (RFC 4303).
        while u32::from_be_bytes(keys.spi) < 256 {
            random(&mut keys.spi)?;
        }
        random(&mut keys.block)?;
        Ok(keys)
    }

    fn group(&self) -> Vec<u8> {
        group(Group::EspKeys, &[(1, &self.spi), (2, &self.block)])
    }
}

impl Drop for ClientKeys {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.block);
    }
}

/// The client's answer to the configuration: the MTU it uses and, for ESP, its keys.
pub fn client_config(mtu: u16, keys: Option<&ClientKeys>) -> Vec<u8> {
    let mtu = u32::from(mtu).to_be_bytes();
    let mut contents = kmp(KMP_CLIENT, &group(Group::Client, &[(2, &mtu)]));
    if let Some(keys) = keys {
        contents.extend_from_slice(&kmp(KMP_ESP_KEYS, &keys.group()));
    }
    record(&contents)
}

/// The answer to new keys from the server (a rekey): the client's new keys.
pub fn keys_record(keys: &ClientKeys) -> Vec<u8> {
    record(&kmp(KMP_ESP_KEYS, &keys.group()))
}

/// Tells the server to send packets over ESP (`true`) or over TLS again.
pub fn esp_switch(on: bool) -> Vec<u8> {
    record(&kmp(
        KMP_CLIENT,
        &group(Group::Client, &[(1, &[u8::from(on)])]),
    ))
}

/// What the decoder found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake's status byte (the first byte of the first record).
    Status(u8),
    Message {
        kind: u16,
        payload: Vec<u8>,
    },
    /// The server ended the session, with its reason code.
    Ended(u8),
}

/// Takes the TLS byte stream apart into records and KMP messages.
#[derive(Debug, Default)]
pub struct Decoder {
    /// Bytes not yet read as a whole record.
    raw: Vec<u8>,
    /// The records' contents not yet read as whole messages.
    stream: Vec<u8>,
    status_seen: bool,
}

impl Decoder {
    /// A decoder for the server's answer to the hostname record (which starts with the
    /// status byte).
    pub fn new() -> Self {
        Decoder::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.raw.extend_from_slice(bytes);
    }

    /// The next whole message (or status or end), if one is in.
    pub fn next_event(&mut self) -> Result<Option<Event>, JuniperError> {
        loop {
            if let Some(message) = self.take_message()? {
                return Ok(Some(message));
            }
            if self.raw.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(u16::from_le_bytes([self.raw[0], self.raw[1]]));
            if len == 0 {
                let Some(&reason) = self.raw.get(2) else {
                    return Ok(None);
                };
                self.raw.drain(..3);
                return Ok(Some(Event::Ended(reason)));
            }
            if self.raw.len() < 2 + len {
                return Ok(None);
            }
            let contents: Vec<u8> = self.raw.drain(..2 + len).skip(2).collect();
            if !self.status_seen {
                self.status_seen = true;
                self.stream.extend_from_slice(&contents[1..]);
                return Ok(Some(Event::Status(contents[0])));
            }
            // Servers sometimes drop a whole data message, in a record of its own, into the
            // middle of a longer message: it is read by itself.
            if !self.stream.is_empty() && is_lone_data_message(&contents) {
                let payload = contents[KMP_HEADER..].to_vec();
                return Ok(Some(Event::Message {
                    kind: KMP_DATA,
                    payload,
                }));
            }
            self.stream.extend_from_slice(&contents);
        }
    }

    fn take_message(&mut self) -> Result<Option<Event>, JuniperError> {
        if self.stream.len() < KMP_HEADER {
            return Ok(None);
        }
        let kind = u16::from_be_bytes([self.stream[6], self.stream[7]]);
        let len = usize::from(u16::from_be_bytes([self.stream[18], self.stream[19]]));
        if self.stream.len() < KMP_HEADER + len {
            return Ok(None);
        }
        let payload: Vec<u8> = self
            .stream
            .drain(..KMP_HEADER + len)
            .skip(KMP_HEADER)
            .collect();
        Ok(Some(Event::Message { kind, payload }))
    }
}

/// A record holding exactly one whole data message that starts with an IPv4 header.
fn is_lone_data_message(contents: &[u8]) -> bool {
    contents.len() > KMP_HEADER
        && contents[..6] == [0; 6]
        && u16::from_be_bytes([contents[6], contents[7]]) == KMP_DATA
        && contents[8] == 0
        && usize::from(u16::from_be_bytes([contents[18], contents[19]])) + KMP_HEADER
            == contents.len()
        && contents[KMP_HEADER] >> 4 == 4
}

/// The IP packets of a data message (several may be back to back). A malformed tail is
/// reported after the packets before it.
pub fn split_packets(payload: &[u8]) -> (Vec<Vec<u8>>, Option<JuniperError>) {
    let mut packets = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let len = match rest[0] >> 4 {
            4 if rest.len() >= 4 => usize::from(u16::from_be_bytes([rest[2], rest[3]])),
            6 if rest.len() >= 6 => usize::from(u16::from_be_bytes([rest[4], rest[5]])) + 40,
            _ => 0,
        };
        if len < 20 || len > rest.len() {
            let error = JuniperError::BadResponse {
                step: "tunnel",
                detail: format!("a data message with a broken packet ({} bytes)", rest.len()),
            };
            return (packets, Some(error));
        }
        packets.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
    (packets, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_hostname_record() {
        assert_eq!(
            hostname_record("myhost"),
            hex("1300 0004000000 0600 6d79686f7374 bb0100000000")
        );
        // Nothing that could break the record: no spaces or controls, never empty.
        assert_eq!(hostname_record("a b\n"), hostname_record("ab"));
        assert_eq!(hostname_record(" "), hostname_record("localhost"));
    }

    #[test]
    fn the_tunnel_request_and_its_answer() {
        let request = tunnel_request("vpn.example.com:443", &Secret::new("DSID=abc"), "UA");
        let text = String::from_utf8(request).unwrap();
        assert!(text.starts_with("POST /dana/js?prot=1&svc=4 HTTP/1.1\r\n"));
        assert!(text.contains("\r\nHost: vpn.example.com\r\n"));
        assert!(text.contains("\r\nCookie: DSID=abc\r\n"));
        assert!(text.contains("\r\nNCP-Version: 3\r\n"));
        assert!(text.ends_with("Content-Length: 256\r\n\r\n"));
        assert!(check_tunnel_response("HTTP/1.1 200 OK\r\n\r\n").is_ok());
        assert!(matches!(
            check_tunnel_response("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n"),
            Err(JuniperError::SessionGone(_))
        ));
        assert!(check_tunnel_response("garbage").is_err());
        assert!(check_status(0).is_ok());
        assert!(check_status(8).unwrap_err().to_string().contains("Pulse"));
    }

    #[test]
    fn client_messages() {
        let keys = ClientKeys {
            spi: [0x12, 0x34, 0x56, 0x78],
            block: [0xab; 64],
        };
        let reply = client_config(1400, Some(&keys));
        assert_eq!(reply.len(), 2 + 0x8e);
        assert_eq!(&reply[..2], &[0x8e, 0x00]);
        assert_eq!(
            &reply[2..38],
            &hex("000000000000 012f 01000000 01000000 0000 0010
                 0006 0000000a 0002 00000004 00000578")[..]
        );
        assert_eq!(
            &reply[38..74],
            &hex("000000000000 012e 01000000 01000000 0000 0056
                 0007 00000050 0001 00000004 12345678")[..]
        );
        assert_eq!(&reply[74..80], &hex("0002 00000040")[..]);
        assert_eq!(&reply[80..], &[0xab; 64]);
        assert_eq!(client_config(1400, None).len(), 2 + 0x24);
        assert_eq!(keys_record(&keys).len(), 2 + 106);
        assert_eq!(
            esp_switch(true),
            hex("2100 000000000000 012f 01000000 01000000 0000 000d
                 0006 00000007 0001 00000001 01")
        );
        assert_eq!(*esp_switch(false).last().unwrap(), 0);
        let generated = ClientKeys::generate().unwrap();
        assert!(u32::from_be_bytes(generated.spi) >= 256);
        assert_ne!(generated.block, [0; 64]);
    }

    fn server_kmp(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 6];
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn ipv4_packet(len: u16, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; usize::from(len)];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p
    }

    #[test]
    fn records_messages_and_packets_are_taken_apart() {
        let config = server_kmp(KMP_CONFIG, &[7; 30]);
        // Status byte and the start of the configuration in one record, the rest in another,
        // with a whole data message in a record of its own in between.
        let mut first = vec![0u8];
        first.extend_from_slice(&config[..12]);
        let mut stray = server_kmp(KMP_DATA, &ipv4_packet(20, 1));
        stray[8] = 0;
        let two = [ipv4_packet(24, 2), ipv4_packet(20, 3)].concat();
        let mut bytes = record(&first);
        bytes.extend(record(&stray));
        bytes.extend(record(&config[12..]));
        let data = server_kmp(KMP_DATA, &two);
        bytes.extend(record(&data[..25]));
        bytes.extend(record(&data[25..]));
        bytes.extend([0, 0, 0x08]);

        let mut decoder = Decoder::new();
        let mut events = Vec::new();
        // Byte by byte: nothing depends on how TLS cuts the stream.
        for b in bytes {
            decoder.feed(&[b]);
            while let Some(event) = decoder.next_event().unwrap() {
                events.push(event);
            }
        }
        assert_eq!(events.len(), 5, "{events:?}");
        assert_eq!(events[0], Event::Status(0));
        assert_eq!(
            events[1],
            Event::Message {
                kind: KMP_DATA,
                payload: ipv4_packet(20, 1)
            }
        );
        assert_eq!(
            events[2],
            Event::Message {
                kind: KMP_CONFIG,
                payload: vec![7; 30]
            }
        );
        let Event::Message { kind, payload } = &events[3] else {
            panic!("data");
        };
        assert_eq!(*kind, KMP_DATA);
        let (packets, error) = split_packets(payload);
        assert!(error.is_none());
        assert_eq!(packets, vec![ipv4_packet(24, 2), ipv4_packet(20, 3)]);
        assert_eq!(events[4], Event::Ended(8));
        assert_eq!(end_reason(8), "the session was idle for too long");

        let (packets, error) = split_packets(&[ipv4_packet(20, 4), vec![0x45, 0, 0, 99]].concat());
        assert_eq!(packets.len(), 1);
        assert!(error.is_some());
    }

    #[test]
    fn data_records() {
        let packet = ipv4_packet(20, 9);
        let out = data_record(&packet);
        assert_eq!(&out[..2], &40u16.to_le_bytes());
        assert_eq!(
            &out[2..22],
            &hex("000000000000 012c 01000000 01000000 0000 0014")[..]
        );
        assert_eq!(&out[22..], &packet[..]);
    }
}
