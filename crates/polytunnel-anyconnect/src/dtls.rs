//! DTLS 1.2 (RFC 6347) as AnyConnect uses it: the client picks the master secret and sends it
//! with the tunnel's `CONNECT`; the server answers with a session ID. Over UDP the client then
//! *resumes* that session: ClientHello with the session ID, the server's ServerHello,
//! ChangeCipherSpec and Finished, the client's ChangeCipherSpec and Finished. No key exchange
//! or certificates happen over UDP, so this needs only the record layer, the TLS 1.2 PRF and
//! AES-GCM. Sans I/O: the caller sends and receives the datagrams.

use aes_gcm::aead::{AeadInOut, KeyInit};
use hmac::{Hmac, Mac};
use zeroize::Zeroize;

use crate::error::AcError;

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const HELLO_VERIFY_REQUEST: u8 = 3;
const FINISHED: u8 = 20;

const DTLS12: [u8; 2] = [0xfe, 0xfd];
const HEADER: usize = 13;
const EXPLICIT_NONCE: usize = 8;
const TAG: usize = 16;
/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV: says the client supports secure renegotiation.
const RENEGOTIATION_SCSV: u16 = 0x00ff;

/// A fresh master secret for the session the client offers with its `CONNECT`.
pub fn new_master_secret() -> Result<[u8; 48], AcError> {
    let mut secret = [0u8; 48];
    getrandom::fill(&mut secret).map_err(|_| bad("no randomness"))?;
    Ok(secret)
}

/// An AES-GCM cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    pub id: u16,
    key_len: usize,
    sha384: bool,
}

impl Suite {
    /// The suite the server named in `X-DTLS-CipherSuite` (OpenSSL's names).
    pub fn from_name(name: &str) -> Option<Suite> {
        let (id, key_len, sha384) = match name.trim() {
            "AES128-GCM-SHA256" => (0x009c, 16, false),
            "AES256-GCM-SHA384" => (0x009d, 32, true),
            "ECDHE-RSA-AES128-GCM-SHA256" => (0xc02f, 16, false),
            "ECDHE-RSA-AES256-GCM-SHA384" => (0xc030, 32, true),
            "ECDHE-ECDSA-AES128-GCM-SHA256" => (0xc02b, 16, false),
            "ECDHE-ECDSA-AES256-GCM-SHA384" => (0xc02c, 32, true),
            _ => return None,
        };
        Some(Suite {
            id,
            key_len,
            sha384,
        })
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        if self.sha384 {
            sha2::Sha384::digest(data).to_vec()
        } else {
            sha2::Sha256::digest(data).to_vec()
        }
    }

    fn prf(self, secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
        if self.sha384 {
            p_hash::<Hmac<sha2::Sha384>>(secret, label, seed, len)
        } else {
            p_hash::<Hmac<sha2::Sha256>>(secret, label, seed, len)
        }
    }
}

/// The TLS 1.2 PRF's P_hash (RFC 5246 section 5) over `label || seed`.
fn p_hash<M: Mac + KeyInit + Clone>(
    secret: &[u8],
    label: &str,
    seed: &[u8],
    len: usize,
) -> Vec<u8> {
    let mac = <M as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    let mut full_seed = label.as_bytes().to_vec();
    full_seed.extend_from_slice(seed);
    let mut out = Vec::with_capacity(len);
    let mut a = full_seed.clone();
    while out.len() < len {
        let mut m = mac.clone();
        m.update(&a);
        a = m.finalize().into_bytes().to_vec();
        let mut m = mac.clone();
        m.update(&a);
        m.update(&full_seed);
        out.extend_from_slice(&m.finalize().into_bytes());
    }
    out.truncate(len);
    out
}

fn record(kind: u8, epoch: u16, seq: u64, body: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(HEADER + body.len());
    r.push(kind);
    r.extend_from_slice(&DTLS12);
    r.extend_from_slice(&epoch.to_be_bytes());
    r.extend_from_slice(&seq.to_be_bytes()[2..]);
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

/// A handshake message with its DTLS header (unfragmented).
fn handshake_message(kind: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_be_bytes();
    let mut m = Vec::with_capacity(12 + body.len());
    m.push(kind);
    m.extend_from_slice(&len[1..]);
    m.extend_from_slice(&message_seq.to_be_bytes());
    m.extend_from_slice(&[0, 0, 0]);
    m.extend_from_slice(&len[1..]);
    m.extend_from_slice(body);
    m
}

/// One record read from a datagram.
struct RawRecord<'a> {
    kind: u8,
    epoch: u16,
    seq: u64,
    header: &'a [u8],
    body: &'a [u8],
}

fn records(datagram: &[u8]) -> impl Iterator<Item = RawRecord<'_>> {
    let mut rest = datagram;
    std::iter::from_fn(move || {
        if rest.len() < HEADER {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
        if rest.len() < HEADER + len {
            return None;
        }
        let mut seq = [0u8; 8];
        seq[2..].copy_from_slice(&rest[5..11]);
        let r = RawRecord {
            kind: rest[0],
            epoch: u16::from_be_bytes([rest[3], rest[4]]),
            seq: u64::from_be_bytes(seq),
            header: &rest[..HEADER],
            body: &rest[HEADER..HEADER + len],
        };
        rest = &rest[HEADER + len..];
        Some(r)
    })
}

/// Handshake messages in a record body: (type, message_seq, body). Fragments are not
/// reassembled: the messages of a resumption are small.
fn handshake_messages(body: &[u8]) -> Vec<(u8, u16, &[u8], &[u8])> {
    let mut out = Vec::new();
    let mut rest = body;
    while rest.len() >= 12 {
        let len = u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
        let frag_off = u32::from_be_bytes([0, rest[6], rest[7], rest[8]]) as usize;
        let frag_len = u32::from_be_bytes([0, rest[9], rest[10], rest[11]]) as usize;
        if rest.len() < 12 + frag_len {
            break;
        }
        if frag_off == 0 && frag_len == len {
            let seq = u16::from_be_bytes([rest[4], rest[5]]);
            out.push((rest[0], seq, &rest[12..12 + len], &rest[..12 + len]));
        }
        rest = &rest[12 + frag_len..];
    }
    out
}

fn bad(detail: impl Into<String>) -> AcError {
    AcError::BadResponse {
        step: "DTLS",
        detail: detail.into(),
    }
}

/// The keys of one direction.
#[derive(Clone)]
struct Keys {
    key: Vec<u8>,
    salt: [u8; 4],
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn nonce(salt: &[u8; 4], explicit: &[u8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(salt);
    n[4..].copy_from_slice(explicit);
    n
}

fn aad(kind: u8, epoch_seq: &[u8], len: usize) -> [u8; 13] {
    let mut a = [0u8; 13];
    a[..8].copy_from_slice(epoch_seq);
    a[8] = kind;
    a[9..11].copy_from_slice(&DTLS12);
    a[11..].copy_from_slice(&(len as u16).to_be_bytes());
    a
}

fn seal_with(keys: &Keys, kind: u8, epoch: u16, seq: u64, plaintext: &[u8]) -> Vec<u8> {
    let mut epoch_seq = [0u8; 8];
    epoch_seq[..2].copy_from_slice(&epoch.to_be_bytes());
    epoch_seq[2..].copy_from_slice(&seq.to_be_bytes()[2..]);
    let n = nonce(&keys.salt, &epoch_seq);
    let a = aad(kind, &epoch_seq, plaintext.len());
    let mut buf = plaintext.to_vec();
    macro_rules! run {
        ($gcm:ty) => {{
            let cipher = <$gcm>::new_from_slice(&keys.key).expect("key length checked");
            let nonce =
                aes_gcm::Nonce::<<$gcm as aes_gcm::aead::AeadCore>::NonceSize>::try_from(&n[..])
                    .expect("12-byte nonce");
            cipher
                .encrypt_inout_detached(&nonce, &a, buf.as_mut_slice().into())
                .expect("GCM encryption cannot fail for datagram-sized records")
                .to_vec()
        }};
    }
    let tag = match keys.key.len() {
        16 => run!(aes_gcm::Aes128Gcm),
        _ => run!(aes_gcm::Aes256Gcm),
    };
    let mut body = epoch_seq.to_vec();
    body.extend_from_slice(&buf);
    body.extend_from_slice(&tag);
    record(kind, epoch, seq, &body)
}

fn open_with(keys: &Keys, r: &RawRecord) -> Option<Vec<u8>> {
    if r.body.len() < EXPLICIT_NONCE + TAG {
        return None;
    }
    let (explicit, rest) = r.body.split_at(EXPLICIT_NONCE);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG);
    let n = nonce(&keys.salt, explicit);
    let a = aad(r.kind, &r.header[3..11], ciphertext.len());
    let mut buf = ciphertext.to_vec();
    macro_rules! run {
        ($gcm:ty) => {{
            let cipher = <$gcm>::new_from_slice(&keys.key).expect("key length checked");
            let nonce =
                aes_gcm::Nonce::<<$gcm as aes_gcm::aead::AeadCore>::NonceSize>::try_from(&n[..])
                    .expect("12-byte nonce");
            let tag =
                aes_gcm::Tag::<<$gcm as aes_gcm::aead::AeadCore>::TagSize>::try_from(tag).ok()?;
            cipher
                .decrypt_inout_detached(&nonce, &a, buf.as_mut_slice().into(), &tag)
                .ok()
        }};
    }
    match keys.key.len() {
        16 => run!(aes_gcm::Aes128Gcm)?,
        _ => run!(aes_gcm::Aes256Gcm)?,
    }
    Some(buf)
}

/// What a received datagram means during the handshake.
pub enum Progress {
    /// Nothing yet (more of the server's flight is to come).
    Waiting,
    /// Send this (a new ClientHello, after the server asked for a cookie).
    Send(Vec<u8>),
    /// Done: send `reply` (the client's ChangeCipherSpec and Finished); then use `records`.
    Done { reply: Vec<u8>, records: Records },
}

/// The client side of the resumption handshake.
pub struct Handshake {
    suite: Suite,
    master: [u8; 48],
    session_id: Vec<u8>,
    client_random: [u8; 32],
    cookie: Vec<u8>,
    message_seq: u16,
    send_seq: u64,
    /// The ClientHello as hashed (with its DTLS header).
    client_hello: Vec<u8>,
    server_hello: Option<(Vec<u8>, [u8; 32])>,
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.master.zeroize();
    }
}

impl Handshake {
    pub fn new(suite: Suite, master: [u8; 48], session_id: Vec<u8>) -> Result<Self, AcError> {
        let mut client_random = [0u8; 32];
        getrandom::fill(&mut client_random).map_err(|_| bad("no randomness"))?;
        let mut h = Handshake {
            suite,
            master,
            session_id,
            client_random,
            cookie: Vec::new(),
            message_seq: 0,
            send_seq: 0,
            client_hello: Vec::new(),
            server_hello: None,
        };
        h.build_hello();
        Ok(h)
    }

    fn build_hello(&mut self) {
        let mut body = DTLS12.to_vec();
        body.extend_from_slice(&self.client_random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.push(self.cookie.len() as u8);
        body.extend_from_slice(&self.cookie);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&self.suite.id.to_be_bytes());
        body.extend_from_slice(&RENEGOTIATION_SCSV.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        self.client_hello = handshake_message(CLIENT_HELLO, self.message_seq, &body);
    }

    /// The ClientHello datagram (send it again when nothing comes back).
    pub fn hello(&mut self) -> Vec<u8> {
        let seq = self.send_seq;
        self.send_seq += 1;
        record(HANDSHAKE, 0, seq, &self.client_hello)
    }

    fn keys(&self, server_random: &[u8; 32]) -> (Keys, Keys) {
        let mut seed = server_random.to_vec();
        seed.extend_from_slice(&self.client_random);
        let k = self.suite.key_len;
        let block = self
            .suite
            .prf(&self.master, "key expansion", &seed, 2 * k + 8);
        let salt = |at: usize| {
            let mut s = [0u8; 4];
            s.copy_from_slice(&block[at..at + 4]);
            s
        };
        (
            Keys {
                key: block[..k].to_vec(),
                salt: salt(2 * k),
            },
            Keys {
                key: block[k..2 * k].to_vec(),
                salt: salt(2 * k + 4),
            },
        )
    }

    fn verify_data(&self, label: &str, transcript: &[u8]) -> Vec<u8> {
        self.suite
            .prf(&self.master, label, &self.suite.hash(transcript), 12)
    }

    /// Reads a datagram from the server.
    pub fn receive(&mut self, datagram: &[u8]) -> Result<Progress, AcError> {
        for r in records(datagram) {
            match (r.kind, r.epoch) {
                (ALERT, 0) => {
                    let code = r.body.get(1).copied().unwrap_or(0);
                    return Err(bad(format!(
                        "the server refused the session (alert {code})"
                    )));
                }
                (HANDSHAKE, 0) => {
                    for (kind, _, body, whole) in handshake_messages(r.body) {
                        match kind {
                            HELLO_VERIFY_REQUEST => {
                                let len =
                                    usize::from(*body.get(2).ok_or_else(|| bad("short cookie"))?);
                                self.cookie = body
                                    .get(3..3 + len)
                                    .ok_or_else(|| bad("short cookie"))?
                                    .to_vec();
                                self.message_seq += 1;
                                self.build_hello();
                                return Ok(Progress::Send(self.hello()));
                            }
                            SERVER_HELLO => {
                                if body.len() < 35 {
                                    return Err(bad("a short ServerHello"));
                                }
                                let mut random = [0u8; 32];
                                random.copy_from_slice(&body[2..34]);
                                let id_len = usize::from(body[34]);
                                let id = body
                                    .get(35..35 + id_len)
                                    .ok_or_else(|| bad("a short ServerHello"))?;
                                let suite = body
                                    .get(35 + id_len..37 + id_len)
                                    .map(|s| u16::from_be_bytes([s[0], s[1]]));
                                if id != self.session_id.as_slice() {
                                    return Err(bad(
                                        "the server started a new session instead of resuming the tunnel's",
                                    ));
                                }
                                if suite != Some(self.suite.id) {
                                    return Err(bad("the server chose another cipher"));
                                }
                                self.server_hello = Some((whole.to_vec(), random));
                            }
                            _ => {}
                        }
                    }
                }
                (HANDSHAKE, 1) => {
                    let Some((server_hello, random)) = self.server_hello.clone() else {
                        continue;
                    };
                    let (client_keys, server_keys) = self.keys(&random);
                    let Some(plain) = open_with(&server_keys, &r) else {
                        return Err(bad("the server's Finished could not be read"));
                    };
                    let Some(&(FINISHED, _, verify, whole)) = handshake_messages(&plain).first()
                    else {
                        return Err(bad("expected the server's Finished"));
                    };
                    let mut transcript = self.client_hello.clone();
                    transcript.extend_from_slice(&server_hello);
                    if verify != self.verify_data("server finished", &transcript).as_slice() {
                        return Err(bad(
                            "the server's Finished does not match the tunnel's keys",
                        ));
                    }
                    transcript.extend_from_slice(whole);
                    let mine = self.verify_data("client finished", &transcript);
                    let finished = handshake_message(FINISHED, self.message_seq + 1, &mine);
                    let mut reply = record(CHANGE_CIPHER_SPEC, 0, self.send_seq, &[1]);
                    self.send_seq += 1;
                    reply.extend(seal_with(&client_keys, HANDSHAKE, 1, 0, &finished));
                    let mut window = Window::default();
                    window.accept(r.seq);
                    return Ok(Progress::Done {
                        reply: reply.clone(),
                        records: Records {
                            write: client_keys,
                            read: server_keys,
                            send_seq: 1,
                            window,
                            finished_flight: reply,
                        },
                    });
                }
                _ => {}
            }
        }
        Ok(Progress::Waiting)
    }
}

/// A 64-record anti-replay window.
#[derive(Default)]
struct Window {
    top: Option<u64>,
    bits: u64,
}

impl Window {
    fn check(&self, seq: u64) -> bool {
        match self.top {
            None => true,
            Some(top) if seq > top => true,
            Some(top) => top - seq < 64 && self.bits & (1 << (top - seq)) == 0,
        }
    }

    fn accept(&mut self, seq: u64) {
        match self.top {
            None => {
                self.top = Some(seq);
                self.bits = 1;
            }
            Some(top) if seq > top => {
                let shift = seq - top;
                self.bits = if shift >= 64 {
                    1
                } else {
                    (self.bits << shift) | 1
                };
                self.top = Some(seq);
            }
            Some(top) => self.bits |= 1 << (top - seq),
        }
    }
}

/// What a datagram held, once the session is up.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// An application payload: its first byte is the CSTP type ([`crate::cstp::DATA`]...).
    Data(Vec<u8>),
    /// The server is still in the handshake (it missed the client's Finished): send this.
    Resend(Vec<u8>),
    /// The server closed the session.
    Closed,
}

/// The protected records of an established session (epoch 1).
pub struct Records {
    write: Keys,
    read: Keys,
    send_seq: u64,
    window: Window,
    finished_flight: Vec<u8>,
}

impl Records {
    /// One payload (type byte, then the packet) as a record.
    pub fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        let seq = self.send_seq;
        self.send_seq += 1;
        seal_with(&self.write, APPLICATION_DATA, 1, seq, payload)
    }

    /// The records of a datagram. Damaged or replayed ones are dropped.
    pub fn open(&mut self, datagram: &[u8]) -> Vec<Incoming> {
        let mut out = Vec::new();
        for r in records(datagram) {
            match (r.kind, r.epoch) {
                (HANDSHAKE, 0) => out.push(Incoming::Resend(self.finished_flight.clone())),
                (APPLICATION_DATA | ALERT, 1) => {
                    if !self.window.check(r.seq) {
                        continue;
                    }
                    let Some(plain) = open_with(&self.read, &r) else {
                        continue;
                    };
                    self.window.accept(r.seq);
                    if r.kind == ALERT {
                        out.push(Incoming::Closed);
                    } else {
                        out.push(Incoming::Data(plain));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// The close_notify alert.
    pub fn close(&mut self) -> Vec<u8> {
        let seq = self.send_seq;
        self.send_seq += 1;
        seal_with(&self.write, ALERT, 1, seq, &[1, 0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_tls12_prf() {
        // The P_SHA256 test vector published for TLS 1.2 implementers.
        let secret = unhex("9b be 43 6b a9 40 f0 17 b1 76 52 84 9a 71 db 35");
        let seed = unhex("a0 ba 9f 93 6c da 31 18 27 a6 f7 96 ff d5 19 8c");
        let out = p_hash::<Hmac<sha2::Sha256>>(&secret, "test label", &seed, 100);
        assert_eq!(
            out,
            unhex(
                "e3 f2 29 ba 72 7b e1 7b 8d 12 26 20 55 7c d4 53 c2 aa b2 1d 07 c3 d4 95 32 9b 52 d4 e6 1e db 5a
                 6b 30 17 91 e9 0d 35 c9 c9 a4 6b 4e 14 ba f9 af 0f a0 22 f7 07 7d ef 17 ab fd 37 97 c0 56 4b
                 ab 4f bc 91 66 6e 9d ef 9b 97 fc e3 4f 79 67 89 ba a4 80 82 d1 22 ee 42 c5 a7 2e 5a 51 10 ff
                 f7 01 87 34 7b 66"
            )
        );
    }

    /// The server's half of a resumption, written from the RFC, to talk to [`Handshake`].
    struct Server {
        suite: Suite,
        master: [u8; 48],
        session_id: Vec<u8>,
        cookie: bool,
    }

    /// The server's reply flight, and the client's records and the keys when it resumed.
    type Answer = (Vec<u8>, Option<(Vec<u8>, Keys, Keys)>);

    impl Server {
        /// Answers a ClientHello: a cookie request, or the resumption flight and the keys.
        fn answer(&self, datagram: &[u8]) -> Answer {
            let r = records(datagram).next().unwrap();
            let (kind, _, body, whole) = handshake_messages(r.body)[0];
            assert_eq!(kind, CLIENT_HELLO);
            let mut client_random = [0u8; 32];
            client_random.copy_from_slice(&body[2..34]);
            let id_len = usize::from(body[34]);
            assert_eq!(&body[35..35 + id_len], self.session_id.as_slice());
            let cookie_len = usize::from(body[35 + id_len]);
            if self.cookie && cookie_len == 0 {
                let hvr = handshake_message(HELLO_VERIFY_REQUEST, 0, &[0xfe, 0xfd, 3, 7, 7, 7]);
                return (record(HANDSHAKE, 0, 0, &hvr), None);
            }
            let server_random = [0x5au8; 32];
            let mut sh = DTLS12.to_vec();
            sh.extend_from_slice(&server_random);
            sh.push(self.session_id.len() as u8);
            sh.extend_from_slice(&self.session_id);
            sh.extend_from_slice(&self.suite.id.to_be_bytes());
            sh.push(0);
            sh.extend_from_slice(&[0, 5, 0xff, 0x01, 0, 1, 0]);
            let seq = if self.cookie { 1 } else { 0 };
            let server_hello = handshake_message(SERVER_HELLO, seq, &sh);
            let h = Handshake {
                suite: self.suite,
                master: self.master,
                session_id: self.session_id.clone(),
                client_random,
                cookie: Vec::new(),
                message_seq: 0,
                send_seq: 0,
                client_hello: whole.to_vec(),
                server_hello: None,
            };
            let (client_keys, server_keys) = h.keys(&server_random);
            let mut transcript = whole.to_vec();
            transcript.extend_from_slice(&server_hello);
            let verify = h.verify_data("server finished", &transcript);
            let finished = handshake_message(FINISHED, seq + 1, &verify);
            transcript.extend_from_slice(&finished);
            let mut flight = record(HANDSHAKE, 0, 1, &server_hello);
            flight.extend(record(CHANGE_CIPHER_SPEC, 0, 2, &[1]));
            flight.extend(seal_with(&server_keys, HANDSHAKE, 1, 0, &finished));
            (flight, Some((transcript, client_keys, server_keys)))
        }
    }

    fn run(suite: &str, cookie: bool) {
        let suite = Suite::from_name(suite).unwrap();
        let master = [0x11u8; 48];
        let id = vec![0x22u8; 32];
        let server = Server {
            suite,
            master,
            session_id: id.clone(),
            cookie,
        };
        let mut client = Handshake::new(suite, master, id).unwrap();
        let mut hello = client.hello();
        if cookie {
            let (hvr, none) = server.answer(&hello);
            assert!(none.is_none());
            let Progress::Send(again) = client.receive(&hvr).unwrap() else {
                panic!("expected a second ClientHello");
            };
            hello = again;
        }
        let (flight, Some((transcript, client_keys, server_keys))) = server.answer(&hello) else {
            panic!("expected the server's flight");
        };
        let Progress::Done { reply, mut records } = client.receive(&flight).unwrap() else {
            panic!("expected the handshake to finish");
        };
        // The client's Finished checks out on the server's side.
        let rs: Vec<RawRecord> = records_vec(&reply);
        assert_eq!(rs[0].kind, CHANGE_CIPHER_SPEC);
        let plain = open_with(&client_keys, &rs[1]).unwrap();
        let (kind, _, verify, _) = handshake_messages(&plain)[0];
        assert_eq!(kind, FINISHED);
        let expected = suite.prf(&master, "client finished", &suite.hash(&transcript), 12);
        assert_eq!(verify, expected.as_slice());

        // Data both ways, replay dropped.
        let sealed = records.seal(b"\x00packet");
        let r = records_vec(&sealed);
        assert_eq!(open_with(&client_keys, &r[0]).unwrap(), b"\x00packet");
        let from_server = seal_with(&server_keys, APPLICATION_DATA, 1, 5, b"\x07");
        assert_eq!(
            records.open(&from_server),
            vec![Incoming::Data(b"\x07".to_vec())]
        );
        assert!(records.open(&from_server).is_empty(), "replayed");
        let mut tampered = seal_with(&server_keys, APPLICATION_DATA, 1, 6, b"\x00abc");
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(records.open(&tampered).is_empty(), "tampered");
        // The server repeating its flight gets the client's Finished again.
        assert_eq!(records.open(&flight)[0], Incoming::Resend(reply));
    }

    fn records_vec(d: &[u8]) -> Vec<RawRecord<'_>> {
        records(d).collect()
    }

    #[test]
    fn resumption_with_both_ciphers_and_a_cookie() {
        run("AES128-GCM-SHA256", false);
        run("AES256-GCM-SHA384", true);
        assert!(Suite::from_name("DES-CBC3-SHA").is_none());
    }

    #[test]
    fn a_new_session_is_refused() {
        let suite = Suite::from_name("AES128-GCM-SHA256").unwrap();
        let mut client = Handshake::new(suite, [1; 48], vec![2; 32]).unwrap();
        let _ = client.hello();
        let mut sh = DTLS12.to_vec();
        sh.extend_from_slice(&[0; 32]);
        sh.push(32);
        sh.extend_from_slice(&[9; 32]);
        sh.extend_from_slice(&suite.id.to_be_bytes());
        sh.push(0);
        let flight = record(HANDSHAKE, 0, 0, &handshake_message(SERVER_HELLO, 0, &sh));
        assert!(client.receive(&flight).is_err());
    }

    #[test]
    fn the_replay_window() {
        let mut w = Window::default();
        for seq in [5, 3, 70] {
            assert!(w.check(seq));
            w.accept(seq);
        }
        assert!(!w.check(70));
        assert!(!w.check(5), "too old now");
        assert!(w.check(69));
    }
}
