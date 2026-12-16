//! The Pulse Connect Secure (Ivanti Connect Secure) tunnel engine.
//!
//! 1. Open TLS to the server, upgrade to IF-T and come back with the session cookie from the
//!    sign-in; the server answers with the address, DNS, routes and ESP keys.
//! 2. Create the TUN device and apply the network plan (journaled).
//! 3. When the server offers ESP (and no proxy is in the way), answer with this side's keys
//!    and probe over UDP; packets go there once the server answers, and over the TLS
//!    connection otherwise. New ESP keys from the server (a rekey) are taken in flight.
//! 4. A dropped TLS connection is opened again with the same cookie for as long as the
//!    profile says.
//! 5. On disconnect: log out on the tunnel connection, roll the network changes back.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use polytunnel_core::ipc::PulseConnect;
use polytunnel_esp::{Cipher, InboundSa, Integrity, Keys, OutboundSa};
use polytunnel_net::journal::Journal;
use polytunnel_net::system::System;
use polytunnel_net::{Prefix, TunnelConfig};
use polytunnel_pulse::config::{self, ConfigPart, EspCipher, EspHmac, EspKeys, TunnelSettings};
use polytunnel_pulse::ift::{self, Decoder, Encoder, Message, VENDOR_JUNIPER};
use polytunnel_pulse::{Client, PulseError, SignIn, Step};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use crate::common::{
    STEP_TIMEOUT, StatusCell, apply_options, bring_up, conclude, connected_status, dial_tls,
    failed, host_port, reconnect_delay, reconnect_for, reconnecting_status, resolve_route, set,
    tunnel_ended, until_stopped,
};
use crate::packets::{self, Channels, Pump};
use crate::{info, paths, warn};

/// Used when the server names none.
const DEFAULT_MTU: u16 = 1400;
const DEFAULT_ESP_PORT: u16 = 4500;
/// How often the timers are looked at.
const TICK: Duration = Duration::from_secs(5);
/// Probes sent (a second apart) before a tunnel starts on TLS alone.
const ESP_TRIES: u32 = 3;
const ESP_WAIT: Duration = Duration::from_secs(1);
/// While ESP works: a probe after this long without anything from the server...
const ESP_KEEPALIVE: Duration = Duration::from_secs(20);
/// ...and back to TLS when still nothing came after this long.
const ESP_DEAD_AFTER: Duration = Duration::from_secs(60);
/// While ESP does not work: another probe this often.
const ESP_RETRY: Duration = Duration::from_secs(30);
/// After a rekey, packets sealed with the old keys are still taken this long.
const OLD_KEYS_FOR: Duration = Duration::from_secs(60);
/// Logging out of a server that no longer answers must not hold up the disconnect.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(2);
/// ESP's next header for LZO-compressed IPv4 (which Polytunnel never asks for).
const NEXT_HEADER_LZO: u8 = 5;

/// Runs one Pulse connection until it is stopped or fails. Always cleans up.
pub async fn run(c: PulseConnect, status: StatusCell, mut stop: watch::Receiver<bool>) {
    let profile = c.profile.clone();
    let mut system = polytunnel_net::system::native();
    let mut journal = match Journal::open(paths::journal_file()) {
        Ok(j) => j,
        Err(e) => {
            warn!("cannot open the network journal: {e}");
            set(
                &status,
                failed(
                    profile,
                    "Polytunnel could not prepare the network settings. Restart the computer \
                     and try again."
                        .into(),
                ),
            );
            return;
        }
    };
    let result = connect_and_run(&c, &status, &mut stop, &mut journal, system.as_mut()).await;
    let held = tunnel_ended(&status, &result);
    if let Err(e) = journal.rollback(system.as_mut()) {
        warn!("could not undo every network change: {e}");
    }
    conclude(&status, profile, &c.server, result, held);
}

/// The interface addresses and routes from the server's settings.
pub fn tunnel_config(settings: &TunnelSettings, servers: Vec<IpAddr>) -> TunnelConfig {
    let mut addresses = Vec::new();
    if let Some(ip) = settings.address_v4 {
        addresses.push(Prefix::host(IpAddr::V4(ip)));
    }
    if let Some((ip, _)) = settings.address_v6 {
        addresses.push(Prefix::host(IpAddr::V6(ip)));
    }
    let prefixes = |list: &[(IpAddr, u8)]| -> Vec<Prefix> {
        list.iter()
            .filter_map(|&(addr, len)| Prefix::new(addr, len))
            .collect()
    };
    TunnelConfig {
        addresses,
        mtu: settings.mtu.unwrap_or(DEFAULT_MTU),
        routes: prefixes(&settings.routes),
        exclude_routes: prefixes(&settings.exclude_routes),
        dns_servers: settings.dns.clone(),
        dns_domains: settings.domains.clone(),
        servers,
    }
}

/// Why opening the tunnel did not work.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// Worth another try (the network, say).
    Retry(String),
    /// Signing in again is the only way back.
    Final(String),
}

impl Failure {
    fn message(self) -> String {
        match self {
            Failure::Retry(m) | Failure::Final(m) => m,
        }
    }
}

impl From<PulseError> for Failure {
    fn from(e: PulseError) -> Self {
        match e {
            PulseError::Network(_) | PulseError::BadResponse { .. } => {
                Failure::Retry(e.to_string())
            }
            PulseError::AuthFailed(reason) => Failure::Final(reason),
            PulseError::SessionRejected | PulseError::Unsupported(_) | PulseError::Cancelled => {
                Failure::Final(e.to_string())
            }
        }
    }
}

/// The ESP algorithms and both sides' keys.
struct EspSetup {
    cipher: EspCipher,
    hmac: EspHmac,
    /// The server's: packets to the server.
    theirs: EspKeys,
    /// This side's: packets from the server.
    ours: EspKeys,
}

/// A tunnel connection after the sign-in and the configuration.
struct Session<S> {
    stream: S,
    enc: Encoder,
    /// Anything the server sent after the configuration.
    decoder: Decoder,
    settings: TunnelSettings,
    esp: Option<EspSetup>,
}

/// Reads up to the blank line, byte by byte so nothing after it is consumed.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String, PulseError> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > ift::MAX_HEAD {
            return Err(PulseError::Network(
                "the server's answer is too long".into(),
            ));
        }
        if stream.read(&mut byte).await? == 0 {
            return Err(PulseError::Network(
                "the server closed the connection".into(),
            ));
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

async fn read_message<S: AsyncRead + Unpin>(
    stream: &mut S,
    decoder: &mut Decoder,
    buf: &mut [u8],
) -> Result<Message, PulseError> {
    loop {
        if let Some(message) = decoder.next_message()? {
            return Ok(message);
        }
        let n = timeout(STEP_TIMEOUT, stream.read(buf))
            .await
            .map_err(|_| PulseError::Network("the server did not answer".into()))??;
        if n == 0 {
            return Err(PulseError::Network(
                "the server closed the connection".into(),
            ));
        }
        decoder.feed(&buf[..n]);
    }
}

/// This side's ESP keys and "ready for ESP", as the next two messages.
fn esp_answer(enc: &mut Encoder, ours: &EspKeys, theirs: &EspKeys) -> Vec<u8> {
    let mut bytes = enc.encode(
        VENDOR_JUNIPER,
        ift::CONFIG,
        &config::esp_reply(ours, theirs),
    );
    bytes.extend(enc.encode(VENDOR_JUNIPER, ift::ESP_READY, config::ESP_READY));
    bytes
}

/// Upgrades `stream` (TLS to the server), comes back with the cookie and reads the
/// configuration; answers the ESP keys when `use_esp`.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    c: &PulseConnect,
    use_esp: bool,
) -> Result<Session<S>, PulseError> {
    let client = Client::new(c.computer.clone(), Some(c.user_agent.clone()));
    let authority = c.server.trim_start_matches("https://");
    stream
        .write_all(&ift::upgrade_request(
            authority,
            &c.path,
            &client.user_agent,
        ))
        .await?;
    let head = timeout(STEP_TIMEOUT, read_head(&mut stream))
        .await
        .map_err(|_| PulseError::Network("the server did not answer the upgrade".into()))??;
    ift::check_upgrade(&head)?;
    let mut sign_in = SignIn::resume(client, c.cookie.clone());
    stream.write_all(&sign_in.start()).await?;
    let mut decoder = Decoder::default();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let message = read_message(&mut stream, &mut decoder, &mut buf).await?;
        match sign_in.on_message(message)? {
            Step::Send(bytes) => stream.write_all(&bytes).await?,
            Step::Done(_) => break,
            Step::Ask(_) => return Err(PulseError::SessionRejected),
        }
    }
    let mut enc = sign_in.into_encoder();
    let mut settings = TunnelSettings::default();
    let mut theirs = None;
    loop {
        let message = read_message(&mut stream, &mut decoder, &mut buf).await?;
        if message.is(VENDOR_JUNIPER, ift::FATAL) {
            return Err(PulseError::AuthFailed(config::fatal_reason(&message.body)));
        }
        match settings.take(&message)? {
            ConfigPart::Settings | ConfigPart::Other => {}
            ConfigPart::Esp(keys) => theirs = Some(keys),
            ConfigPart::Done => break,
        }
    }
    let esp = match theirs {
        Some(theirs) if use_esp => match settings.esp.algorithms() {
            Ok((cipher, hmac)) => {
                let ours = EspKeys::generate(cipher, hmac)?;
                stream
                    .write_all(&esp_answer(&mut enc, &ours, &theirs))
                    .await?;
                Some(EspSetup {
                    cipher,
                    hmac,
                    theirs,
                    ours,
                })
            }
            Err(e) => {
                info!("ESP not available ({e}); using the TLS tunnel");
                None
            }
        },
        _ => None,
    };
    Ok(Session {
        stream,
        enc,
        decoder,
        settings,
        esp,
    })
}

type Tls = tokio_native_tls::TlsStream<tokio::net::TcpStream>;

/// Opens TLS, comes back with the cookie and reads the settings.
async fn open_tunnel(
    c: &PulseConnect,
    addrs: &[SocketAddr],
    use_esp: bool,
) -> Result<Session<Tls>, Failure> {
    let (host, port) = host_port(&c.server);
    let tls = dial_tls(&host, port, addrs, c.server_cert.as_ref(), &c.options)
        .await
        .map_err(Failure::Retry)?;
    let session = handshake(tls, c, use_esp).await?;
    if session.settings.address_v4.is_none() && session.settings.address_v6.is_none() {
        return Err(Failure::Final(
            "the server gave the tunnel no address".into(),
        ));
    }
    Ok(session)
}

async fn connect_and_run(
    c: &PulseConnect,
    status: &StatusCell,
    stop: &mut watch::Receiver<bool>,
    journal: &mut Journal,
    system: &mut dyn System,
) -> Result<(), String> {
    info!("connecting to {}", c.server);
    // The server (or the profile's proxy) is resolved once, before DNS points into the
    // tunnel.
    let (host, port) = host_port(&c.server);
    let addrs = resolve_route(&host, port, &c.options).await?;
    let server_ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    let use_esp = c.allow_esp && c.options.proxy.is_none();

    let session = match until_stopped(stop, open_tunnel(c, &addrs, use_esp)).await {
        Some(session) => session.map_err(Failure::message)?,
        None => return Ok(()),
    };
    let mut config = tunnel_config(&session.settings, server_ips);
    apply_options(&mut config, &c.options);
    let device = bring_up(&c.profile, &config, journal, system, status)?;
    let (pump, mut channels) =
        Pump::start(device.clone(), config.mtu).map_err(|e| e.to_string())?;
    status.set_counters(pump.counters());
    let addresses: Vec<String> = config
        .addresses
        .iter()
        .map(|a| a.addr().to_string())
        .collect();
    let ipv6 = session.settings.address_v6.is_some() && !c.options.no_ipv6;

    let result = transports(
        c,
        session,
        &addrs,
        use_esp,
        &mut channels,
        stop,
        status,
        &addresses,
        ipv6,
    )
    .await;
    drop(channels);
    pump.stop();
    result
}

#[allow(clippy::too_many_arguments)]
async fn transports(
    c: &PulseConnect,
    first: Session<Tls>,
    addrs: &[SocketAddr],
    use_esp: bool,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
    status: &StatusCell,
    addresses: &[String],
    ipv6: bool,
) -> Result<(), String> {
    let (host, _) = host_port(&c.server);
    let server_ip = addrs.first().map(SocketAddr::ip);
    let proxied = c.options.proxy.is_some();
    let connected = |transport: &str| {
        set(
            status,
            connected_status(
                status,
                &c.profile,
                &host,
                server_ip.filter(|_| !proxied).map(|ip| ip.to_string()),
                addresses.to_vec(),
                transport,
                None,
            ),
        );
    };
    let keep_trying = reconnect_for(&c.options);
    let mut lost: Option<(Instant, String)> = None;
    let mut attempt = 0u32;
    let mut next = Some(first);
    loop {
        let session = match next.take() {
            Some(session) => session,
            None => {
                let Some((since, reason)) = &lost else {
                    return Ok(());
                };
                if since.elapsed() > keep_trying {
                    return Err(format!(
                        "the tunnel was lost ({reason}) and could not be brought back"
                    ));
                }
                attempt += 1;
                set(
                    status,
                    reconnecting_status(status, &c.profile, &host, attempt),
                );
                if until_stopped(stop, tokio::time::sleep(reconnect_delay(attempt)))
                    .await
                    .is_none()
                {
                    return Ok(());
                }
                match until_stopped(stop, open_tunnel(c, addrs, use_esp)).await {
                    None => return Ok(()),
                    Some(Ok(session)) => session,
                    Some(Err(Failure::Final(e))) => return Err(e),
                    Some(Err(Failure::Retry(e))) => {
                        warn!("reconnecting did not work yet: {e}");
                        continue;
                    }
                }
            }
        };
        let esp = match (&session.esp, server_ip) {
            (Some(setup), Some(ip)) => {
                let port = session.settings.esp.port.unwrap_or(DEFAULT_ESP_PORT);
                let both = session.settings.esp.both_families;
                match until_stopped(stop, start_esp(setup, SocketAddr::new(ip, port), both)).await {
                    None => return Ok(()),
                    Some(Ok(link)) => {
                        if link.up {
                            info!("ESP is working; packets go over UDP");
                        } else {
                            info!("no answer over ESP yet; using the TLS tunnel");
                        }
                        Some(link)
                    }
                    Some(Err(e)) => {
                        info!("ESP not available ({e}); using the TLS tunnel");
                        None
                    }
                }
            }
            _ => None,
        };
        connected(if esp.as_ref().is_some_and(|l| l.up) {
            "esp"
        } else {
            "tls"
        });
        attempt = 0;
        match tunnel_loop(session, esp, channels, stop, ipv6, &connected).await {
            Outcome::Stopped => return Ok(()),
            Outcome::Ended(reason) => return Err(reason),
            Outcome::Lost(e) => {
                warn!("the tunnel dropped ({e}); bringing it back");
                lost = Some((Instant::now(), e));
            }
        }
    }
}

/// The ESP security associations: to the server with its keys, from it with this side's.
fn esp_sas(setup: &EspSetup) -> Result<(OutboundSa, InboundSa), String> {
    let integrity = match setup.hmac {
        EspHmac::Md5 => Integrity::HmacMd5_96,
        EspHmac::Sha1 => Integrity::HmacSha1_96,
        EspHmac::Sha256 => Integrity::HmacSha256_128,
    };
    let keys = |k: &EspKeys| -> Result<Keys, String> {
        let enc = k.enc_key(setup.cipher).map_err(|e| e.to_string())?;
        let auth = k
            .hmac_key(setup.cipher, setup.hmac)
            .map_err(|e| e.to_string())?;
        Keys::new(Cipher::AesCbc(enc.to_vec()), integrity, auth.to_vec()).map_err(|e| e.to_string())
    };
    Ok((
        OutboundSa::new(setup.theirs.spi, keys(&setup.theirs)?),
        InboundSa::new(setup.ours.spi, keys(&setup.ours)?, 128),
    ))
}

/// ESP over UDP to the server.
struct EspLink {
    socket: UdpSocket,
    out: OutboundSa,
    inb: InboundSa,
    /// The keys before a rekey, until when they are still taken.
    old: Option<(InboundSa, Instant)>,
    /// The probe's next header: the UDP connection's address family.
    probe_next_header: u8,
    /// Packets of the other family than the UDP connection's may go over ESP too.
    both_families: bool,
    up: bool,
    last_rx: Instant,
    last_probe: Instant,
}

impl EspLink {
    async fn open(
        setup: &EspSetup,
        server: SocketAddr,
        both_families: bool,
    ) -> Result<EspLink, String> {
        let (out, inb) = esp_sas(setup)?;
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
        socket.connect(server).await.map_err(|e| e.to_string())?;
        let now = Instant::now();
        Ok(EspLink {
            socket,
            out,
            inb,
            old: None,
            probe_next_header: if server.is_ipv4() {
                polytunnel_esp::NEXT_HEADER_IPV4
            } else {
                polytunnel_esp::NEXT_HEADER_IPV6
            },
            both_families,
            up: false,
            last_rx: now,
            last_probe: now,
        })
    }

    async fn probe(&mut self) {
        self.last_probe = Instant::now();
        if let Ok(sealed) = self.out.seal(self.probe_next_header, &config::PROBE) {
            let _ = self.socket.send(&sealed).await;
        }
    }

    /// Whether `packet` goes over ESP.
    fn carries(&self, packet: &[u8]) -> bool {
        let same_family =
            is_ipv6(packet) == (self.probe_next_header == polytunnel_esp::NEXT_HEADER_IPV6);
        self.up && (self.both_families || same_family)
    }

    /// A datagram from the server: what it carries, `Some(None)` for a probe's answer.
    fn open_datagram(&mut self, datagram: &[u8]) -> Option<Option<Vec<u8>>> {
        let opened = match self.inb.open(datagram) {
            Ok(opened) => Ok(opened),
            Err(e) => match &mut self.old {
                Some((old, until)) if Instant::now() < *until => old.open(datagram),
                _ => Err(e),
            },
        };
        let (next_header, payload) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                warn!("dropped an ESP packet: {e}");
                return None;
            }
        };
        self.last_rx = Instant::now();
        if payload.as_slice() == config::PROBE {
            return Some(None);
        }
        if next_header == NEXT_HEADER_LZO || payload.is_empty() {
            return None;
        }
        Some(Some(payload))
    }

    /// New keys from the server; the old ones are still taken for a while.
    fn rekey(&mut self, setup: &EspSetup) -> Result<(), String> {
        let (out, inb) = esp_sas(setup)?;
        self.out = out;
        let old = std::mem::replace(&mut self.inb, inb);
        self.old = Some((old, Instant::now() + OLD_KEYS_FOR));
        Ok(())
    }
}

/// Sets up ESP and probes it, [`ESP_TRIES`] times a second apart.
async fn start_esp(
    setup: &EspSetup,
    server: SocketAddr,
    both_families: bool,
) -> Result<EspLink, String> {
    let mut link = EspLink::open(setup, server, both_families).await?;
    let mut buf = vec![0u8; 4096];
    for _ in 0..ESP_TRIES {
        link.probe().await;
        let deadline = Instant::now() + ESP_WAIT;
        loop {
            let received = match tokio::time::timeout_at(deadline, link.socket.recv(&mut buf)).await
            {
                Ok(received) => received,
                Err(_) => break,
            };
            let Ok(n) = received else {
                // An ICMP error from the last probe, say; the next try may go through.
                break;
            };
            if link.open_datagram(&buf[..n]).is_some() {
                link.up = true;
                return Ok(link);
            }
        }
    }
    Ok(link)
}

fn is_ipv6(packet: &[u8]) -> bool {
    packet.first().map(|b| b >> 4) == Some(6)
}

/// How the tunnel loop ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Stopped,
    /// The connection dropped: worth bringing back.
    Lost(String),
    /// The server ended the session.
    Ended(String),
}

/// Exchanges packets over TLS (and ESP when it works) until stopped or broken.
async fn tunnel_loop<S: AsyncRead + AsyncWrite>(
    session: Session<S>,
    mut esp: Option<EspLink>,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
    ipv6: bool,
    on_transport: &(dyn Fn(&str) + Sync),
) -> Outcome {
    let Session {
        stream,
        mut enc,
        mut decoder,
        mut settings,
        esp: mut setup,
    } = session;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = vec![0u8; 32 * 1024];
    let mut udp_buf = vec![0u8; 65_536];
    let mut tick = tokio::time::interval(TICK);
    tick.tick().await;
    // Messages that came with the end of the configuration.
    let mut pending = true;
    let ended = 'tunnel: loop {
        if *stop.borrow() {
            break Outcome::Stopped;
        }
        if pending {
            pending = false;
            loop {
                let message = match decoder.next_message() {
                    Ok(Some(message)) => message,
                    Ok(None) => break,
                    Err(e) => break 'tunnel Outcome::Lost(e.to_string()),
                };
                let handled = on_message(
                    message,
                    channels,
                    &mut writer,
                    &mut enc,
                    &mut settings,
                    &mut setup,
                    &mut esp,
                )
                .await;
                if let Some(outcome) = handled {
                    break 'tunnel outcome;
                }
            }
        }
        tokio::select! {
            changed = stop.changed() => if changed.is_err() || *stop.borrow() {
                break Outcome::Stopped;
            },
            packet = channels.from_system.recv() => match packet {
                Some(packet) if !ipv6 && is_ipv6(&packet) => {}
                Some(packet) => {
                    if let Some(link) = esp.as_mut().filter(|l| l.carries(&packet)) {
                        match link.out.seal(packets::next_header(&packet), &packet) {
                            Ok(sealed) => if link.socket.send(&sealed).await.is_ok() {
                                continue;
                            },
                            Err(e) => warn!("could not seal a packet for ESP: {e}"),
                        }
                    }
                    if let Err(e) = writer.write_all(&enc.packet(&packet)).await {
                        break Outcome::Lost(e.to_string());
                    }
                }
                None => break Outcome::Lost(packets::INTERFACE_STOPPED.into()),
            },
            read = reader.read(&mut buf) => match read {
                Ok(0) => break Outcome::Lost("the server closed the tunnel".into()),
                Ok(n) => {
                    decoder.feed(&buf[..n]);
                    pending = true;
                }
                Err(e) => break Outcome::Lost(e.to_string()),
            },
            received = async {
                match &esp {
                    Some(link) => link.socket.recv(&mut udp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(link) = esp.as_mut() else { continue };
                let Ok(n) = received else {
                    // ICMP errors from probes nobody answered, say.
                    if link.up {
                        warn!("ESP stopped working; using the TLS tunnel");
                        link.up = false;
                        on_transport("tls");
                    }
                    continue;
                };
                match link.open_datagram(&udp_buf[..n]) {
                    None => {}
                    Some(payload) => {
                        if !link.up {
                            info!("ESP is working; packets go over UDP");
                            link.up = true;
                            on_transport("esp");
                        }
                        if let Some(packet) = payload
                            && channels.to_system.send(packet).await.is_err()
                        {
                            break Outcome::Lost(packets::INTERFACE_STOPPED.into());
                        }
                    }
                }
            },
            _ = tick.tick() => {
                let Some(link) = esp.as_mut() else { continue };
                let now = Instant::now();
                if link.old.as_ref().is_some_and(|(_, until)| now >= *until) {
                    link.old = None;
                }
                if link.up {
                    if now - link.last_rx > ESP_DEAD_AFTER {
                        warn!("ESP stopped answering; using the TLS tunnel");
                        link.up = false;
                        on_transport("tls");
                    } else if now - link.last_rx > ESP_KEEPALIVE
                        && now - link.last_probe > ESP_KEEPALIVE
                    {
                        link.probe().await;
                    }
                } else if now - link.last_probe > ESP_RETRY {
                    link.probe().await;
                }
            },
        }
    };
    // Leaving on purpose: log out (best effort).
    if ended == Outcome::Stopped {
        let logout = enc.encode(VENDOR_JUNIPER, ift::LOGOUT, &[]);
        let _ = timeout(LOGOUT_TIMEOUT, writer.write_all(&logout)).await;
        let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
    }
    ended
}

/// One message from the server during the tunnel. `Some` ends the tunnel.
async fn on_message<W: AsyncWrite + Unpin>(
    message: Message,
    channels: &mut Channels,
    writer: &mut W,
    enc: &mut Encoder,
    settings: &mut TunnelSettings,
    setup: &mut Option<EspSetup>,
    esp: &mut Option<EspLink>,
) -> Option<Outcome> {
    if message.is(VENDOR_JUNIPER, ift::PACKET) {
        if channels.to_system.send(message.body).await.is_err() {
            return Some(Outcome::Lost(packets::INTERFACE_STOPPED.into()));
        }
        return None;
    }
    if message.is(VENDOR_JUNIPER, ift::FATAL) {
        return Some(Outcome::Ended(config::fatal_reason(&message.body)));
    }
    if message.is(VENDOR_JUNIPER, ift::LICENCE) {
        // The server may now take ESP that it did not before.
        if let Some(link) = esp.as_mut().filter(|l| !l.up) {
            link.probe().await;
        }
        return None;
    }
    match settings.take(&message) {
        Ok(ConfigPart::Esp(theirs)) => {
            // A rekey: answered only when ESP is in use.
            let current = setup.as_ref()?;
            let (cipher, hmac) = (current.cipher, current.hmac);
            let ours = match EspKeys::generate(cipher, hmac) {
                Ok(ours) => ours,
                Err(e) => return Some(Outcome::Lost(e.to_string())),
            };
            if let Err(e) = writer.write_all(&esp_answer(enc, &ours, &theirs)).await {
                return Some(Outcome::Lost(e.to_string()));
            }
            let next = EspSetup {
                cipher,
                hmac,
                theirs,
                ours,
            };
            if let Some(link) = esp.as_mut() {
                match link.rekey(&next) {
                    Ok(()) => info!("new ESP keys from the server"),
                    Err(e) => {
                        warn!("the server's new ESP keys do not work ({e}); using the TLS tunnel");
                        *esp = None;
                    }
                }
            }
            *setup = Some(next);
        }
        Ok(ConfigPart::Settings | ConfigPart::Done | ConfigPart::Other) => {}
        Err(e) => warn!("ignored a message from the server: {e}"),
    }
    None
}

#[cfg(test)]
mod tests {
    use polytunnel_core::Secret;
    use polytunnel_core::ipc::TunnelOptions;
    use polytunnel_pulse::fake::{self, FakeServer, Script, Seen};
    use tokio::io::DuplexStream;
    use tokio::sync::mpsc;

    use super::*;

    fn secret() -> String {
        ["not", "real"].join("-")
    }

    fn request(cookie: &str) -> PulseConnect {
        PulseConnect {
            profile: "office".into(),
            server: "https://vpn.example.com".into(),
            path: "/".into(),
            cookie: Secret::new(cookie),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "Pulse-Secure/0 (test)".into(),
            allow_esp: true,
            options: TunnelOptions::default(),
        }
    }

    type Inject = Box<dyn FnOnce(&mut FakeServer) -> Vec<u8> + Send>;

    /// The fake server on the other end of a pipe. Returns what it saw when the pipe closes.
    fn serve(
        script: Script,
        mut pipe: DuplexStream,
    ) -> (mpsc::UnboundedSender<Inject>, tokio::task::JoinHandle<Seen>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<Inject>();
        let task = tokio::spawn(async move {
            let mut server = FakeServer::new(script);
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                tokio::select! {
                    read = pipe.read(&mut buf) => match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let answer = server.feed(&buf[..n]);
                            if pipe.write_all(&answer).await.is_err() {
                                break;
                            }
                        }
                    },
                    Some(inject) = rx.recv() => {
                        let bytes = inject(&mut server);
                        if pipe.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                }
            }
            server.seen
        });
        (tx, task)
    }

    fn channels() -> (Channels, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (to_engine, from_system) = mpsc::channel(8);
        let (to_system, system_rx) = mpsc::channel(8);
        (
            Channels {
                from_system,
                to_system,
            },
            to_engine,
            system_rx,
        )
    }

    fn esp_script(cookie: &str) -> Script {
        let mut script = Script::new("a.user", &secret(), cookie);
        let keys = EspKeys::generate(EspCipher::Aes128Cbc, EspHmac::Sha256).unwrap();
        script.esp = Some((EspCipher::Aes128Cbc, EspHmac::Sha256, keys));
        script
    }

    #[tokio::test]
    async fn the_cookie_brings_the_settings_and_esp_keys() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (_inject, server) = serve(esp_script("FAKE-dsid-0200"), theirs);
        let session = handshake(ours, &request("FAKE-dsid-0200"), true)
            .await
            .unwrap();
        assert_eq!(session.settings.address_v4, Some(fake::ADDRESS));
        assert_eq!(session.settings.mtu, Some(1400));
        let setup = session.esp.as_ref().expect("ESP set up");
        assert_eq!(
            (setup.cipher, setup.hmac),
            (EspCipher::Aes128Cbc, EspHmac::Sha256)
        );
        let ours_spi = setup.ours.spi;
        let config = tunnel_config(&session.settings, vec!["192.0.2.1".parse().unwrap()]);
        assert_eq!(config.mtu, 1400);
        assert_eq!(
            config.routes,
            vec![Prefix::new("10.0.0.0".parse().unwrap(), 8).unwrap()]
        );
        assert_eq!(config.addresses.len(), 2);
        assert_eq!(config.dns_domains, ["corp.example.com"]);
        drop(session);
        let seen = server.await.unwrap();
        assert_eq!(seen.cookie.as_deref(), Some("FAKE-dsid-0200"));
        assert_eq!(seen.user_agent.as_deref(), Some("Pulse-Secure/0 (test)"));
        assert!(seen.signed_in && seen.esp_ready);
        assert_eq!(seen.client_esp.map(|k| k.spi), Some(ours_spi));
        assert!(seen.username.is_none(), "no questions on the way back");
    }

    #[tokio::test]
    async fn without_esp_no_keys_go_back() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (_inject, server) = serve(esp_script("FAKE-dsid-0201"), theirs);
        let session = handshake(ours, &request("FAKE-dsid-0201"), false)
            .await
            .unwrap();
        assert!(session.esp.is_none());
        drop(session);
        let seen = server.await.unwrap();
        assert!(seen.client_esp.is_none() && !seen.esp_ready);
    }

    #[tokio::test]
    async fn a_stale_cookie_is_final() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (_inject, _server) = serve(esp_script("FAKE-dsid-0202"), theirs);
        let e = handshake(ours, &request("FAKE-dsid-0999"), true)
            .await
            .err()
            .unwrap();
        assert_eq!(e, PulseError::SessionRejected);
        assert!(matches!(Failure::from(e), Failure::Final(_)));
        assert!(matches!(
            Failure::from(PulseError::Network("x".into())),
            Failure::Retry(_)
        ));
    }

    #[tokio::test]
    async fn packets_a_rekey_logout_and_the_servers_end() {
        // Packets over TLS both ways, then a stop: the server sees the logout.
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (inject, server) = serve(esp_script("FAKE-dsid-0203"), theirs);
        let session = handshake(ours, &request("FAKE-dsid-0203"), true)
            .await
            .unwrap();
        let first_spi = session.esp.as_ref().expect("ESP set up").ours.spi;
        let (mut ch, to_engine, mut system_rx) = channels();
        let (stop_tx, mut stop) = watch::channel(false);
        let transports = std::sync::Mutex::new(Vec::new());
        let note = |t: &str| transports.lock().unwrap().push(t.to_string());
        let packet = vec![0x45, 0, 0, 20, 9, 9, 9, 9];
        to_engine.send(packet.clone()).await.unwrap();
        let rekeyed = EspKeys::generate(EspCipher::Aes128Cbc, EspHmac::Sha256).unwrap();
        let stopper = async {
            // The fake server echoes the packet back.
            assert_eq!(system_rx.recv().await.unwrap(), packet);
            inject
                .send(Box::new(move |s: &mut FakeServer| s.rekey(&rekeyed)))
                .unwrap();
            let from_server = vec![0x45, 0, 0, 20, 7, 7, 7, 7];
            let sent = from_server.clone();
            inject
                .send(Box::new(move |s: &mut FakeServer| s.packet(&sent)))
                .unwrap();
            assert_eq!(system_rx.recv().await.unwrap(), from_server);
            stop_tx.send(true).unwrap();
        };
        let (ended, ()) = tokio::join!(
            tunnel_loop(session, None, &mut ch, &mut stop, false, &note),
            stopper
        );
        assert_eq!(ended, Outcome::Stopped);
        let seen = server.await.unwrap();
        assert!(seen.logged_out);
        assert_eq!(seen.packets, vec![packet]);
        // The rekey was answered with fresh keys.
        let answered = seen.client_esp.expect("keys answered");
        assert_ne!(answered.spi, first_spi);
        assert!(transports.lock().unwrap().is_empty());

        // The server ends the session: no logout, and no coming back.
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (inject, server) = serve(Script::new("a.user", &secret(), "FAKE-dsid-0204"), theirs);
        let session = handshake(ours, &request("FAKE-dsid-0204"), true)
            .await
            .unwrap();
        inject
            .send(Box::new(|s: &mut FakeServer| {
                s.end_session(8, "Idle timeout")
            }))
            .unwrap();
        let (_stop_tx, mut stop) = watch::channel(false);
        let ended = tunnel_loop(session, None, &mut ch, &mut stop, false, &note).await;
        assert_eq!(
            ended,
            Outcome::Ended("the session was idle for too long (Idle timeout)".into())
        );
        drop(inject);
        assert!(!server.await.unwrap().logged_out);
    }

    /// A fake server's ESP side on loopback: answers probes, echoes packets.
    #[tokio::test]
    async fn esp_probe_and_packets_against_a_fake_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let theirs = EspKeys::generate(EspCipher::Aes256Cbc, EspHmac::Md5).unwrap();
        let ours = EspKeys::generate(EspCipher::Aes256Cbc, EspHmac::Md5).unwrap();
        let setup = EspSetup {
            cipher: EspCipher::Aes256Cbc,
            hmac: EspHmac::Md5,
            theirs: theirs.clone(),
            ours: ours.clone(),
        };
        // The server's side: the same keys, the other way round.
        let mirrored = EspSetup {
            cipher: EspCipher::Aes256Cbc,
            hmac: EspHmac::Md5,
            theirs: ours,
            ours: theirs,
        };
        let (mut server_out, mut server_in) = esp_sas(&mirrored).unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = server.recv_from(&mut buf).await else {
                    return;
                };
                let Ok((next_header, payload)) = server_in.open(&buf[..n]) else {
                    continue;
                };
                let sealed = server_out.seal(next_header, &payload).unwrap();
                server.send_to(&sealed, from).await.unwrap();
            }
        });
        let link = start_esp(&setup, addr, false).await.unwrap();
        assert!(link.up, "the probe was answered");
        assert!(
            link.carries(&[0x45]) && !link.carries(&[0x60]),
            "IPv6 goes over TLS"
        );

        let (pipe, _other_end) = tokio::io::duplex(1024);
        let session = Session {
            stream: pipe,
            enc: Encoder::default(),
            decoder: Decoder::default(),
            settings: TunnelSettings::default(),
            esp: None,
        };
        let (mut ch, to_engine, mut system_rx) = channels();
        let (stop_tx, mut stop) = watch::channel(false);
        let packet = vec![
            0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 10, 20, 30, 40, 198, 51, 100, 9, 1, 2, 3, 4,
        ];
        to_engine.send(packet.clone()).await.unwrap();
        let note = |_: &str| {};
        let stopper = async {
            assert_eq!(
                system_rx.recv().await.unwrap(),
                packet,
                "echoed back over ESP"
            );
            stop_tx.send(true).unwrap();
        };
        let (ended, ()) = tokio::join!(
            tunnel_loop(session, Some(link), &mut ch, &mut stop, false, &note),
            stopper
        );
        assert_eq!(ended, Outcome::Stopped);
    }

    #[tokio::test(start_paused = true)]
    async fn esp_that_nobody_answers_leaves_tls() {
        // A UDP socket that never answers.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = || EspKeys::generate(EspCipher::Aes128Cbc, EspHmac::Sha1).unwrap();
        let setup = EspSetup {
            cipher: EspCipher::Aes128Cbc,
            hmac: EspHmac::Sha1,
            theirs: keys(),
            ours: keys(),
        };
        let link = start_esp(&setup, silent.local_addr().unwrap(), true)
            .await
            .unwrap();
        assert!(!link.up && !link.carries(&[0x45]));
    }
}
