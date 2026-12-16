//! The Juniper Network Connect tunnel engine.
//!
//! 1. Open TLS and start the tunnel with the session's cookies (oNCP), then read the
//!    server's settings (address, DNS, routes, ESP keys) and answer with the MTU and, for
//!    ESP, this side's own keys.
//! 2. Create the TUN device and apply the network plan (journaled).
//! 3. Packets go over TLS. When the server offers ESP (and no proxy is in the way), probes go
//!    over UDP; once one is answered the server is told to send over ESP too. When ESP stops
//!    answering, packets go back over TLS (the connection stays open) and ESP is tried again
//!    later. New keys from the server are taken at any time.
//! 4. A dropped TLS connection is opened again with the same session for as long as the
//!    profile says; the server ending the session ends the connection.
//! 5. On disconnect: log out, roll the network changes back.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use polytunnel_core::http::Transport;
use polytunnel_core::ipc::JuniperConnect;
use polytunnel_esp::{Cipher, InboundSa, Integrity, Keys, OutboundSa};
use polytunnel_juniper::config::{self, EspHmac, EspOffer, TunnelSettings};
use polytunnel_juniper::oncp::{self, ClientKeys, Decoder, Event};
use polytunnel_juniper::{JuniperError, login};
use polytunnel_net::journal::Journal;
use polytunnel_net::system::System;
use polytunnel_net::{Prefix, TunnelConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::common::{
    Ended, STEP_TIMEOUT, StatusCell, apply_options, blocking, bring_up, conclude, connected_status,
    dial_tls, failed, host_port, reach, reconnect_delay, reconnect_for, reconnecting_status,
    resolve_route, set, tunnel_ended, until_stopped,
};
use crate::packets::{self, Channels, Pump};
use crate::{info, paths, warn};

type Tls = tokio_native_tls::TlsStream<TcpStream>;

/// Used when neither the server nor the profile names one.
const DEFAULT_MTU: u16 = 1400;
/// The longest tunnel answer read.
const MAX_HEAD: usize = 16 * 1024;
/// How often the ESP timers are looked at.
const TICK: Duration = Duration::from_secs(1);
/// ESP probes: one a second, this many, then a pause before the next round.
const PROBES: u32 = 5;
const PROBE_PAUSE: Duration = Duration::from_secs(60);
/// While ESP is quiet: a probe this often.
const QUIET_PROBE: Duration = Duration::from_secs(5);
/// Seconds without ESP traffic before probing it, when the server names none; twice this and
/// packets go back over TLS.
const DEFAULT_ESP_DPD: Duration = Duration::from_secs(60);
/// Packets sealed with the keys before a rekey are still taken this long.
const OLD_KEYS_FOR: Duration = Duration::from_secs(30);
/// ESP's replay window, in packets.
const REPLAY_WINDOW: usize = 64;
/// Logging out of a server that no longer answers must not hold up the disconnect.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);
/// The server ended the session (it will not take the cookies again).
const SERVER_ENDED: &str = "the server ended the session";

/// Runs one Juniper connection until it is stopped or fails. Always cleans up.
pub async fn run(c: JuniperConnect, status: StatusCell, mut stop: watch::Receiver<bool>) {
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

/// The interface address and routes from the server's settings.
pub fn tunnel_config(settings: &TunnelSettings, servers: Vec<IpAddr>) -> TunnelConfig {
    let prefixes = |list: &[(std::net::Ipv4Addr, std::net::Ipv4Addr)]| -> Vec<Prefix> {
        list.iter()
            .filter_map(|(net, mask)| Prefix::from_netmask(*net, *mask))
            .collect()
    };
    TunnelConfig {
        addresses: settings
            .address
            .map(|ip| Prefix::host(IpAddr::V4(ip)))
            .into_iter()
            .collect(),
        mtu: settings.mtu.unwrap_or(DEFAULT_MTU),
        routes: prefixes(&settings.routes),
        // "Everything outside" would leave nothing for the tunnel: not a real exclusion.
        exclude_routes: prefixes(&settings.exclude_routes)
            .into_iter()
            .filter(|p| !p.is_default())
            .collect(),
        dns_servers: settings.dns.iter().copied().map(IpAddr::V4).collect(),
        dns_domains: settings.domains.clone(),
        servers,
    }
}

/// An open tunnel, before packets flow.
struct Opened<S> {
    stream: S,
    /// Holds what the server sent after its settings.
    decoder: Decoder,
    settings: TunnelSettings,
    /// This side's ESP keys, sent with the answer (`None`: no ESP this time).
    keys: Option<ClientKeys>,
}

fn describe(e: JuniperError) -> String {
    e.to_string()
}

/// Reads up to the blank line, byte by byte so nothing after it is consumed.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String, String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > MAX_HEAD {
            return Err("the server's answer is too long".into());
        }
        let n = stream.read(&mut byte).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the server closed the connection".into());
        }
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Reads the status byte and the server's settings (KMP 301).
async fn read_settings<S: AsyncRead + Unpin>(
    stream: &mut S,
    decoder: &mut Decoder,
) -> Result<TunnelSettings, String> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        while let Some(event) = decoder.next_event().map_err(describe)? {
            match event {
                Event::Status(code) => oncp::check_status(code).map_err(describe)?,
                Event::Message {
                    kind: oncp::KMP_CONFIG,
                    payload,
                } => return config::parse(&payload).map_err(describe),
                // A stray packet before the settings: nothing to deliver it to yet.
                Event::Message { kind, .. } => {
                    if kind != oncp::KMP_DATA {
                        info!("ignoring message {kind} before the tunnel's settings");
                    }
                }
                Event::Ended(code) => {
                    return Err(describe(JuniperError::SessionGone(
                        oncp::end_reason(code).into(),
                    )));
                }
            }
        }
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the server closed the connection before sending the settings".into());
        }
        decoder.feed(&buf[..n]);
    }
}

/// Starts the tunnel on an open TLS connection: the request, the hostname, the server's
/// settings, and the answer with the MTU and (when `esp` and the server offers it) this
/// side's ESP keys.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    c: &JuniperConnect,
    esp: bool,
) -> Result<Opened<S>, String> {
    let authority = c.server.trim_start_matches("https://");
    stream
        .write_all(&oncp::tunnel_request(authority, &c.cookies, &c.user_agent))
        .await
        .map_err(|e| e.to_string())?;
    let head = timeout(STEP_TIMEOUT, read_head(&mut stream))
        .await
        .map_err(|_| "the server did not answer the tunnel request".to_string())??;
    oncp::check_tunnel_response(&head).map_err(describe)?;
    stream
        .write_all(&oncp::hostname_record(&c.computer))
        .await
        .map_err(|e| e.to_string())?;
    let mut decoder = Decoder::new();
    let settings = timeout(STEP_TIMEOUT, read_settings(&mut stream, &mut decoder))
        .await
        .map_err(|_| "the server did not send the tunnel's settings".to_string())??;
    let keys = if esp {
        match settings.esp.unusable() {
            Some(why) => {
                info!("ESP not available ({why}); using the TLS tunnel");
                None
            }
            None => Some(ClientKeys::generate().map_err(describe)?),
        }
    } else {
        None
    };
    let mtu = c.options.mtu.or(settings.mtu).unwrap_or(DEFAULT_MTU);
    stream
        .write_all(&oncp::client_config(mtu, keys.as_ref()))
        .await
        .map_err(|e| e.to_string())?;
    Ok(Opened {
        stream,
        decoder,
        settings,
        keys,
    })
}

async fn open_tunnel(
    c: &JuniperConnect,
    addrs: &[SocketAddr],
    esp: bool,
) -> Result<Opened<Tls>, String> {
    let (host, port) = host_port(&c.server);
    let tls = dial_tls(&host, port, addrs, c.server_cert.as_ref(), &c.options).await?;
    handshake(tls, c, esp).await
}

async fn connect_and_run(
    c: &JuniperConnect,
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
    // ESP only over IPv4, never through a proxy (which only carries TCP).
    let esp_to = match addrs.first().map(SocketAddr::ip) {
        Some(IpAddr::V4(ip)) if c.allow_esp && c.options.proxy.is_none() => Some(IpAddr::V4(ip)),
        _ => None,
    };

    let opened = match until_stopped(stop, open_tunnel(c, &addrs, esp_to.is_some())).await {
        Some(opened) => opened?,
        None => return Ok(()),
    };
    if opened.settings.address.is_none() {
        return Err("the server gave the tunnel no address".into());
    }
    let mut config = tunnel_config(&opened.settings, server_ips);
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

    let result = transports(
        c,
        opened,
        &addrs,
        esp_to,
        &mut channels,
        stop,
        status,
        &addresses,
    )
    .await;
    drop(channels);
    pump.stop();

    let pinned = reach(c.server_cert, &c.options, &host, &addrs);
    let request = login::logout_request(&c.server, &c.cookies, &c.user_agent);
    let logout = blocking(move || {
        crate::trace::transport_reach(&pinned)
            .send(&request)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    if timeout(LOGOUT_TIMEOUT, logout).await.is_err() {
        info!("the server did not answer the logout; disconnecting anyway");
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn transports(
    c: &JuniperConnect,
    first: Opened<Tls>,
    addrs: &[SocketAddr],
    esp_to: Option<IpAddr>,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
    status: &StatusCell,
    addresses: &[String],
) -> Result<(), String> {
    let (host, _) = host_port(&c.server);
    let server_ip = addrs.first().map(SocketAddr::ip);
    let proxied = c.options.proxy.is_some();
    let address = first.settings.address;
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
        let opened = match next.take() {
            Some(opened) => opened,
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
                match until_stopped(stop, open_tunnel(c, addrs, esp_to.is_some())).await {
                    None => return Ok(()),
                    Some(Ok(opened)) => opened,
                    // The session itself is gone: signing in again is the only way back.
                    Some(Err(e)) if e.contains("no longer accepts this session") => return Err(e),
                    Some(Err(e)) => {
                        warn!("reconnecting did not work yet: {e}");
                        continue;
                    }
                }
            }
        };
        // The server may leave the address out when the tunnel comes back.
        if opened.settings.address.is_some() && opened.settings.address != address {
            return Err(
                "the server gave the tunnel a different address; connect again".to_string(),
            );
        }
        let esp = match (esp_to, &opened.keys) {
            (Some(ip), Some(keys)) => match start_esp(&opened.settings.esp, keys, ip).await {
                Ok(esp) => Some(esp),
                Err(e) => {
                    info!("ESP not available ({e}); using the TLS tunnel");
                    None
                }
            },
            _ => None,
        };
        connected("tls");
        attempt = 0;
        let Opened {
            stream, decoder, ..
        } = opened;
        match tunnel_loop(stream, decoder, esp, channels, stop, &connected).await {
            Ended::Stopped => return Ok(()),
            Ended::Lost(e) if e.starts_with(SERVER_ENDED) => return Err(e),
            Ended::Lost(e) => {
                warn!("the tunnel dropped ({e}); bringing it back");
                lost = Some((Instant::now(), e));
            }
        }
    }
}

/// The two SAs: what this side sends (the server's SPI and keys) and what it takes (its
/// own).
fn security_associations(
    offer: &EspOffer,
    ours: &ClientKeys,
) -> Result<(OutboundSa, InboundSa), String> {
    let cipher = offer.cipher().ok_or("no ESP cipher")?;
    let hmac = offer.hmac().ok_or("no ESP integrity check")?;
    let (enc, auth) = (cipher.key_len(), hmac.key_len());
    let integrity = match hmac {
        EspHmac::Md5 => Integrity::HmacMd5_96,
        EspHmac::Sha1 => Integrity::HmacSha1_96,
    };
    let keys = |block: &[u8; 64]| {
        Keys::new(
            Cipher::AesCbc(block[..enc].to_vec()),
            integrity,
            block[enc..enc + auth].to_vec(),
        )
        .map_err(|e| e.to_string())
    };
    let spi = offer.spi.ok_or("no ESP SPI")?;
    let server_keys = offer.keys.as_ref().ok_or("no ESP keys")?;
    Ok((
        OutboundSa::new(u32::from_be_bytes(spi), keys(server_keys)?),
        InboundSa::new(
            u32::from_be_bytes(ours.spi),
            keys(&ours.block)?,
            REPLAY_WINDOW,
        ),
    ))
}

/// ESP while it is set up.
struct Esp {
    socket: UdpSocket,
    offer: EspOffer,
    out: OutboundSa,
    inb: InboundSa,
    /// The keys before the last rekey, for packets still on the way, until then.
    old: Option<(InboundSa, tokio::time::Instant)>,
    /// The server was told to send over ESP.
    up: bool,
    last_rx: tokio::time::Instant,
    probes: u32,
    next_probe: tokio::time::Instant,
    /// Quiet this long and ESP is probed; twice this and it is given up.
    dpd: Duration,
    /// Receiving failed (an ICMP error): not listening until then.
    paused_until: Option<tokio::time::Instant>,
}

async fn start_esp(offer: &EspOffer, ours: &ClientKeys, server: IpAddr) -> Result<Esp, String> {
    let (out, inb) = security_associations(offer, ours)?;
    let port = offer.port.ok_or("no ESP port")?;
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| e.to_string())?;
    socket
        .connect((server, port))
        .await
        .map_err(|e| e.to_string())?;
    let now = tokio::time::Instant::now();
    Ok(Esp {
        socket,
        offer: offer.clone(),
        out,
        inb,
        old: None,
        up: false,
        last_rx: now,
        probes: 0,
        next_probe: now,
        dpd: offer
            .fallback_secs
            .filter(|s| *s > 0)
            .map_or(DEFAULT_ESP_DPD, |s| {
                Duration::from_secs(u64::from(s).clamp(5, 3600))
            }),
        paused_until: None,
    })
}

impl Esp {
    /// The probe: one zero byte as an IPv4 payload. The server answers with the same.
    async fn probe(&mut self) {
        if let Ok(sealed) = self.out.seal(polytunnel_esp::NEXT_HEADER_IPV4, &[0]) {
            let _ = self.socket.send(&sealed).await;
        }
    }

    /// Opens a packet with the current keys, else the ones before the last rekey.
    fn open(&mut self, packet: &[u8]) -> Result<(u8, Vec<u8>), polytunnel_esp::EspError> {
        match self.inb.open(packet) {
            Err(polytunnel_esp::EspError::WrongSpi(spi)) => match &mut self.old {
                Some((old, _)) if old.spi() == spi => old.open(packet),
                _ => Err(polytunnel_esp::EspError::WrongSpi(spi)),
            },
            other => other,
        }
    }

    /// New keys from the server: sends with them from now on, and answers with new keys of
    /// this side's own (returned, to send over TLS).
    fn rekey(&mut self, newer: EspOffer) -> Result<Vec<u8>, String> {
        let mut offer = self.offer.clone();
        offer.update(newer);
        let ours = ClientKeys::generate().map_err(describe)?;
        let (out, inb) = security_associations(&offer, &ours)?;
        let old = std::mem::replace(&mut self.inb, inb);
        self.old = Some((old, tokio::time::Instant::now() + OLD_KEYS_FOR));
        self.out = out;
        self.offer = offer;
        Ok(oncp::keys_record(&ours))
    }
}

fn is_ipv6(packet: &[u8]) -> bool {
    packet.first().map(|b| b >> 4) == Some(6)
}

/// Exchanges packets over TLS (and ESP when it is up) until stopped or broken.
async fn tunnel_loop<S: AsyncRead + AsyncWrite>(
    stream: S,
    mut decoder: Decoder,
    mut esp: Option<Esp>,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
    transport: &(dyn Fn(&str) + Sync),
) -> Ended {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = vec![0u8; 32 * 1024];
    let mut udp_buf = vec![0u8; 65_536];
    let mut tick = tokio::time::interval(TICK);
    tick.tick().await;
    // Whatever arrived together with the settings.
    let mut pending: Option<Vec<u8>> = Some(Vec::new());
    let ended = loop {
        if *stop.borrow() {
            break Ended::Stopped;
        }
        if let Some(bytes) = pending.take() {
            decoder.feed(&bytes);
            if let Some(ended) = take_events(&mut decoder, &mut esp, &mut writer, channels).await {
                break ended;
            }
        }
        let listening = esp.as_ref().is_some_and(|e| {
            e.paused_until
                .is_none_or(|until| tokio::time::Instant::now() >= until)
        });
        tokio::select! {
            changed = stop.changed() => if changed.is_err() || *stop.borrow() {
                break Ended::Stopped;
            },
            packet = channels.from_system.recv() => match packet {
                // The tunnel has no IPv6 address.
                Some(packet) if is_ipv6(&packet) => {}
                Some(packet) => {
                    if let Some(e) = esp.as_mut().filter(|e| e.up)
                        && let Ok(sealed) = e.out.seal(polytunnel_esp::NEXT_HEADER_IPV4, &packet)
                        && e.socket.send(&sealed).await.is_ok()
                    {
                        continue;
                    }
                    if let Err(e) = writer.write_all(&oncp::data_record(&packet)).await {
                        break Ended::Lost(e.to_string());
                    }
                }
                None => break Ended::Lost(packets::INTERFACE_STOPPED.into()),
            },
            read = reader.read(&mut buf) => match read {
                Ok(0) => break Ended::Lost("the server closed the tunnel".into()),
                Ok(n) => pending = Some(buf[..n].to_vec()),
                Err(e) => break Ended::Lost(e.to_string()),
            },
            received = async {
                match &esp {
                    Some(e) if listening => e.socket.recv(&mut udp_buf).await,
                    _ => std::future::pending().await,
                }
            } => {
                let Some(e) = esp.as_mut() else { continue };
                let n = match received {
                    Ok(n) => n,
                    Err(err) => {
                        // Typically "port unreachable": nothing listens there (now).
                        info!("ESP: {err}");
                        e.paused_until = Some(tokio::time::Instant::now() + PROBE_PAUSE);
                        continue;
                    }
                };
                let (next_header, inner) = match e.open(&udp_buf[..n]) {
                    Ok(opened) => opened,
                    Err(err) => {
                        warn!("dropped an ESP packet: {err}");
                        continue;
                    }
                };
                e.last_rx = tokio::time::Instant::now();
                if !e.up {
                    // The path works both ways: tell the server to use it.
                    if let Err(err) = writer.write_all(&oncp::esp_switch(true)).await {
                        break Ended::Lost(err.to_string());
                    }
                    e.up = true;
                    e.probes = 0;
                    info!("ESP is working; packets go over UDP");
                    transport("esp");
                }
                if inner == [0] {
                    continue; // a probe or its answer
                }
                if next_header != polytunnel_esp::NEXT_HEADER_IPV4 {
                    warn!("dropped an ESP packet of type {next_header}");
                    continue;
                }
                if channels.to_system.send(inner).await.is_err() {
                    break Ended::Lost(packets::INTERFACE_STOPPED.into());
                }
            },
            _ = tick.tick() => {
                let Some(e) = esp.as_mut() else { continue };
                let now = tokio::time::Instant::now();
                if e.old.as_ref().is_some_and(|(_, until)| now >= *until) {
                    e.old = None;
                }
                if e.up {
                    let quiet = now - e.last_rx;
                    if quiet > e.dpd * 2 {
                        warn!("ESP stopped answering; packets go over TLS");
                        if let Err(err) = writer.write_all(&oncp::esp_switch(false)).await {
                            break Ended::Lost(err.to_string());
                        }
                        e.up = false;
                        e.probes = 0;
                        e.next_probe = now + PROBE_PAUSE;
                        transport("tls");
                    } else if quiet > e.dpd && now >= e.next_probe {
                        e.probe().await;
                        e.next_probe = now + QUIET_PROBE;
                    }
                } else if now >= e.next_probe {
                    e.probe().await;
                    e.probes += 1;
                    if e.probes >= PROBES {
                        e.probes = 0;
                        e.next_probe = now + PROBE_PAUSE;
                    } else {
                        e.next_probe = now + TICK;
                    }
                }
            },
        }
    };
    if matches!(ended, Ended::Stopped) {
        let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
    }
    ended
}

/// Handles every whole message the decoder holds: packets to the system, new ESP keys.
/// `Some` when the tunnel ends.
async fn take_events<W: AsyncWrite + Unpin>(
    decoder: &mut Decoder,
    esp: &mut Option<Esp>,
    writer: &mut W,
    channels: &mut Channels,
) -> Option<Ended> {
    loop {
        let event = match decoder.next_event() {
            Ok(Some(event)) => event,
            Ok(None) => return None,
            Err(e) => return Some(Ended::Lost(e.to_string())),
        };
        match event {
            Event::Message {
                kind: oncp::KMP_DATA,
                payload,
            } => {
                let (packets, error) = oncp::split_packets(&payload);
                for packet in packets {
                    if channels.to_system.send(packet).await.is_err() {
                        return Some(Ended::Lost(packets::INTERFACE_STOPPED.into()));
                    }
                }
                if let Some(e) = error {
                    warn!("dropped part of a data message: {e}");
                }
            }
            Event::Message {
                kind: oncp::KMP_ESP_KEYS,
                payload,
            } => {
                let Some(e) = esp.as_mut() else {
                    info!("the server sent new ESP keys, but ESP is not in use");
                    continue;
                };
                let answer = config::parse(&payload)
                    .map_err(describe)
                    .and_then(|newer| e.rekey(newer.esp));
                match answer {
                    Ok(record) => {
                        if let Err(err) = writer.write_all(&record).await {
                            return Some(Ended::Lost(err.to_string()));
                        }
                        info!("took new ESP keys from the server");
                    }
                    Err(err) => {
                        warn!("could not take the server's new ESP keys ({err}); using TLS");
                        if e.up {
                            let _ = writer.write_all(&oncp::esp_switch(false)).await;
                        }
                        *esp = None;
                    }
                }
            }
            Event::Message { kind, .. } => info!("ignoring message {kind} from the server"),
            Event::Status(_) => {}
            Event::Ended(code) => {
                return Some(Ended::Lost(format!(
                    "{SERVER_ENDED} ({})",
                    oncp::end_reason(code)
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use polytunnel_core::Secret;
    use polytunnel_core::ipc::TunnelOptions;
    use tokio::sync::mpsc;

    use super::*;

    fn request() -> JuniperConnect {
        JuniperConnect {
            profile: "campus".into(),
            server: "https://vpn.example.com".into(),
            cookies: Secret::new("DSID=FAKE0123"),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "UA".into(),
            allow_esp: true,
            options: TunnelOptions::default(),
        }
    }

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

    /// A KMP message as the server sends it.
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

    /// Made-up key material (never a real key).
    fn block(seed: u8) -> [u8; 64] {
        std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
    }

    fn settings_payload(esp_port: u16, spi: [u8; 4], keys: &[u8; 64]) -> Vec<u8> {
        [
            grp(1, &[(1, &[10, 20, 30, 40]), (2, &[255, 255, 255, 0])]),
            grp(2, &[(1, &[10, 0, 0, 53]), (2, b"corp.example.com")]),
            grp(
                3,
                &[
                    (3, &[10, 0, 0, 0, 255, 0, 0, 0]),
                    (4, &[0, 0, 0, 0, 0, 0, 0, 0]),
                ],
            ),
            grp(6, &[(2, &[0, 0, 0x05, 0x50])]),
            grp(7, &[(1, &spi), (2, keys)]),
            grp(
                8,
                &[
                    (1, &[0x02]),
                    (2, &[0x01]),
                    (3, &[0]),
                    (4, &esp_port.to_be_bytes()),
                ],
            ),
        ]
        .concat()
    }

    async fn read_record<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_le_bytes(len))];
        s.read_exact(&mut body).await.unwrap();
        body
    }

    #[tokio::test]
    async fn the_handshake_against_a_fake_server() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let head = read_head(&mut theirs).await.unwrap();
            assert!(head.starts_with("POST /dana/js?prot=1&svc=4 HTTP/1.1\r\n"));
            assert!(head.contains("\r\nCookie: DSID=FAKE0123\r\n"));
            theirs
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
                .await
                .unwrap();
            let hostname = read_record(&mut theirs).await;
            assert!(hostname.windows(6).any(|w| w == b"laptop"));
            // The status byte with the start of the settings, the rest in a second record,
            // then a packet.
            let settings = server_kmp(301, &settings_payload(4500, [0, 0, 0x10, 0], &block(1)));
            let mut first = vec![0u8];
            first.extend_from_slice(&settings[..30]);
            let mut bytes = oncp::record(&first);
            bytes.extend(oncp::record(&settings[30..]));
            bytes.extend(oncp::record(&server_kmp(300, &ipv4_packet(20, 7))));
            theirs.write_all(&bytes).await.unwrap();
            read_record(&mut theirs).await
        });
        let opened = handshake(ours, &request(), true).await.unwrap();
        let s = &opened.settings;
        assert_eq!(s.address, Some(std::net::Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(s.mtu, Some(1360));
        let keys = opened.keys.as_ref().expect("ESP keys were sent");
        let answer = server.await.unwrap();
        assert_eq!(answer.len(), 0x8e, "MTU and ESP keys");
        assert_eq!(&answer[32..36], &1360u32.to_be_bytes(), "the server's MTU");
        assert_eq!(&answer[68..72], &keys.spi);
        assert_eq!(&answer[78..], &keys.block);

        let config = tunnel_config(s, vec!["203.0.113.7".parse().unwrap()]);
        assert_eq!(config.mtu, 1360);
        assert_eq!(config.addresses, vec!["10.20.30.40/32".parse().unwrap()]);
        assert_eq!(config.routes, vec!["10.0.0.0/8".parse().unwrap()]);
        assert!(
            config.exclude_routes.is_empty(),
            "0.0.0.0/0 is not excluded"
        );
        assert_eq!(config.dns_domains, vec!["corp.example.com"]);

        // The packet that came with the settings is still in the decoder.
        let mut decoder = opened.decoder;
        assert!(matches!(
            decoder.next_event().unwrap(),
            Some(Event::Message { kind: 300, .. })
        ));
    }

    #[tokio::test]
    async fn a_session_the_server_refuses_is_gone() {
        let (ours, mut theirs) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = read_head(&mut theirs).await;
            theirs
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: /dana-na/auth/welcome.cgi\r\n\r\n")
                .await
                .unwrap();
        });
        let e = handshake(ours, &request(), false).await.err().unwrap();
        assert!(e.contains("no longer accepts this session"), "{e}");
    }

    fn channels() -> (Channels, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (out_tx, out_rx) = mpsc::channel(16);
        let (in_tx, in_rx) = mpsc::channel(16);
        (
            Channels {
                from_system: out_rx,
                to_system: in_tx,
            },
            out_tx,
            in_rx,
        )
    }

    /// A decoder past the handshake's status byte.
    fn started() -> Decoder {
        let mut decoder = Decoder::new();
        decoder.feed(&oncp::record(&[0]));
        assert_eq!(decoder.next_event().unwrap(), Some(Event::Status(0)));
        decoder
    }

    /// A fake server on the other end of a pipe: records in, records out.
    #[tokio::test]
    async fn packets_over_tls_and_the_servers_end() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let (mut ch, system_out, mut system_in) = channels();
        let (_stop_tx, mut stop) = watch::channel(false);
        let server = tokio::spawn(async move {
            // Two packets in one data message, split across records.
            let data = server_kmp(300, &[ipv4_packet(24, 1), ipv4_packet(20, 2)].concat());
            let mut bytes = oncp::record(&data[..7]);
            bytes.extend(oncp::record(&data[7..]));
            theirs.write_all(&bytes).await.unwrap();
            let ours = read_record(&mut theirs).await;
            theirs.write_all(&[0, 0, 0x01]).await.unwrap();
            ours
        });
        system_out.send(ipv4_packet(20, 9)).await.unwrap();
        system_out.send(vec![0x60, 0, 0, 0]).await.unwrap(); // IPv6: not carried
        let ended = tunnel_loop(ours, started(), None, &mut ch, &mut stop, &|_| {}).await;
        assert_eq!(
            ended,
            Ended::Lost("the server ended the session (the session expired)".into())
        );
        assert_eq!(system_in.recv().await.unwrap(), ipv4_packet(24, 1));
        assert_eq!(system_in.recv().await.unwrap(), ipv4_packet(20, 2));
        let sent = server.await.unwrap();
        assert_eq!(&sent[6..8], &300u16.to_be_bytes());
        assert_eq!(&sent[20..], &ipv4_packet(20, 9)[..]);
    }

    /// ESP against a fake server on loopback: the probe is answered, the server is told to
    /// use ESP, packets go both ways, and new keys from the server are taken.
    #[tokio::test]
    async fn esp_comes_up_carries_packets_and_takes_new_keys() {
        // A lost packet fails the test instead of hanging it.
        timeout(Duration::from_secs(30), esp_over_udp())
            .await
            .expect("the ESP exchange stalled");
    }

    async fn esp_over_udp() {
        let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let offer = EspOffer {
            spi: Some([0, 0, 0x10, 0]),
            keys: Some(Box::new(block(1))),
            cipher: Some(0x02),
            hmac: Some(0x01),
            port: Some(fake.local_addr().unwrap().port()),
            ..Default::default()
        };
        let ours = ClientKeys {
            spi: [0, 0, 0x20, 0],
            block: block(2),
        };
        let esp = start_esp(&offer, &ours, "127.0.0.1".parse().unwrap())
            .await
            .unwrap();
        // The fake server sends with our keys and takes what is sealed with its own.
        let mirrored = |offer: &EspOffer, ours: &ClientKeys| {
            let theirs = EspOffer {
                spi: Some(ours.spi),
                keys: Some(Box::new(ours.block)),
                ..offer.clone()
            };
            let mine = ClientKeys {
                spi: offer.spi.unwrap(),
                block: **offer.keys.as_ref().unwrap(),
            };
            security_associations(&theirs, &mine).unwrap()
        };
        let (gw_out, gw_in) = mirrored(&offer, &ours);
        let (keys_tx, mut keys_rx) = mpsc::channel::<(OutboundSa, InboundSa)>(1);
        let (seen_tx, mut seen_rx) = mpsc::channel::<Vec<u8>>(4);
        tokio::spawn(async move {
            let (mut out, mut inb) = (gw_out, gw_in);
            let mut buf = vec![0u8; 4096];
            // Where the client sends from. Not `connect`ed: macOS refuses `send_to` on a
            // connected UDP socket.
            let mut peer = None;
            loop {
                tokio::select! {
                    Some((o, i)) = keys_rx.recv() => {
                        // New keys: the next packet goes out with them.
                        (out, inb) = (o, i);
                        let sealed = out.seal(4, &ipv4_packet(20, 0x77)).unwrap();
                        if let Some(to) = peer { fake.send_to(&sealed, to).await.unwrap(); }
                    }
                    received = fake.recv_from(&mut buf) => {
                        let Ok((n, from)) = received else { return };
                        peer = Some(from);
                        let Ok((_, inner)) = inb.open(&buf[..n]) else { continue };
                        if inner == [0] {
                            let answer = out.seal(4, &[0]).unwrap();
                            fake.send_to(&answer, from).await.unwrap();
                        } else {
                            seen_tx.send(inner).await.unwrap();
                            let reply = out.seal(4, &ipv4_packet(20, 0x55)).unwrap();
                            fake.send_to(&reply, from).await.unwrap();
                        }
                    }
                }
            }
        });

        let (tls_ours, mut tls_theirs) = tokio::io::duplex(64 * 1024);
        let (mut ch, system_out, mut system_in) = channels();
        let (stop_tx, mut stop) = watch::channel(false);
        let transports = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let log = transports.clone();
        let task = tokio::spawn(async move {
            let note = move |t: &str| log.lock().unwrap().push(t.to_string());
            tunnel_loop(tls_ours, started(), Some(esp), &mut ch, &mut stop, &note).await
        });

        // The probe was answered: the server is told to send over ESP.
        assert_eq!(
            oncp::record(&read_record(&mut tls_theirs).await),
            oncp::esp_switch(true)
        );
        system_out.send(ipv4_packet(20, 0x11)).await.unwrap();
        assert_eq!(seen_rx.recv().await.unwrap(), ipv4_packet(20, 0x11));
        assert_eq!(system_in.recv().await.unwrap(), ipv4_packet(20, 0x55));

        // A rekey: new keys for what we send, and our answer with new keys of our own.
        let newer = EspOffer {
            spi: Some([0, 0, 0x30, 0]),
            keys: Some(Box::new(block(3))),
            ..offer.clone()
        };
        let rekey = server_kmp(302, &grp(7, &[(1, &[0, 0, 0x30, 0]), (2, &block(3))]));
        tls_theirs.write_all(&oncp::record(&rekey)).await.unwrap();
        let answer = read_record(&mut tls_theirs).await;
        assert_eq!(answer.len(), 106);
        let their_new = ClientKeys {
            spi: answer[32..36].try_into().unwrap(),
            block: answer[42..106].try_into().unwrap(),
        };
        assert_ne!(their_new.spi, ours.spi);
        keys_tx.send(mirrored(&newer, &their_new)).await.unwrap();
        assert_eq!(system_in.recv().await.unwrap(), ipv4_packet(20, 0x77));

        stop_tx.send(true).unwrap();
        assert_eq!(task.await.unwrap(), Ended::Stopped);
        assert_eq!(*transports.lock().unwrap(), vec!["esp".to_string()]);
    }
}
