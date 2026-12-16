//! The Cisco AnyConnect (and ocserv) tunnel engine.
//!
//! 1. Open TLS to the server and send the `CONNECT` with the session token (CSTP); the
//!    answer carries the address, DNS, routes and timers.
//! 2. Create the TUN device and apply the network plan (journaled).
//! 3. When the server offers DTLS (and no proxy is in the way), resume the DTLS session over
//!    UDP and send packets there; the TLS connection stays open for control and as the
//!    fallback.
//! 4. Keepalives and dead-peer checks on both; a dropped TLS connection is opened again with
//!    the same session for as long as the profile says.
//! 5. On disconnect: tell the server, log out, roll the network changes back.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use polytunnel_anyconnect::auth::{Client, logout_request};
use polytunnel_anyconnect::cstp::{self, DtlsOffer, Frame, TunnelSettings};
use polytunnel_anyconnect::dtls::{self, Handshake, Incoming, Progress, Records, Suite};
use polytunnel_core::http::Transport;
use polytunnel_core::ipc::AnyConnectConnect;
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

/// The link MTU announced to the server.
const BASE_MTU: u16 = 1500;
/// Used when the server names none.
const DEFAULT_MTU: u16 = 1400;
/// The longest `CONNECT` answer read.
const MAX_HEAD: usize = 16 * 1024;
/// How often the timers are looked at.
const TICK: Duration = Duration::from_secs(5);
/// Keepalive and dead-peer intervals when the server names none.
const DEFAULT_KEEPALIVE: u64 = 20;
const DEFAULT_DPD: u64 = 30;
const DTLS_TRIES: u32 = 3;
const DTLS_WAIT: Duration = Duration::from_secs(1);
/// Logging out of a server that no longer answers must not hold up the disconnect.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs one AnyConnect connection until it is stopped or fails. Always cleans up.
pub async fn run(c: AnyConnectConnect, status: StatusCell, mut stop: watch::Receiver<bool>) {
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
    if let Some((ip, _)) = settings.address_v4 {
        addresses.push(Prefix::host(IpAddr::V4(ip)));
    }
    if let Some((ip, _)) = settings.address_v6 {
        addresses.push(Prefix::host(IpAddr::V6(ip)));
    }
    let parse =
        |list: &[String]| -> Vec<Prefix> { list.iter().filter_map(|r| r.parse().ok()).collect() };
    let mtu = match (settings.mtu, settings.dtls.as_ref().and_then(|d| d.mtu)) {
        (Some(a), Some(b)) => a.min(b),
        (Some(m), None) | (None, Some(m)) => m,
        (None, None) => DEFAULT_MTU,
    };
    TunnelConfig {
        addresses,
        mtu,
        routes: parse(&settings.routes),
        exclude_routes: parse(&settings.exclude_routes),
        dns_servers: settings.dns.clone(),
        dns_domains: settings.domains.clone(),
        servers,
    }
}

/// An open tunnel: the TLS connection and, when it came up, the DTLS session.
struct Opened {
    tls: Tls,
    settings: TunnelSettings,
    master: Option<[u8; 48]>,
}

/// Opens TLS and sends the `CONNECT`; returns the stream (positioned at the first frame)
/// and the server's settings.
async fn open_tunnel(
    c: &AnyConnectConnect,
    client: &Client,
    addrs: &[SocketAddr],
    dtls: bool,
) -> Result<Opened, String> {
    let (host, port) = host_port(&c.server);
    let mut tls = dial_tls(&host, port, addrs, c.server_cert.as_ref(), &c.options).await?;
    let master = if dtls {
        Some(dtls::new_master_secret().map_err(|e| e.to_string())?)
    } else {
        None
    };
    let authority = c.server.trim_start_matches("https://");
    let request = cstp::connect_request(
        authority,
        &c.cookie,
        client,
        (BASE_MTU, c.options.mtu),
        !c.options.no_ipv6,
        master.as_ref().map(|m| DtlsOffer { master_secret: m }),
    );
    tls.write_all(&request).await.map_err(|e| e.to_string())?;
    let head = timeout(STEP_TIMEOUT, read_head(&mut tls))
        .await
        .map_err(|_| "the server did not answer the tunnel request".to_string())??;
    let settings = cstp::parse_connect_response(&head).map_err(|e| e.to_string())?;
    if settings.address_v4.is_none() && settings.address_v6.is_none() {
        return Err("the server gave the tunnel no address".into());
    }
    Ok(Opened {
        tls,
        settings,
        master,
    })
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

async fn connect_and_run(
    c: &AnyConnectConnect,
    status: &StatusCell,
    stop: &mut watch::Receiver<bool>,
    journal: &mut Journal,
    system: &mut dyn System,
) -> Result<(), String> {
    info!("connecting to {}", c.server);
    let client = Client {
        platform: polytunnel_anyconnect::Platform::native(),
        user_agent: c.user_agent.clone(),
        computer: c.computer.clone(),
    };
    // The server (or the profile's proxy) is resolved once, before DNS points into the
    // tunnel.
    let (host, port) = host_port(&c.server);
    let addrs = resolve_route(&host, port, &c.options).await?;
    let server_ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    let proxied = c.options.proxy.is_some();
    let use_dtls = c.allow_dtls && !proxied;

    let opened = match until_stopped(stop, open_tunnel(c, &client, &addrs, use_dtls)).await {
        Some(opened) => opened?,
        None => return Ok(()),
    };
    if let Some(banner) = &opened.settings.banner {
        info!("the server's banner: {}", banner.replace(['\r', '\n'], " "));
    }
    let mut config = tunnel_config(&opened.settings, server_ips.clone());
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
    let ipv6 = opened.settings.address_v6.is_some() && !c.options.no_ipv6;

    let result = transports(
        c,
        &client,
        opened,
        &addrs,
        use_dtls,
        &mut channels,
        stop,
        status,
        &addresses,
        ipv6,
    )
    .await;
    drop(channels);
    pump.stop();

    let pinned = reach(c.server_cert, &c.options, &host, &addrs);
    let (server, cookie) = (c.server.clone(), c.cookie.clone());
    let logout = blocking(move || {
        crate::trace::transport_reach(&pinned)
            .send(&logout_request(&server, &client, &cookie))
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
    c: &AnyConnectConnect,
    client: &Client,
    first: Opened,
    addrs: &[SocketAddr],
    use_dtls: bool,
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
        connected_status(
            status,
            &c.profile,
            &host,
            server_ip.filter(|_| !proxied).map(|ip| ip.to_string()),
            addresses.to_vec(),
            transport,
            None,
        )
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
                match until_stopped(stop, open_tunnel(c, client, addrs, use_dtls)).await {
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
        let dtls = match (&opened.settings.dtls, opened.master, server_ip) {
            (Some(offer), Some(master), Some(ip)) => {
                match until_stopped(stop, start_dtls(offer, master, ip)).await {
                    None => return Ok(()),
                    Some(Ok(dtls)) => {
                        info!("DTLS is working; packets go over UDP");
                        Some(dtls)
                    }
                    Some(Err(e)) => {
                        info!("DTLS not available ({e}); using the TLS tunnel");
                        None
                    }
                }
            }
            _ => None,
        };
        set(
            status,
            connected(if dtls.is_some() { "dtls" } else { "tls" }),
        );
        attempt = 0;
        let timers = Timers::from(&opened.settings);
        match tunnel_loop(opened.tls, dtls, timers, channels, stop, ipv6).await {
            Ended::Stopped => return Ok(()),
            Ended::Lost(e) if e.starts_with(SERVER_ENDED) => return Err(e),
            Ended::Lost(e) => {
                warn!("the tunnel dropped ({e}); bringing it back");
                lost = Some((Instant::now(), e));
            }
        }
    }
}

/// Resumes the tunnel's DTLS session over UDP.
async fn start_dtls(
    offer: &cstp::DtlsSettings,
    master: [u8; 48],
    server: IpAddr,
) -> Result<(UdpSocket, Records), String> {
    let suite = Suite::from_name(&offer.cipher).ok_or_else(|| {
        format!(
            "the server chose a cipher Polytunnel doesn't use ({})",
            offer.cipher
        )
    })?;
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    socket
        .connect((server, offer.port))
        .await
        .map_err(|e| e.to_string())?;
    let mut handshake =
        Handshake::new(suite, master, offer.session_id.clone()).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let mut datagram = handshake.hello();
    for _ in 0..DTLS_TRIES {
        socket.send(&datagram).await.map_err(|e| e.to_string())?;
        let deadline = Instant::now() + DTLS_WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let n = match timeout(left, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_) => break,
            };
            match handshake.receive(&buf[..n]).map_err(|e| e.to_string())? {
                Progress::Waiting => {}
                Progress::Send(again) => {
                    datagram = again;
                    socket.send(&datagram).await.map_err(|e| e.to_string())?;
                }
                Progress::Done { reply, records } => {
                    socket.send(&reply).await.map_err(|e| e.to_string())?;
                    return Ok((socket, records));
                }
            }
        }
        datagram = handshake.hello();
    }
    Err("the server did not answer over UDP".into())
}

/// The server ended the session (it will not take the cookie again).
const SERVER_ENDED: &str = "the server ended the session";

/// Keepalive and dead-peer intervals.
#[derive(Clone, Copy)]
struct Timers {
    keepalive: Duration,
    dpd: Duration,
    dtls_keepalive: Duration,
    dtls_dpd: Duration,
}

impl From<&TunnelSettings> for Timers {
    fn from(s: &TunnelSettings) -> Self {
        let secs = |v: Option<u32>, default: u64| {
            Duration::from_secs(v.map_or(default, u64::from).clamp(5, 3600))
        };
        let dtls = s.dtls.as_ref();
        Timers {
            keepalive: secs(s.keepalive, DEFAULT_KEEPALIVE),
            dpd: secs(s.dpd, DEFAULT_DPD),
            dtls_keepalive: secs(
                dtls.and_then(|d| d.keepalive).or(s.keepalive),
                DEFAULT_KEEPALIVE,
            ),
            dtls_dpd: secs(dtls.and_then(|d| d.dpd).or(s.dpd), DEFAULT_DPD),
        }
    }
}

fn is_ipv6(packet: &[u8]) -> bool {
    packet.first().map(|b| b >> 4) == Some(6)
}

/// Exchanges packets over TLS (and DTLS when it is up) until stopped or broken.
async fn tunnel_loop<S: AsyncRead + AsyncWrite>(
    stream: S,
    dtls: Option<(UdpSocket, Records)>,
    timers: Timers,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
    ipv6: bool,
) -> Ended {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut decoder = cstp::Decoder::default();
    let mut buf = vec![0u8; 32 * 1024];
    let mut udp_buf = vec![0u8; 4096];
    let (mut socket, mut records) = match dtls {
        Some((s, r)) => (Some(s), Some(r)),
        None => (None, None),
    };
    let mut tick = tokio::time::interval(TICK);
    tick.tick().await;
    let now = tokio::time::Instant::now();
    let (mut tls_rx, mut tls_tx, mut udp_rx, mut udp_tx) = (now, now, now, now);
    let mut tls_probe: Option<tokio::time::Instant> = None;
    let mut udp_probe: Option<tokio::time::Instant> = None;
    let ended = loop {
        if *stop.borrow() {
            break Ended::Stopped;
        }
        tokio::select! {
            changed = stop.changed() => if changed.is_err() || *stop.borrow() {
                break Ended::Stopped;
            },
            packet = channels.from_system.recv() => match packet {
                Some(packet) if !ipv6 && is_ipv6(&packet) => {}
                Some(packet) => {
                    if let (Some(s), Some(r)) = (&socket, &mut records) {
                        let mut payload = Vec::with_capacity(packet.len() + 1);
                        payload.push(cstp::DATA);
                        payload.extend_from_slice(&packet);
                        if s.send(&r.seal(&payload)).await.is_ok() {
                            udp_tx = tokio::time::Instant::now();
                            continue;
                        }
                    }
                    if let Err(e) = writer.write_all(&cstp::encode(cstp::DATA, &packet)).await {
                        break Ended::Lost(e.to_string());
                    }
                    tls_tx = tokio::time::Instant::now();
                }
                None => break Ended::Lost(packets::INTERFACE_STOPPED.into()),
            },
            read = reader.read(&mut buf) => match read {
                Ok(0) => break Ended::Lost("the server closed the tunnel".into()),
                Ok(n) => {
                    tls_rx = tokio::time::Instant::now();
                    tls_probe = None;
                    decoder.feed(&buf[..n]);
                    let mut outcome = None;
                    loop {
                        match decoder.next_frame() {
                            Ok(Some(Frame::Packet(packet))) => {
                                if channels.to_system.send(packet).await.is_err() {
                                    outcome = Some(Ended::Lost(packets::INTERFACE_STOPPED.into()));
                                    break;
                                }
                            }
                            Ok(Some(Frame::DpdRequest(payload))) => {
                                if let Err(e) = writer.write_all(&cstp::encode(cstp::DPD_RESPONSE, &payload)).await {
                                    outcome = Some(Ended::Lost(e.to_string()));
                                    break;
                                }
                            }
                            Ok(Some(Frame::DpdResponse | Frame::Keepalive)) => {}
                            Ok(Some(Frame::Disconnect(reason))) => {
                                let reason = if reason.is_empty() { "no reason given".into() } else { reason };
                                outcome = Some(Ended::Lost(format!("{SERVER_ENDED} ({reason})")));
                                break;
                            }
                            Ok(Some(Frame::Terminate)) => {
                                outcome = Some(Ended::Lost(format!("{SERVER_ENDED} (terminated)")));
                                break;
                            }
                            Ok(None) => break,
                            Err(e) => {
                                outcome = Some(Ended::Lost(e.to_string()));
                                break;
                            }
                        }
                    }
                    if let Some(outcome) = outcome {
                        break outcome;
                    }
                }
                Err(e) => break Ended::Lost(e.to_string()),
            },
            received = async {
                match &socket {
                    Some(s) => s.recv(&mut udp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                let Ok(n) = received else {
                    warn!("DTLS stopped working; using the TLS tunnel");
                    socket = None;
                    records = None;
                    continue;
                };
                let Some(r) = &mut records else { continue };
                let mut down = false;
                for incoming in r.open(&udp_buf[..n]) {
                    match incoming {
                        Incoming::Data(payload) => {
                            udp_rx = tokio::time::Instant::now();
                            udp_probe = None;
                            match payload.split_first() {
                                Some((&cstp::DATA, packet)) => {
                                    if channels.to_system.send(packet.to_vec()).await.is_err() {
                                        return Ended::Lost(packets::INTERFACE_STOPPED.into());
                                    }
                                }
                                Some((&cstp::DPD_REQUEST, rest)) => {
                                    let mut reply = vec![cstp::DPD_RESPONSE];
                                    reply.extend_from_slice(rest);
                                    if let Some(s) = &socket {
                                        let _ = s.send(&r.seal(&reply)).await;
                                    }
                                }
                                Some((&cstp::DISCONNECT, rest)) => {
                                    return Ended::Lost(format!("{SERVER_ENDED} ({})", cstp::reason(rest)));
                                }
                                _ => {}
                            }
                        }
                        Incoming::Resend(flight) => {
                            if let Some(s) = &socket {
                                let _ = s.send(&flight).await;
                            }
                        }
                        Incoming::Closed => down = true,
                    }
                }
                if down {
                    warn!("the server closed DTLS; using the TLS tunnel");
                    socket = None;
                    records = None;
                }
            },
            _ = tick.tick() => {
                let now = tokio::time::Instant::now();
                // TLS: probe when quiet, give up when the probe goes unanswered.
                if now - tls_rx > timers.dpd {
                    match tls_probe {
                        Some(sent) if now - sent > timers.dpd => {
                            break Ended::Lost("the server stopped answering".into());
                        }
                        Some(_) => {}
                        None => {
                            if let Err(e) = writer.write_all(&cstp::encode(cstp::DPD_REQUEST, b"")).await {
                                break Ended::Lost(e.to_string());
                            }
                            tls_probe = Some(now);
                            tls_tx = now;
                        }
                    }
                }
                if now - tls_tx > timers.keepalive {
                    if let Err(e) = writer.write_all(&cstp::encode(cstp::KEEPALIVE, b"")).await {
                        break Ended::Lost(e.to_string());
                    }
                    tls_tx = now;
                }
                // DTLS: the same; a dead DTLS session falls back to TLS.
                if let (Some(s), Some(r)) = (&socket, &mut records) {
                    if now - udp_rx > timers.dtls_dpd {
                        match udp_probe {
                            Some(sent) if now - sent > timers.dtls_dpd => {
                                warn!("DTLS stopped answering; using the TLS tunnel");
                                socket = None;
                                records = None;
                                continue;
                            }
                            Some(_) => {}
                            None => {
                                let _ = s.send(&r.seal(&[cstp::DPD_REQUEST])).await;
                                udp_probe = Some(now);
                                udp_tx = now;
                            }
                        }
                    }
                    if now - udp_tx > timers.dtls_keepalive {
                        let _ = s.send(&r.seal(&[cstp::KEEPALIVE])).await;
                        udp_tx = now;
                    }
                }
            },
        }
    };
    // Leaving on purpose: say so to the server (best effort).
    if matches!(ended, Ended::Stopped) {
        if let (Some(s), Some(r)) = (&socket, &mut records) {
            let _ = s.send(&r.seal(&[cstp::DISCONNECT, 0xb0])).await;
            let _ = s.send(&r.close()).await;
        }
        let _ = timeout(
            Duration::from_secs(1),
            writer.write_all(&cstp::encode_disconnect()),
        )
        .await;
        let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
    }
    ended
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_network_plan() {
        let settings = cstp::parse_connect_response(
            "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Address: 192.0.2.10\r\nX-CSTP-Netmask: 255.255.255.0\r\n\
             X-CSTP-DNS: 192.0.2.1\r\nX-CSTP-Split-Include: 10.0.0.0/255.0.0.0\r\nX-CSTP-MTU: 1399\r\n\
             X-DTLS-Session-ID: 00\r\nX-DTLS-CipherSuite: AES128-GCM-SHA256\r\nX-DTLS-MTU: 1390\r\n",
        )
        .unwrap();
        let config = tunnel_config(&settings, vec!["203.0.113.7".parse().unwrap()]);
        assert_eq!(config.mtu, 1390);
        assert_eq!(config.addresses.len(), 1);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.dns_servers.len(), 1);
        let timers = Timers::from(&settings);
        assert_eq!(timers.dpd, Duration::from_secs(DEFAULT_DPD));
    }

    /// A fake server on the other end of a pipe: frames in, frames out.
    #[tokio::test]
    async fn packets_dpd_and_the_servers_disconnect() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let (to_engine, from_system) = tokio::sync::mpsc::channel(8);
        let (to_system, mut system_rx) = tokio::sync::mpsc::channel(8);
        let mut channels = Channels {
            from_system,
            to_system,
        };
        let (_stop_tx, mut stop) = watch::channel(false);
        let timers = Timers {
            keepalive: Duration::from_secs(60),
            dpd: Duration::from_secs(60),
            dtls_keepalive: Duration::from_secs(60),
            dtls_dpd: Duration::from_secs(60),
        };
        let server = tokio::spawn(async move {
            let packet = [0x45u8, 0, 0, 20, 1, 2, 3, 4];
            theirs
                .write_all(&cstp::encode(cstp::DATA, &packet))
                .await
                .unwrap();
            theirs
                .write_all(&cstp::encode(cstp::DPD_REQUEST, b"p"))
                .await
                .unwrap();
            // Our packet and our DPD answer arrive (in either order).
            let mut decoder = cstp::Decoder::default();
            let mut seen = Vec::new();
            let mut buf = [0u8; 256];
            while seen.len() < 2 {
                let n = theirs.read(&mut buf).await.unwrap();
                decoder.feed(&buf[..n]);
                while let Some(frame) = decoder.next_frame().unwrap() {
                    seen.push(frame);
                }
            }
            theirs
                .write_all(&cstp::encode(cstp::DISCONNECT, b"\xb0Admin reset"))
                .await
                .unwrap();
            seen
        });
        to_engine
            .send(vec![0x45, 0, 0, 20, 9, 9, 9, 9])
            .await
            .unwrap();
        let ended = tunnel_loop(ours, None, timers, &mut channels, &mut stop, false).await;
        assert!(
            matches!(&ended, Ended::Lost(e) if e == "the server ended the session (Admin reset)")
        );
        assert_eq!(
            system_rx.recv().await.unwrap(),
            vec![0x45, 0, 0, 20, 1, 2, 3, 4]
        );
        let seen = server.await.unwrap();
        assert!(seen.contains(&Frame::Packet(vec![0x45, 0, 0, 20, 9, 9, 9, 9])));
        assert!(seen.contains(&Frame::DpdResponse));
    }
}
