//! The F5 BIG-IP tunnel engine: PPP over TLS.
//!
//! 1. Ask the server for its network access resources and the chosen one's tunnel settings
//!    (`index.php3`, `connect.php3`).
//! 2. Open the tunnel (`GET /myvpn` on a new TLS connection) and negotiate PPP on it: LCP and
//!    IPCP with the PPP state machine the Fortinet engine uses, in F5 or HDLC-like framing,
//!    and IPv6CP when the resource offers IPv6.
//! 3. Create the TUN device and apply the network plan (journaled).
//! 4. Forward packets, answer and send LCP echoes, until stopped or the link drops; a dropped
//!    link is opened again with the same session.
//! 5. On disconnect: PPP terminate, log out (`hangup.php3`), roll the network changes back.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use polytunnel_core::http::Transport;
use polytunnel_core::ipc::F5Connect;
use polytunnel_f5::F5Error;
use polytunnel_f5::framing::{self, Decoder, Framing};
use polytunnel_f5::ipv6cp::{Ipv6cp, PROTO_IPV6CP};
use polytunnel_f5::vpn::{self, TunnelSettings};
use polytunnel_forti::ppp::{Event, IpConfig, Ppp};
use polytunnel_net::journal::Journal;
use polytunnel_net::system::System;
use polytunnel_net::{Prefix, TunnelConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::common::{
    Ended, STEP_TIMEOUT, StatusCell, apply_options, blocking, bring_up, conclude, connected_status,
    dial_tls, failed, host_port, now_unix, reach, reconnect_delay, reconnect_for,
    reconnecting_status, resolve_route, set, tunnel_ended, until_stopped,
};
use crate::packets::{self, Channels, Pump};
use crate::{info, paths, warn};

const ECHO_INTERVAL: Duration = Duration::from_secs(10);
const DEAD_AFTER: Duration = Duration::from_secs(60);
const RETRANSMIT: Duration = Duration::from_secs(3);
/// How long IPv6CP may take after IPv4 is up before the tunnel goes on without IPv6.
const IPV6_WAIT: Duration = Duration::from_secs(3);
/// The MRU asked for when the profile sets no MTU.
const MRU: u16 = 1400;
/// The longest tunnel answer head read.
const MAX_HEAD: usize = 16 * 1024;
/// Logging out of a server that no longer answers must not hold up the disconnect.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

type Tls = tokio_native_tls::TlsStream<TcpStream>;

/// Runs one F5 connection until it is stopped or fails. Always cleans up.
pub async fn run(c: F5Connect, status: StatusCell, mut stop: watch::Receiver<bool>) {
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
    let (server, cookie, host) = (c.server.clone(), c.cookie.clone(), host_port(&c.server).0);
    let logout_reach = polytunnel_http::Reach::new(c.server_cert, &c.options, &host);
    let logout = blocking(move || {
        crate::trace::transport_reach(&logout_reach)
            .send(&vpn::logout_request(&server, &cookie))
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    if timeout(LOGOUT_TIMEOUT, logout).await.is_err() {
        info!("the server did not answer the logout; disconnecting anyway");
    }
    conclude(&status, profile, &c.server, result, held);
}

/// The network plan from the tunnel settings, PPP's result and the IPv6 address (when IPv6
/// came up).
pub fn tunnel_config(
    settings: &TunnelSettings,
    ip: &IpConfig,
    ipv6: Option<Ipv6Addr>,
    servers: Vec<IpAddr>,
) -> TunnelConfig {
    let wanted = |addr: &IpAddr| addr.is_ipv4() || ipv6.is_some();
    let prefixes = |list: &[vpn::Network]| -> Vec<Prefix> {
        list.iter()
            .filter(|(addr, _)| wanted(addr))
            .filter_map(|(addr, len)| Prefix::new(*addr, *len))
            .collect()
    };
    let mut addresses = vec![Prefix::host(IpAddr::V4(ip.address))];
    addresses.extend(ipv6.map(|v6| Prefix::host(IpAddr::V6(v6))));
    // DNS from IPCP wins over the settings' IPv4 servers.
    let mut dns_servers: Vec<IpAddr> = ip.dns.iter().map(|d| IpAddr::V4(*d)).collect();
    if dns_servers.is_empty() {
        dns_servers = settings
            .dns
            .iter()
            .filter(|d| d.is_ipv4())
            .copied()
            .collect();
    }
    if ipv6.is_some() {
        dns_servers.extend(settings.dns.iter().filter(|d| d.is_ipv6()));
    }
    TunnelConfig {
        addresses,
        mtu: ip.mtu,
        routes: if settings.default_route {
            Vec::new()
        } else {
            prefixes(&settings.routes)
        },
        exclude_routes: prefixes(&settings.exclude_routes),
        dns_servers,
        dns_domains: settings.dns_suffixes.clone(),
        servers,
    }
}

/// The resource's tunnel settings (from the resource list and `connect.php3`).
async fn fetch_settings(
    c: &F5Connect,
    host: &str,
    addrs: &[SocketAddr],
) -> Result<TunnelSettings, String> {
    let via = reach(c.server_cert, &c.options, host, addrs);
    let (base, cookie, want) = (c.server.clone(), c.cookie.clone(), c.resource.clone());
    blocking(move || {
        let t = crate::trace::transport_reach(&via);
        let fail = |e: F5Error| e.to_string();
        let response = t
            .send(&vpn::resources_request(&base, &cookie))
            .map_err(|e| fail(e.into()))?;
        let list = vpn::parse_resources(&response).map_err(fail)?;
        let resource = vpn::choose(&list, want.as_deref()).map_err(fail)?;
        info!("network access resource: {}", resource.caption);
        let response = t
            .send(&vpn::settings_request(&base, &cookie, resource))
            .map_err(|e| fail(e.into()))?;
        vpn::parse_settings(&response).map_err(fail)
    })
    .await
}

/// What a resource's settings ask that Polytunnel doesn't do yet.
fn check_settings(settings: &TunnelSettings) -> Result<(), String> {
    if !settings.ipv4 {
        return Err(
            "this network access gives IPv6 only, which Polytunnel doesn't do for F5 BIG-IP yet"
                .into(),
        );
    }
    if settings.dtls {
        info!(
            "the server offers DTLS, which Polytunnel doesn't use for F5 BIG-IP yet; using the \
             TLS tunnel"
        );
    }
    if let Some(secs) = settings.idle_timeout_secs {
        info!("the server ends idle sessions after {secs} seconds");
    }
    Ok(())
}

/// Is `error` the server's "sign in again"?
fn session_ended(error: &str) -> bool {
    error == F5Error::SessionEnded.to_string()
}

async fn connect_and_run(
    c: &F5Connect,
    status: &StatusCell,
    stop: &mut watch::Receiver<bool>,
    journal: &mut Journal,
    system: &mut dyn System,
) -> Result<(), String> {
    info!("connecting to {}", c.server);
    // The server (or the profile's proxy) is resolved once, before the tunnel changes DNS.
    let (host, port) = host_port(&c.server);
    let addrs = resolve_route(&host, port, &c.options).await?;
    let settings = match until_stopped(stop, fetch_settings(c, &host, &addrs)).await {
        Some(settings) => settings?,
        None => return Ok(()),
    };
    check_settings(&settings)?;
    let want_v6 = settings.ipv6 && !c.options.no_ipv6;
    let link = match until_stopped(stop, open_link(c, port, &addrs, &settings, want_v6)).await {
        Some(link) => link?,
        None => return Ok(()),
    };
    info!(
        "PPP is up with address {}{} ({} framing)",
        link.ip.address,
        link.ipv6.map(|v6| format!(" and {v6}")).unwrap_or_default(),
        if settings.hdlc { "HDLC" } else { "F5" }
    );

    let server_ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    let mut config = tunnel_config(&settings, &link.ip, link.ipv6, server_ips.clone());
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
    let gateway = server_ips
        .first()
        .filter(|_| c.options.proxy.is_none())
        .map(ToString::to_string);
    let connected = || {
        connected_status(
            status,
            &c.profile,
            &host,
            gateway.clone(),
            addresses.clone(),
            "ppp",
            None,
        )
    };
    set(status, connected());

    // A dropped tunnel is opened again with the same session (the network stays set up, and
    // the kill switch keeps blocking meanwhile), with growing pauses, for as long as the
    // profile says. The server must give the same address again.
    let keep_trying = reconnect_for(&c.options);
    let address = link.ip.address;
    let mut link = link;
    let result = 'connection: loop {
        let ended = ppp_loop(&mut link, &mut channels, stop).await;
        let reason = match ended {
            Ended::Stopped => {
                let bye = link.framing.encode(&link.ppp.terminate());
                let _ = timeout(Duration::from_secs(1), link.writer.write_all(&bye)).await;
                let _ = timeout(Duration::from_secs(1), link.writer.shutdown()).await;
                break Ok(());
            }
            Ended::Lost(e) => e,
        };
        warn!("the tunnel dropped ({reason}); bringing it back");
        let since = Instant::now();
        let mut attempt = 0u32;
        loop {
            if since.elapsed() > keep_trying {
                break 'connection Err(format!(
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
                break 'connection Ok(());
            }
            let again = until_stopped(stop, async {
                let settings = fetch_settings(c, &host, &addrs).await?;
                open_link(c, port, &addrs, &settings, want_v6).await
            })
            .await;
            match again {
                None => break 'connection Ok(()),
                Some(Ok(new)) if new.ip.address == address => {
                    info!("the tunnel is back");
                    link = new;
                    set(status, connected());
                    break;
                }
                Some(Ok(new)) => {
                    break 'connection Err(format!(
                        "the server gave a different address ({}) when reconnecting",
                        new.ip.address
                    ));
                }
                Some(Err(e)) if session_ended(&e) => break 'connection Err(e),
                Some(Err(e)) => warn!("reconnecting did not work yet: {e}"),
            }
        }
    };
    drop(channels);
    pump.stop();
    result
}

/// An open tunnel connection with PPP up on it.
struct Link<S> {
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
    framing: Framing,
    decoder: Decoder,
    ppp: Ppp,
    /// IPv6CP, while IPv6 is up.
    v6: Option<Ipv6cp>,
    ip: IpConfig,
    /// The tunnel's IPv6 address, when IPv6 came up.
    ipv6: Option<Ipv6Addr>,
}

/// Opens TLS to the server and the tunnel on it.
async fn open_link(
    c: &F5Connect,
    port: u16,
    addrs: &[SocketAddr],
    settings: &TunnelSettings,
    want_v6: bool,
) -> Result<Link<Tls>, String> {
    let (host, _) = host_port(&c.server);
    // With a pinned certificate, nothing is sent before it is checked.
    let tls = dial_tls(&host, port, addrs, c.server_cert.as_ref(), &c.options).await?;
    let user_agent = c
        .options
        .user_agent
        .clone()
        .unwrap_or_else(polytunnel_f5::login::user_agent);
    let request = vpn::tunnel_request(
        c.server.trim_start_matches("https://"),
        settings,
        want_v6,
        &c.computer,
        &user_agent,
    );
    start_link(
        tls,
        &request,
        settings,
        want_v6,
        c.options.mtu.unwrap_or(MRU),
    )
    .await
}

/// A random PPP magic number, never zero.
fn magic() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = getrandom::fill(&mut bytes);
    (u32::from_be_bytes(bytes) ^ now_unix() as u32) | 1
}

/// Our IPv6CP interface identifier: the low 64 bits of the address the server named, else
/// random.
fn interface_id(address: Option<Ipv6Addr>) -> [u8; 8] {
    let mut id = [0u8; 8];
    match address {
        Some(v6) if v6.octets()[8..] != [0; 8] => id.copy_from_slice(&v6.octets()[8..]),
        _ => {
            let _ = getrandom::fill(&mut id);
        }
    }
    id
}

/// Sends the tunnel request on `stream`, reads the answer and negotiates PPP.
async fn start_link<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &[u8],
    settings: &TunnelSettings,
    want_v6: bool,
    mru: u16,
) -> Result<Link<S>, String> {
    stream.write_all(request).await.map_err(|e| e.to_string())?;
    let head = timeout(STEP_TIMEOUT, read_head(&mut stream))
        .await
        .map_err(|_| "the server did not answer the tunnel request".to_string())??;
    let reply = vpn::parse_tunnel_reply(&head).map_err(|e| e.to_string())?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let framing = Framing::of(settings.hdlc);
    let mut decoder = Decoder::new(framing);
    let ask_dns = !settings.dns.iter().any(IpAddr::is_ipv4);
    let mut ppp = Ppp::new(magic(), mru, reply.address_v4, ask_dns);
    let mut v6 = (want_v6 && settings.ipv6).then(|| Ipv6cp::new(interface_id(reply.address_v6)));
    let ip = negotiate(
        &mut ppp,
        &mut v6,
        &mut reader,
        &mut writer,
        &mut decoder,
        framing,
    )
    .await?;
    let ipv6 = match (&v6, reply.address_v6) {
        (Some(_), Some(address)) => Some(address),
        (Some(_), None) => {
            warn!("IPv6 came up but the server named no IPv6 address; using IPv4 only");
            v6 = None;
            None
        }
        _ => None,
    };
    Ok(Link {
        reader,
        writer,
        framing,
        decoder,
        ppp,
        v6,
        ip,
        ipv6,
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

/// What one PPP frame from the server asks for.
#[derive(Default)]
struct Handled {
    send: Vec<Vec<u8>>,
    deliver: Vec<Vec<u8>>,
    up: Option<IpConfig>,
    down: Option<String>,
}

/// Hands one frame to IPv6CP (while it runs) or to LCP/IPCP.
fn handle(frame: &[u8], ppp: &mut Ppp, v6: &mut Option<Ipv6cp>) -> Result<Handled, String> {
    let mut out = Handled::default();
    if let Some(v) = v6
        && let Some((PROTO_IPV6CP, body)) = framing::protocol(frame)
    {
        out.send = v.receive(body).map_err(|e| e.to_string())?;
        return Ok(out);
    }
    for event in ppp.receive(frame).map_err(|e| e.to_string())? {
        match event {
            Event::Send(p) => out.send.push(p),
            Event::Deliver(ip) => out.deliver.push(ip),
            Event::Up(ip) => out.up = Some(ip),
            Event::Down(reason) => out.down = Some(reason),
        }
    }
    Ok(out)
}

async fn send_all<W: AsyncWrite>(
    writer: &mut WriteHalf<W>,
    framing: Framing,
    frames: &[Vec<u8>],
) -> Result<(), String> {
    for frame in frames {
        writer
            .write_all(&framing.encode(frame))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn sends(events: Vec<Event>) -> Vec<Vec<u8>> {
    events
        .into_iter()
        .filter_map(|e| match e {
            Event::Send(p) => Some(p),
            _ => None,
        })
        .collect()
}

/// Runs LCP and IPCP until IPv4 is up, then IPv6CP for a moment (when asked for). `v6` is
/// cleared when IPv6 did not come up.
async fn negotiate<S: AsyncRead + AsyncWrite>(
    ppp: &mut Ppp,
    v6: &mut Option<Ipv6cp>,
    reader: &mut ReadHalf<S>,
    writer: &mut WriteHalf<S>,
    decoder: &mut Decoder,
    framing: Framing,
) -> Result<IpConfig, String> {
    send_all(writer, framing, &sends(ppp.start())).await?;
    let deadline = Instant::now() + STEP_TIMEOUT + STEP_TIMEOUT;
    let mut ip: Option<IpConfig> = None;
    let mut v6_deadline = deadline;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        if let Some(ip) = &ip {
            let settled = match v6 {
                None => true,
                Some(v) => v.is_open() || v.is_refused() || Instant::now() >= v6_deadline,
            };
            if settled {
                if v6.as_ref().is_some_and(|v| !v.is_open()) {
                    info!("IPv6 did not come up; using IPv4 only");
                    *v6 = None;
                }
                return Ok(ip.clone());
            }
        }
        let limit = if ip.is_some() { v6_deadline } else { deadline };
        let left = limit
            .checked_duration_since(Instant::now())
            .ok_or("the server did not complete PPP negotiation")?;
        match timeout(left.min(RETRANSMIT), reader.read(&mut buf)).await {
            Err(_) => {
                let mut again = sends(ppp.retransmit());
                if ip.is_some() {
                    again.extend(v6.as_mut().and_then(Ipv6cp::retransmit));
                }
                send_all(writer, framing, &again).await?;
            }
            Ok(Ok(0)) => {
                return Err("the server closed the tunnel (is the session still valid?)".into());
            }
            Ok(Ok(n)) => {
                decoder.feed(&buf[..n]);
                while let Some(frame) = decoder.next_frame().map_err(|e| e.to_string())? {
                    let handled = handle(&frame, ppp, v6)?;
                    send_all(writer, framing, &handled.send).await?;
                    if let Some(reason) = handled.down {
                        return Err(reason);
                    }
                    if let Some(up) = handled.up {
                        ip = Some(up);
                        if let Some(v) = v6.as_mut() {
                            send_all(writer, framing, &[v.start()]).await?;
                            v6_deadline = Instant::now() + IPV6_WAIT;
                        }
                    }
                }
            }
            Ok(Err(e)) => return Err(e.to_string()),
        }
    }
}

fn is_ipv6(packet: &[u8]) -> bool {
    packet.first().map(|b| b >> 4) == Some(6)
}

/// Forwards packets over the established PPP link until stopped or broken.
async fn ppp_loop<S: AsyncRead + AsyncWrite>(
    link: &mut Link<S>,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
) -> Ended {
    let mut buf = vec![0u8; 32 * 1024];
    let mut echo = tokio::time::interval(ECHO_INTERVAL);
    echo.tick().await;
    let mut last_rx = Instant::now();
    let framing = link.framing;
    loop {
        if *stop.borrow() {
            return Ended::Stopped;
        }
        tokio::select! {
            changed = stop.changed() => if changed.is_err() || *stop.borrow() {
                return Ended::Stopped;
            },
            packet = channels.from_system.recv() => match packet {
                Some(packet) if is_ipv6(&packet) && !link.v6.as_ref().is_some_and(Ipv6cp::is_open) => {}
                Some(packet) => {
                    let frame = framing.encode(&link.ppp.encode_ip(&packet));
                    if let Err(e) = link.writer.write_all(&frame).await {
                        return Ended::Lost(e.to_string());
                    }
                }
                None => return Ended::Lost(packets::INTERFACE_STOPPED.into()),
            },
            read = link.reader.read(&mut buf) => match read {
                Ok(0) => return Ended::Lost("the server closed the tunnel".into()),
                Ok(n) => {
                    last_rx = Instant::now();
                    link.decoder.feed(&buf[..n]);
                    loop {
                        let frame = match link.decoder.next_frame() {
                            Ok(Some(frame)) => frame,
                            Ok(None) => break,
                            Err(e) => return Ended::Lost(e.to_string()),
                        };
                        let handled = match handle(&frame, &mut link.ppp, &mut link.v6) {
                            Ok(handled) => handled,
                            Err(e) => {
                                warn!("dropped a PPP packet: {e}");
                                continue;
                            }
                        };
                        if let Err(e) = send_all(&mut link.writer, framing, &handled.send).await {
                            return Ended::Lost(e);
                        }
                        for packet in handled.deliver {
                            if channels.to_system.send(packet).await.is_err() {
                                return Ended::Lost(packets::INTERFACE_STOPPED.into());
                            }
                        }
                        if let Some(reason) = handled.down {
                            return Ended::Lost(reason);
                        }
                    }
                }
                Err(e) => return Ended::Lost(e.to_string()),
            },
            _ = echo.tick() => {
                if last_rx.elapsed() > DEAD_AFTER {
                    return Ended::Lost("the server stopped answering".into());
                }
                let probe = framing.encode(&link.ppp.echo_request());
                if let Err(e) = link.writer.write_all(&probe).await {
                    return Ended::Lost(e.to_string());
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use polytunnel_core::Secret;
    use polytunnel_f5::framing::protocol;
    use tokio::io::DuplexStream;
    use tokio::sync::mpsc;

    use super::*;

    fn ppp_packet(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0xff, 0x03];
        out.extend_from_slice(&protocol.to_be_bytes());
        out.push(code);
        out.push(id);
        out.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn settings(hdlc: bool, ipv6: bool) -> TunnelSettings {
        TunnelSettings {
            z: Secret::new("FAKE-z-0001"),
            session_id: Secret::new("FAKE-session-0001"),
            ipv4: true,
            ipv6,
            hdlc,
            dtls: false,
            idle_timeout_secs: Some(900),
            default_route: false,
            dns: vec!["2001:db8::53".parse().unwrap()],
            dns_suffixes: vec!["corp.example.com".into()],
            routes: vec![
                ("10.11.0.0".parse().unwrap(), 16),
                ("2001:db8:1::".parse().unwrap(), 48),
            ],
            exclude_routes: vec![],
        }
    }

    /// A scripted BIG-IP on the other end of a pipe: reads the tunnel request, answers `201`
    /// with the client's addresses, then speaks PPP in the framing the settings name: acks
    /// LCP, naks IPCP with DNS servers, acks IPv6CP, and echoes IP packets back.
    async fn fake_bigip(mut server: DuplexStream, framing: Framing, seen: mpsc::Sender<String>) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if server.read(&mut byte).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        let _ = seen.send(String::from_utf8_lossy(&head).into_owned()).await;
        server
            .write_all(
                b"HTTP/1.0 201 Created\r\nX-VPN-client-IP: 10.11.1.2\r\n\
                  X-VPN-client-IPv6: 2001:db8::2\r\nX-VPN-server-IP: 10.11.1.1\r\n\r\n",
            )
            .await
            .unwrap();
        let mut decoder = Decoder::new(framing);
        let mut buf = vec![0u8; 4096];
        let address = [10, 11, 1, 2];
        loop {
            let Ok(n) = server.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            decoder.feed(&buf[..n]);
            while let Ok(Some(frame)) = decoder.next_frame() {
                let Some((proto, body)) = protocol(&frame) else {
                    continue;
                };
                let (code, id) = (body.first().copied(), body.get(1).copied().unwrap_or(0));
                let reply: Vec<Vec<u8>> = match (proto, code) {
                    (0xc021, Some(1)) => vec![
                        ppp_packet(0xc021, 2, id, &body[4..]),
                        ppp_packet(0xc021, 1, 50, &[]),
                    ],
                    (0xc021, Some(5)) => vec![ppp_packet(0xc021, 6, id, &[])],
                    // Asked with the DNS servers it was told: acknowledged.
                    (0x8021, Some(1)) if body.windows(6).any(|w| w == [129, 6, 10, 0, 0, 53]) => {
                        vec![
                            ppp_packet(0x8021, 2, id, &body[4..]),
                            ppp_packet(0x8021, 1, 60, &[3, 6, 10, 11, 1, 1]),
                        ]
                    }
                    (0x8021, Some(1)) => {
                        let mut nak = vec![3, 6];
                        nak.extend_from_slice(&address);
                        nak.extend_from_slice(&[129, 6, 10, 0, 0, 53, 131, 6, 10, 0, 0, 54]);
                        vec![ppp_packet(0x8021, 3, id, &nak)]
                    }
                    (0x8057, Some(1)) => {
                        let mut theirs = vec![1, 10];
                        theirs.extend_from_slice(&[0x02, 0, 0, 0, 0, 0, 0, 0x01]);
                        vec![
                            ppp_packet(0x8057, 2, id, &body[4..]),
                            ppp_packet(0x8057, 1, 70, &theirs),
                        ]
                    }
                    // Echo IP packets back.
                    (0x0021 | 0x0057, _) => {
                        let mut echo = vec![0xff, 0x03];
                        echo.extend_from_slice(&proto.to_be_bytes());
                        echo.extend_from_slice(body);
                        vec![echo]
                    }
                    _ => vec![],
                };
                for r in reply {
                    if server.write_all(&framing.encode(&r)).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    async fn up_and_forward(hdlc: bool, ipv6: bool) {
        let framing = Framing::of(hdlc);
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (seen_tx, mut seen) = mpsc::channel(1);
        tokio::spawn(fake_bigip(server, framing, seen_tx));
        let settings = settings(hdlc, ipv6);
        let request = vpn::tunnel_request("vpn.example.com", &settings, ipv6, "laptop", "test");
        let mut link = start_link(client, &request, &settings, ipv6, MRU)
            .await
            .unwrap();
        let head = seen.recv().await.unwrap();
        assert!(
            head.starts_with("GET /myvpn?sess=FAKE-session-0001&"),
            "{head}"
        );
        assert!(head.contains(&format!("hdlc_framing={}", if hdlc { "yes" } else { "no" })));
        assert_eq!(link.ip.address, Ipv4Addr::new(10, 11, 1, 2));
        assert_eq!(
            link.ip.dns,
            vec![Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::new(10, 0, 0, 54)]
        );
        assert_eq!(link.ipv6, ipv6.then(|| "2001:db8::2".parse().unwrap()));
        let config = tunnel_config(&settings, &link.ip, link.ipv6, vec![]);
        assert_eq!(config.addresses.len(), if ipv6 { 2 } else { 1 });
        assert_eq!(config.routes.len(), if ipv6 { 2 } else { 1 });
        assert_eq!(config.dns_servers.len(), if ipv6 { 3 } else { 2 });

        let (out_tx, out_rx) = mpsc::channel(8);
        let (in_tx, mut in_rx) = mpsc::channel(8);
        let mut channels = Channels {
            from_system: out_rx,
            to_system: in_tx,
        };
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let ended = ppp_loop(&mut link, &mut channels, &mut stop_rx).await;
            (ended, link)
        });
        // Packets with control characters and flag bytes in them survive both framings.
        let v4 = vec![0x45, 0, 0, 20, 0x7e, 0x7d, 0x03, 0x11];
        out_tx.send(v4.clone()).await.unwrap();
        assert_eq!(in_rx.recv().await.unwrap(), v4);
        let v6 = vec![0x60, 0, 0, 0, 0x7e, 0, 0x3a, 0x40];
        out_tx.send(v6.clone()).await.unwrap();
        if ipv6 {
            assert_eq!(in_rx.recv().await.unwrap(), v6);
        }
        stop_tx.send(true).unwrap();
        let (ended, _link) = task.await.unwrap();
        assert_eq!(ended, Ended::Stopped);
    }

    #[tokio::test]
    async fn f5_framing_with_ipv6() {
        up_and_forward(false, true).await;
    }

    #[tokio::test]
    async fn hdlc_framing_ipv4_only() {
        up_and_forward(true, false).await;
    }

    #[tokio::test]
    async fn hdlc_framing_with_ipv6() {
        up_and_forward(true, true).await;
    }

    #[tokio::test]
    async fn a_refused_tunnel_is_an_ended_session() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let _ = server.read(&mut buf).await;
            let _ = server
                .write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let settings = settings(false, false);
        let request = vpn::tunnel_request("vpn.example.com", &settings, false, "pc", "test");
        let e = start_link(client, &request, &settings, false, MRU)
            .await
            .err()
            .unwrap();
        assert!(session_ended(&e), "{e}");
    }

    #[test]
    fn a_full_tunnel_and_the_settings_not_done_yet() {
        let ip = IpConfig {
            address: Ipv4Addr::new(10, 11, 1, 2),
            dns: vec![],
            mtu: 1400,
        };
        let mut full = settings(false, true);
        full.default_route = true;
        full.dns.push("192.0.2.53".parse().unwrap());
        let config = tunnel_config(&full, &ip, None, vec!["203.0.113.9".parse().unwrap()]);
        assert!(config.routes.is_empty() && config.is_full_tunnel());
        assert_eq!(
            config.dns_servers,
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()],
            "no IPv6 DNS without IPv6"
        );
        let mut v6_only = settings(false, true);
        v6_only.ipv4 = false;
        assert!(check_settings(&v6_only).unwrap_err().contains("IPv6 only"));
        assert!(check_settings(&settings(false, true)).is_ok());
        assert_eq!(
            interface_id(Some("2001:db8::a:b".parse().unwrap())),
            [0, 0, 0, 0, 0, 0xa, 0, 0xb]
        );
    }
}
