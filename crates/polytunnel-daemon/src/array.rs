//! The Array Networks tunnel engine (experimental).
//!
//! 1. Open TLS and start the tunnel with the session's cookies (`GET /vpntunnel`), then read
//!    the tunnel's options and its network settings (two JSON answers).
//! 2. Create the TUN device and apply the network plan (journaled).
//! 3. IP packets go back to back over TLS; the server's control packets are taken and
//!    dropped. When the server names a keepalive interval, a keepalive goes out after that
//!    long without anything from the server, and twice that long means the tunnel is gone.
//! 4. A dropped TLS connection is opened again with the same session for as long as the
//!    profile says; a server that no longer takes the session ends the connection.
//! 5. On disconnect: close the tunnel, log out, roll the network changes back.
//!
//! TLS only: the server's UDP ("speed") tunnel is not used.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use polytunnel_array::tunnel::{
    self, AnswerReader, Decoder, Item, NetworkSettings, TunnelOptions as ArrayOptions,
};
use polytunnel_core::http::Transport;
use polytunnel_core::ipc::ArrayConnect;
use polytunnel_net::journal::Journal;
use polytunnel_net::system::System;
use polytunnel_net::{Prefix, TunnelConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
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

/// Used when the profile names none (the server sends no MTU).
const DEFAULT_MTU: u16 = 1400;
/// The longest tunnel answer read.
const MAX_HEAD: usize = 16 * 1024;
/// The longest body after the tunnel answer that is read and set aside.
const MAX_BODY: usize = 64 * 1024;
/// How often the keepalive timer is looked at.
const TICK: Duration = Duration::from_secs(1);
/// Logging out of a server that no longer answers must not hold up the disconnect.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);
/// The server no longer takes the session (signing in again is the only way back).
const SESSION_GONE: &str = "no longer accepts this session";

/// Runs one Array connection until it is stopped or fails. Always cleans up.
pub async fn run(c: ArrayConnect, status: StatusCell, mut stop: watch::Receiver<bool>) {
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
pub fn tunnel_config(settings: &NetworkSettings, mtu: u16, servers: Vec<IpAddr>) -> TunnelConfig {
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
        mtu,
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
    /// What came after the settings: the start of the packet stream.
    rest: Vec<u8>,
    options: ArrayOptions,
    settings: NetworkSettings,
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

/// Reads one settings answer into `reader`.
async fn read_answer<S: AsyncRead + Unpin>(
    stream: &mut S,
    reader: &mut AnswerReader,
) -> Result<serde_json::Value, String> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        if let Some(value) = reader.answer().map_err(|e| e.to_string())? {
            return Ok(value);
        }
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the server closed the connection before sending the settings".into());
        }
        reader.feed(&buf[..n]);
    }
}

/// Starts the tunnel on an open TLS connection: the request, then both settings exchanges.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    c: &ArrayConnect,
    client_id: &str,
) -> Result<Opened<S>, String> {
    let authority = c.server.trim_start_matches("https://");
    let request =
        tunnel::tunnel_request(authority, &c.cookies, &c.user_agent, client_id, &c.computer);
    stream
        .write_all(&request)
        .await
        .map_err(|e| e.to_string())?;
    let head = timeout(STEP_TIMEOUT, read_head(&mut stream))
        .await
        .map_err(|_| "the server did not answer the tunnel request".to_string())??;
    let body = tunnel::check_tunnel_response(&head).map_err(|e| e.to_string())?;
    if body > MAX_BODY {
        return Err("the server's answer to the tunnel request is too long".into());
    }
    let mut skipped = vec![0u8; body];
    timeout(STEP_TIMEOUT, stream.read_exact(&mut skipped))
        .await
        .map_err(|_| "the server did not finish its answer".to_string())?
        .map_err(|e| e.to_string())?;

    let mut reader = AnswerReader::default();
    stream
        .write_all(&tunnel::OPTIONS_REQUEST)
        .await
        .map_err(|e| e.to_string())?;
    let options = timeout(STEP_TIMEOUT, read_answer(&mut stream, &mut reader))
        .await
        .map_err(|_| "the server did not send the tunnel's options".to_string())??;
    let options = tunnel::parse_options(&options).map_err(|e| e.to_string())?;
    stream
        .write_all(&tunnel::NETWORK_REQUEST)
        .await
        .map_err(|e| e.to_string())?;
    let settings = timeout(STEP_TIMEOUT, read_answer(&mut stream, &mut reader))
        .await
        .map_err(|_| "the server did not send the network settings".to_string())??;
    let settings = tunnel::parse_network(&settings).map_err(|e| e.to_string())?;
    if options.speed_tunnel {
        info!("the server offers its UDP tunnel; Polytunnel uses TLS");
    }
    Ok(Opened {
        stream,
        rest: reader.into_rest(),
        options,
        settings,
    })
}

async fn open_tunnel(
    c: &ArrayConnect,
    addrs: &[SocketAddr],
    client_id: &str,
) -> Result<Opened<Tls>, String> {
    let (host, port) = host_port(&c.server);
    let tls = dial_tls(&host, port, addrs, c.server_cert.as_ref(), &c.options).await?;
    handshake(tls, c, client_id).await
}

async fn connect_and_run(
    c: &ArrayConnect,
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
    // One id for this connection, the same when the tunnel comes back.
    let client_id = tunnel::client_id().map_err(|e| e.to_string())?;

    let opened = match until_stopped(stop, open_tunnel(c, &addrs, &client_id)).await {
        Some(opened) => opened?,
        None => return Ok(()),
    };
    if opened.settings.address.is_none() {
        return Err("the server gave the tunnel no address".into());
    }
    let mtu = c.options.mtu.unwrap_or(DEFAULT_MTU);
    let mut config = tunnel_config(&opened.settings, mtu, server_ips);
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
        &client_id,
        &mut channels,
        stop,
        status,
        &addresses,
    )
    .await;
    drop(channels);
    pump.stop();

    let pinned = reach(c.server_cert, &c.options, &host, &addrs);
    let request = polytunnel_array::login::logout_request(&c.server, &c.cookies, &c.user_agent);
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
    c: &ArrayConnect,
    first: Opened<Tls>,
    addrs: &[SocketAddr],
    client_id: &str,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
    status: &StatusCell,
    addresses: &[String],
) -> Result<(), String> {
    let (host, _) = host_port(&c.server);
    let server_ip = addrs.first().map(SocketAddr::ip);
    let proxied = c.options.proxy.is_some();
    let address = first.settings.address;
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
                match until_stopped(stop, open_tunnel(c, addrs, client_id)).await {
                    None => return Ok(()),
                    Some(Ok(opened)) => opened,
                    Some(Err(e)) if e.contains(SESSION_GONE) => return Err(e),
                    Some(Err(e)) => {
                        warn!("reconnecting did not work yet: {e}");
                        continue;
                    }
                }
            }
        };
        if opened.settings.address.is_some() && opened.settings.address != address {
            return Err(
                "the server gave the tunnel a different address; connect again".to_string(),
            );
        }
        set(
            status,
            connected_status(
                status,
                &c.profile,
                &host,
                server_ip.filter(|_| !proxied).map(|ip| ip.to_string()),
                addresses.to_vec(),
                "tls",
                None,
            ),
        );
        attempt = 0;
        let keepalive = Duration::from_secs(u64::from(opened.options.keepalive_secs));
        let decoder = Decoder::new(opened.rest);
        match tunnel_loop(opened.stream, decoder, keepalive, channels, stop).await {
            Ended::Stopped => return Ok(()),
            Ended::Lost(e) => {
                warn!("the tunnel dropped ({e}); bringing it back");
                lost = Some((Instant::now(), e));
            }
        }
    }
}

/// Exchanges packets over TLS until stopped or broken. `keepalive`: quiet this long and a
/// keepalive goes out; twice as long and the tunnel is gone (zero: neither).
async fn tunnel_loop<S: AsyncRead + AsyncWrite>(
    stream: S,
    mut decoder: Decoder,
    keepalive: Duration,
    channels: &mut Channels,
    stop: &mut watch::Receiver<bool>,
) -> Ended {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = vec![0u8; 32 * 1024];
    let mut tick = tokio::time::interval(TICK);
    tick.tick().await;
    let mut last_rx = tokio::time::Instant::now();
    let mut last_keepalive = last_rx;
    // Whatever arrived together with the settings.
    let mut pending = true;
    let ended = loop {
        if *stop.borrow() {
            break Ended::Stopped;
        }
        if std::mem::take(&mut pending)
            && let Err(e) = deliver(&mut decoder, channels).await
        {
            break e;
        }
        tokio::select! {
            changed = stop.changed() => if changed.is_err() || *stop.borrow() {
                break Ended::Stopped;
            },
            packet = channels.from_system.recv() => match packet {
                // The tunnel has no IPv6 address.
                Some(packet) if packet.first().map(|b| b >> 4) != Some(4) => {}
                Some(packet) => {
                    if let Err(e) = writer.write_all(&packet).await {
                        break Ended::Lost(e.to_string());
                    }
                }
                None => break Ended::Lost(packets::INTERFACE_STOPPED.into()),
            },
            read = reader.read(&mut buf) => match read {
                Ok(0) => break Ended::Lost("the server closed the tunnel".into()),
                Ok(n) => {
                    last_rx = tokio::time::Instant::now();
                    decoder.feed(&buf[..n]);
                    pending = true;
                }
                Err(e) => break Ended::Lost(e.to_string()),
            },
            _ = tick.tick(), if !keepalive.is_zero() => {
                let now = tokio::time::Instant::now();
                let quiet = now - last_rx;
                if quiet > keepalive * 2 {
                    break Ended::Lost("the server stopped answering".into());
                }
                if quiet >= keepalive && now - last_keepalive >= keepalive {
                    if let Err(e) = writer.write_all(&tunnel::KEEPALIVE).await {
                        break Ended::Lost(e.to_string());
                    }
                    last_keepalive = now;
                }
            },
        }
    };
    if matches!(ended, Ended::Stopped) {
        let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
    }
    ended
}

/// Hands every whole packet the decoder holds to the system.
async fn deliver(decoder: &mut Decoder, channels: &mut Channels) -> Result<(), Ended> {
    loop {
        match decoder.next_item() {
            Ok(None) => return Ok(()),
            Ok(Some(Item::Packet(packet))) => {
                if channels.to_system.send(packet).await.is_err() {
                    return Err(Ended::Lost(packets::INTERFACE_STOPPED.into()));
                }
            }
            Ok(Some(Item::Ipv6(_))) => {}
            Ok(Some(Item::Control(kind))) => {
                if kind != 1 {
                    info!("ignoring control packet {kind} from the server");
                }
            }
            Err(e) => return Err(Ended::Lost(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use polytunnel_core::Secret;
    use polytunnel_core::ipc::TunnelOptions;
    use tokio::sync::mpsc;

    use super::*;

    fn request() -> ArrayConnect {
        ArrayConnect {
            profile: "branch".into(),
            server: "https://vpn.example.com".into(),
            cookies: Secret::new("ANsession01=FAKE"),
            server_cert: None,
            computer: "laptop".into(),
            user_agent: "UA".into(),
            options: TunnelOptions::default(),
        }
    }

    fn answer(json: &str) -> Vec<u8> {
        let mut out = vec![0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(json.as_bytes());
        out
    }

    fn packet(len: u16, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; usize::from(len)];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[9] = 17;
        p
    }

    #[tokio::test]
    async fn the_handshake_against_a_fake_server() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let head = read_head(&mut theirs).await.unwrap();
            assert!(head.starts_with("GET /vpntunnel HTTP/1.1\r\nHost: vpn.example.com\r\n"));
            assert!(head.contains("\r\nCookie: ANsession01=FAKE\r\n"));
            assert!(head.contains("\r\nclientid: ID-1\r\n"));
            theirs
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\nok\r\n")
                .await
                .unwrap();
            let mut request = [0u8; 16];
            theirs.read_exact(&mut request).await.unwrap();
            assert_eq!(request, tunnel::OPTIONS_REQUEST);
            // The answer in two pieces.
            let first = answer(r#"{"allow_speed_tunnel": 0, "keepalive_interval": 20}"#);
            theirs.write_all(&first[..20]).await.unwrap();
            theirs.write_all(&first[20..]).await.unwrap();
            let mut request = [0u8; 48];
            theirs.read_exact(&mut request).await.unwrap();
            assert_eq!(request, tunnel::NETWORK_REQUEST);
            let mut second = answer(
                r#"{"client_ipv4": 673059850, "client_ipv4_mask": 16777215,
                   "include_network_resource": {"ipv4": [{"ip": 10, "mask": 255}]},
                   "exclude_network_resource": {"ipv4": [{"ip": 0, "mask": 0}]},
                   "dns_servers": [{"ipv4": [889192458]}],
                   "search_domains": ["corp.example.com"]}"#,
            );
            second.push(0);
            second.extend(packet(20, 3));
            theirs.write_all(&second).await.unwrap();
        });
        let opened = handshake(ours, &request(), "ID-1").await.unwrap();
        server.await.unwrap();
        assert_eq!(opened.options.keepalive_secs, 20);
        assert_eq!(opened.rest, packet(20, 3));
        let config = tunnel_config(&opened.settings, 1400, vec!["203.0.113.7".parse().unwrap()]);
        assert_eq!(config.addresses, vec!["10.20.30.40/32".parse().unwrap()]);
        assert_eq!(config.routes, vec!["10.0.0.0/8".parse().unwrap()]);
        assert!(
            config.exclude_routes.is_empty(),
            "0.0.0.0/0 is not excluded"
        );
        assert_eq!(
            config.dns_servers,
            vec!["10.0.0.53".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(config.dns_domains, vec!["corp.example.com"]);
    }

    #[tokio::test]
    async fn a_session_the_server_refuses_is_gone() {
        let (ours, mut theirs) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = read_head(&mut theirs).await;
            theirs
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /prx/000/http/localhost/cookietest\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let e = handshake(ours, &request(), "ID-1").await.err().unwrap();
        assert!(e.contains(SESSION_GONE), "{e}");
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

    #[tokio::test]
    async fn packets_both_ways_and_control_packets_dropped() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let (mut ch, system_out, mut system_in) = channels();
        let (stop_tx, mut stop) = watch::channel(false);
        let task = tokio::spawn(async move {
            tunnel_loop(
                ours,
                Decoder::new(packet(20, 1)),
                Duration::ZERO,
                &mut ch,
                &mut stop,
            )
            .await
        });
        assert_eq!(system_in.recv().await.unwrap(), packet(20, 1));
        // A control packet, then a packet cut in two.
        let mut control = tunnel::KEEPALIVE.to_vec();
        control[13] = 3;
        theirs.write_all(&control).await.unwrap();
        let p = packet(40, 2);
        theirs.write_all(&p[..7]).await.unwrap();
        theirs.write_all(&p[7..]).await.unwrap();
        assert_eq!(system_in.recv().await.unwrap(), p);

        system_out.send(vec![0x60, 0, 0, 0]).await.unwrap(); // IPv6: not carried
        system_out.send(packet(20, 9)).await.unwrap();
        let mut sent = [0u8; 20];
        theirs.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent.to_vec(), packet(20, 9));

        stop_tx.send(true).unwrap();
        assert_eq!(task.await.unwrap(), Ended::Stopped);
    }

    #[tokio::test(start_paused = true)]
    async fn keepalives_and_a_silent_server() {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let (mut ch, _system_out, _system_in) = channels();
        let (_stop_tx, mut stop) = watch::channel(false);
        let task = tokio::spawn(async move {
            tunnel_loop(
                ours,
                Decoder::default(),
                Duration::from_secs(10),
                &mut ch,
                &mut stop,
            )
            .await
        });
        let mut keepalive = [0u8; 20];
        theirs.read_exact(&mut keepalive).await.unwrap();
        assert_eq!(keepalive, tunnel::KEEPALIVE);
        assert_eq!(
            task.await.unwrap(),
            Ended::Lost("the server stopped answering".into())
        );
    }
}
