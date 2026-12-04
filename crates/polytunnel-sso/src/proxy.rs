//! A small HTTP CONNECT proxy on 127.0.0.1 for the sign-in window while the kill switch holds
//! traffic.
//!
//! The kill switch lets this program out, but not the web view's own processes
//! (`msedgewebview2.exe`), so the web view is pointed at this proxy and the connections are made
//! from here. Allowing `msedgewebview2.exe` instead would let every WebView2 app out while traffic
//! is held. The proxy tunnels HTTPS only (the allowed port) and lives only as long as the window;
//! the operating system never learns about it, so other programs don't use it by accident.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::Duration;

/// The longest request head accepted.
const MAX_HEAD: u64 = 8 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts the proxy on a free loopback port, tunnelling only to `allowed_port`; returns its
/// address.
pub fn start(allowed_port: u16) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let address = listener.local_addr()?;
    thread::Builder::new().name("proxy".into()).spawn(move || {
        for client in listener.incoming().flatten() {
            let _ = thread::Builder::new()
                .name("proxy-connection".into())
                .spawn(move || {
                    if let Err(e) = handle(client, allowed_port) {
                        eprintln!("polytunnel-sso: proxy: {e}");
                    }
                });
        }
    })?;
    Ok(address)
}

/// The host and port of a `CONNECT host:port HTTP/1.x` request line, or the status to refuse
/// it with.
fn connect_target(request_line: &str, allowed_port: u16) -> Result<(String, u16), &'static str> {
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("400 Bad Request");
    };
    if method != "CONNECT" {
        return Err("405 Method Not Allowed");
    }
    if !version.starts_with("HTTP/1.") {
        return Err("400 Bad Request");
    }
    let (host, port) = target.rsplit_once(':').ok_or("400 Bad Request")?;
    let port: u16 = port.parse().map_err(|_| "400 Bad Request")?;
    if port != allowed_port {
        return Err("403 Forbidden");
    }
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return Err("400 Bad Request");
    }
    Ok((host.to_string(), port))
}

fn handle(mut client: TcpStream, allowed_port: u16) -> io::Result<()> {
    client.set_read_timeout(Some(HEAD_TIMEOUT))?;
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    reader
        .by_ref()
        .take(MAX_HEAD)
        .read_line(&mut request_line)?;
    // The headers, up to the empty line; their contents don't matter.
    let mut read = request_line.len() as u64;
    loop {
        let mut line = String::new();
        let n = reader.by_ref().take(MAX_HEAD).read_line(&mut line)?;
        read += n as u64;
        if n == 0 || line.trim_end().is_empty() {
            break;
        }
        if read > MAX_HEAD {
            return refuse(&mut client, "431 Request Header Fields Too Large");
        }
    }
    let (host, port) = match connect_target(request_line.trim_end(), allowed_port) {
        Ok(target) => target,
        Err(status) => return refuse(&mut client, status),
    };
    let Some(mut server) = dial(&host, port) else {
        return refuse(&mut client, "502 Bad Gateway");
    };
    #[cfg(debug_assertions)]
    eprintln!("polytunnel-sso (debug): proxy: tunnel to {host}:{port}");
    client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    client.set_read_timeout(None)?;
    // Whatever the client sent right after the head (its TLS hello) is already buffered.
    server.write_all(reader.buffer())?;
    pump(client, server);
    Ok(())
}

fn refuse(client: &mut TcpStream, status: &str) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn dial(host: &str, port: u16) -> Option<TcpStream> {
    (host, port)
        .to_socket_addrs()
        .ok()?
        .find_map(|address| TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).ok())
}

/// Copies both ways until either side closes.
fn pump(client: TcpStream, server: TcpStream) {
    let (Ok(mut client_in), Ok(mut server_out)) = (client.try_clone(), server.try_clone()) else {
        return;
    };
    let upstream = thread::spawn(move || {
        let _ = io::copy(&mut client_in, &mut server_out);
        let _ = server_out.shutdown(Shutdown::Write);
    });
    let (mut server_in, mut client_out) = (server, client);
    let _ = io::copy(&mut server_in, &mut client_out);
    let _ = client_out.shutdown(Shutdown::Write);
    let _ = upstream.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connect_to_the_allowed_port_is_tunnelled() {
        assert_eq!(
            connect_target("CONNECT login.example.com:443 HTTP/1.1", 443),
            Ok(("login.example.com".into(), 443))
        );
        assert_eq!(
            connect_target("CONNECT [2001:db8::1]:443 HTTP/1.1", 443),
            Ok(("2001:db8::1".into(), 443))
        );
        assert_eq!(
            connect_target("GET http://example.com/ HTTP/1.1", 443),
            Err("405 Method Not Allowed")
        );
        assert_eq!(
            connect_target("CONNECT example.com:22 HTTP/1.1", 443),
            Err("403 Forbidden")
        );
        for bad in [
            "",
            "CONNECT",
            "CONNECT example.com HTTP/1.1",
            "CONNECT :443 HTTP/1.1",
            "CONNECT example.com:443 SPDY/3",
            "CONNECT example.com:443 HTTP/1.1 extra",
        ] {
            assert_eq!(connect_target(bad, 443), Err("400 Bad Request"), "{bad}");
        }
    }

    #[test]
    fn it_listens_on_loopback_only() {
        assert!(start(443).expect("start the proxy").ip().is_loopback());
    }

    /// A one-connection echo server; returns its port.
    fn echo_server() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut copy = conn.try_clone().unwrap();
            let _ = io::copy(&mut conn, &mut copy);
        });
        port
    }

    fn head_reply(conn: &mut TcpStream) -> String {
        let mut reader = BufReader::new(conn.try_clone().unwrap());
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim_end().is_empty() {
                break;
            }
        }
        status
    }

    #[test]
    fn a_connect_request_is_tunnelled_both_ways() {
        let target = echo_server();
        let proxy = start(target).expect("start the proxy");
        let mut conn = TcpStream::connect(proxy).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            conn,
            "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n"
        )
        .unwrap();
        assert!(head_reply(&mut conn).starts_with("HTTP/1.1 200"));
        conn.write_all(b"hello through the tunnel").unwrap();
        let mut back = [0u8; 24];
        conn.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello through the tunnel");
    }

    #[test]
    fn other_requests_are_refused() {
        let proxy = start(443).expect("start the proxy");
        let mut conn = TcpStream::connect(proxy).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            conn,
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
        )
        .unwrap();
        assert!(head_reply(&mut conn).starts_with("HTTP/1.1 405"));
    }
}
