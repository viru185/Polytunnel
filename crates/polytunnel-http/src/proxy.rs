//! Reaching a VPN server through a proxy: HTTP `CONNECT`, or SOCKS5 (RFC 1928) with an
//! optional user name and password (RFC 1929). Blocking; the service hands the finished
//! stream to its async runtime.
//!
//! The proxy is told the server's *name* (unless the profile fixes an address), so networks
//! that only resolve names through their proxy still work.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use polytunnel_core::ipc::ProxyServer;
use polytunnel_core::options::ProxyKind;

/// Longest proxy answer header accepted.
const MAX_ANSWER: usize = 16 * 1024;

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

/// The proxy's addresses (DNS, unless it is an address already).
pub fn resolve(proxy: &ProxyServer) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = (proxy.host.as_str(), proxy.port)
        .to_socket_addrs()?
        .collect();
    if addrs.is_empty() {
        return Err(fail(format!("the proxy {} has no address", proxy.host)));
    }
    Ok(addrs)
}

/// Opens a connection to `host:port` through `proxy` (at `addrs`, or looked up), ready for
/// TLS.
pub fn connect(
    proxy: &ProxyServer,
    addrs: &[SocketAddr],
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let resolved;
    let addrs = if addrs.is_empty() {
        resolved = resolve(proxy)?;
        &resolved[..]
    } else {
        addrs
    };
    let mut last = fail("the proxy has no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(mut stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                let _ = stream.set_nodelay(true);
                handshake(&mut stream, proxy, host, port)?;
                stream.set_read_timeout(None)?;
                stream.set_write_timeout(None)?;
                return Ok(stream);
            }
            Err(e) => {
                last = fail(format!(
                    "cannot connect to the proxy {}:{} ({addr}): {e}",
                    proxy.host, proxy.port
                ));
            }
        }
    }
    Err(last)
}

/// Asks the proxy on `stream` for a tunnel to `host:port`.
pub fn handshake<S: Read + Write>(
    stream: &mut S,
    proxy: &ProxyServer,
    host: &str,
    port: u16,
) -> io::Result<()> {
    match proxy.kind {
        ProxyKind::Http => http_connect(stream, proxy, host, port),
        ProxyKind::Socks5 => socks5(stream, proxy, host, port),
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn http_connect<S: Read + Write>(
    stream: &mut S,
    proxy: &ProxyServer,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let target = authority(host, port);
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(login) = &proxy.login {
        let token = STANDARD.encode(format!("{}:{}", login.username, login.password.expose()));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    // Read the answer one byte at a time: nothing after its blank line may be consumed (the
    // server's TLS follows).
    let mut answer = Vec::new();
    let mut byte = [0u8; 1];
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() >= MAX_ANSWER {
            return Err(fail("the proxy's answer is too long"));
        }
        if stream.read(&mut byte)? == 0 {
            return Err(fail("the proxy closed the connection"));
        }
        answer.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&answer);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail("the proxy did not answer like an HTTP proxy"))?;
    match status {
        200..=299 => Ok(()),
        407 => Err(fail(if proxy.login.is_some() {
            "the proxy did not accept the user name and password"
        } else {
            "the proxy asks for a user name and password"
        })),
        _ => Err(fail(format!(
            "the proxy refused the connection to {target} ({})",
            text.lines().next().unwrap_or_default().trim()
        ))),
    }
}

fn socks5<S: Read + Write>(
    stream: &mut S,
    proxy: &ProxyServer,
    host: &str,
    port: u16,
) -> io::Result<()> {
    // Methods: no authentication, and user name and password when there is a login.
    let greeting: &[u8] = if proxy.login.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    stream.write_all(greeting)?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice)?;
    if choice[0] != 5 {
        return Err(fail("the proxy is not a SOCKS5 proxy"));
    }
    match (choice[1], &proxy.login) {
        (0, _) => {}
        (2, Some(login)) => {
            let (user, pass) = (
                login.username.as_bytes(),
                login.password.expose().as_bytes(),
            );
            if user.len() > 255 || pass.len() > 255 {
                return Err(fail("the proxy user name or password is too long"));
            }
            let mut auth = vec![1, user.len() as u8];
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth)?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status)?;
            if status[1] != 0 {
                return Err(fail("the proxy did not accept the user name and password"));
            }
        }
        (2, None) => return Err(fail("the proxy asks for a user name and password")),
        _ => {
            return Err(fail(
                "the proxy accepts none of Polytunnel's sign-in methods",
            ));
        }
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(fail("the server name is too long for SOCKS5"));
            }
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(fail("the proxy's answer is not SOCKS5"));
    }
    if head[1] != 0 {
        let why = match head[1] {
            2 => "not allowed by its rules",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "timed out",
            _ => "failure",
        };
        return Err(fail(format!(
            "the proxy could not reach {} ({why})",
            authority(host, port)
        )));
    }
    // The bound address, which nothing here needs.
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            usize::from(len[0]) + 2
        }
        _ => return Err(fail("the proxy's answer is not SOCKS5")),
    };
    let mut skip = vec![0u8; rest];
    stream.read_exact(&mut skip)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use polytunnel_core::Secret;
    use polytunnel_core::ipc::ProxyLogin;

    use super::*;

    fn proxy(kind: ProxyKind, port: u16, login: bool) -> ProxyServer {
        ProxyServer {
            kind,
            host: "127.0.0.1".into(),
            port,
            login: login.then(|| ProxyLogin {
                username: "a.user".into(),
                password: Secret::new(["not", "real"].join("-")),
            }),
        }
    }

    /// A one-connection fake proxy: `serve` answers the handshake, then whatever arrives is
    /// echoed back after "hello ".
    fn fake(serve: fn(&mut TcpStream) -> bool) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            if serve(&mut stream) {
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).unwrap();
                stream.write_all(b"hello ").unwrap();
                stream.write_all(&buf).unwrap();
            }
        });
        (port, handle)
    }

    fn read_head(stream: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    fn talk(mut stream: TcpStream) -> String {
        stream.write_all(b"world").unwrap();
        let mut out = [0u8; 11];
        stream.read_exact(&mut out).unwrap();
        String::from_utf8(out.to_vec()).unwrap()
    }

    #[test]
    fn http_connect_with_a_login() {
        let (port, handle) = fake(|s| {
            let head = read_head(s);
            assert!(
                head.starts_with("CONNECT vpn.example.com:443 HTTP/1.1\r\n"),
                "{head}"
            );
            let basic = STANDARD.encode(format!("a.user:{}", ["not", "real"].join("-")));
            assert!(head.contains(&format!("Proxy-Authorization: Basic {basic}\r\n")));
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            true
        });
        let stream = connect(
            &proxy(ProxyKind::Http, port, true),
            &[],
            "vpn.example.com",
            443,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(talk(stream), "hello world");
        handle.join().unwrap();
    }

    #[test]
    fn http_proxies_that_refuse_say_why() {
        let (port, handle) = fake(|s| {
            read_head(s);
            s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .unwrap();
            false
        });
        let e = connect(
            &proxy(ProxyKind::Http, port, false),
            &[],
            "vpn.example.com",
            443,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(e.to_string().contains("asks for a user name"), "{e}");
        handle.join().unwrap();
        let (port, handle) = fake(|s| {
            let head = read_head(s);
            assert!(head.starts_with("CONNECT [2001:db8::1]:10443 "), "{head}");
            s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
            false
        });
        let e = connect(
            &proxy(ProxyKind::Http, port, false),
            &[],
            "2001:db8::1",
            10443,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(e.to_string().contains("403 Forbidden"), "{e}");
        handle.join().unwrap();
    }

    #[test]
    fn socks5_with_a_login_and_a_name() {
        let (port, handle) = fake(|s| {
            let mut greeting = [0u8; 4];
            s.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 2, 0, 2]);
            s.write_all(&[5, 2]).unwrap();
            let mut auth = [0u8; 2 + 6 + 1 + 8];
            s.read_exact(&mut auth).unwrap();
            assert_eq!(&auth[..8], b"\x01\x06a.user");
            assert_eq!(&auth[9..], ["not", "real"].join("-").as_bytes());
            s.write_all(&[1, 0]).unwrap();
            let mut request = [0u8; 5 + 15 + 2];
            s.read_exact(&mut request).unwrap();
            assert_eq!(&request[..5], &[5, 1, 0, 3, 15]);
            assert_eq!(&request[5..20], b"vpn.example.com");
            assert_eq!(&request[20..], &443u16.to_be_bytes());
            s.write_all(&[5, 0, 0, 1, 192, 0, 2, 1, 0, 80]).unwrap();
            true
        });
        let stream = connect(
            &proxy(ProxyKind::Socks5, port, true),
            &[],
            "vpn.example.com",
            443,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(talk(stream), "hello world");
        handle.join().unwrap();
    }

    #[test]
    fn socks5_refusals_and_addresses() {
        let (port, handle) = fake(|s| {
            let mut greeting = [0u8; 3];
            s.read_exact(&mut greeting).unwrap();
            s.write_all(&[5, 0]).unwrap();
            let mut request = [0u8; 4 + 4 + 2];
            s.read_exact(&mut request).unwrap();
            assert_eq!(&request[..8], &[5, 1, 0, 1, 198, 51, 100, 7]);
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            false
        });
        let e = connect(
            &proxy(ProxyKind::Socks5, port, false),
            &[],
            "198.51.100.7",
            443,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(e.to_string().contains("connection refused"), "{e}");
        handle.join().unwrap();
    }
}
