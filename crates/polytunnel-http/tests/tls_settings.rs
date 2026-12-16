//! A profile's TLS settings and proxy against a local server whose certificate comes from
//! its own test CA (like an organization's internal CA): trusting that CA, sending a
//! different server name, going through an HTTP proxy, and presenting a client certificate.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use polytunnel_core::Secret;
use polytunnel_core::http::{Request, Transport};
use polytunnel_core::ipc::{ClientIdentity, ProxyServer, TlsSettings};
use polytunnel_core::options::ProxyKind;
use polytunnel_http::{Reach, UreqTransport};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;

struct TestCa {
    ca_pem: String,
    server_port: u16,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    client_cert_pem: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    client_key_pem: String,
}

/// A CA, a server certificate for `vpn.example.test` and a client certificate it signed; and
/// an HTTPS server with that certificate that answers "hello" (asking for a client
/// certificate signed by the CA when `client_auth`).
fn ca_and_server(client_auth: bool) -> TestCa {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Polytunnel Test CA");
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let server_cert = CertificateParams::new(vec!["vpn.example.test".to_string()])
        .unwrap()
        .signed_by(&server_key, &ca)
        .unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "a.user");
    let client_cert = client_params.signed_by(&client_key, &ca).unwrap();

    // rustls 0.23.48 deprecated its ring provider for lacking post-quantum key exchange;
    // Polytunnel stays on ring rather than adding aws-lc-rs and its C build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap();
    let builder = if client_auth {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap(),
        )
    } else {
        builder.with_no_client_auth()
    };
    let config = Arc::new(
        builder
            .with_single_cert(
                vec![server_cert.der().clone(), ca.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let config = config.clone();
            thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => return,
                    }
                }
                let agent = String::from_utf8_lossy(&request)
                    .lines()
                    .find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.eq_ignore_ascii_case("user-agent")
                            .then(|| value.trim().to_string())
                    })
                    .unwrap_or_default();
                let body = format!("hello {agent}");
                let _ = tls.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    TestCa {
        ca_pem: ca.pem(),
        server_port,
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
    }
}

fn get(reach: &Reach, url: &str) -> Result<String, String> {
    let mut request = Request::get(url.to_string());
    request
        .headers
        .push(("User-Agent".into(), "Protocol/1.0".into()));
    UreqTransport::reach(reach)
        .send(&request)
        .map(|r| r.body)
        .map_err(|e| e.0)
}

fn fixed() -> Option<(String, Vec<std::net::IpAddr>)> {
    Some((
        "vpn.example.test".into(),
        vec!["127.0.0.1".parse().unwrap()],
    ))
}

#[test]
fn the_organizations_ca_and_a_server_name() {
    let ca = ca_and_server(false);
    let url = format!("https://vpn.example.test:{}/", ca.server_port);
    let trusted = TlsSettings {
        ca_pem: Some(ca.ca_pem.clone()),
        ca_only: true,
        ..Default::default()
    };
    let reach = Reach {
        tls: trusted.clone(),
        server: fixed(),
        user_agent: Some("Mozilla/5.0 test".into()),
        ..Default::default()
    };
    assert_eq!(get(&reach, &url).unwrap(), "hello Mozilla/5.0 test");
    // Without the CA, the system does not trust the server.
    let untrusted = Reach {
        server: fixed(),
        ..Default::default()
    };
    assert!(get(&untrusted, &url).is_err());
    // An address in the URL, and the server's name sent instead.
    let by_address = Reach {
        tls: TlsSettings {
            sni: Some("vpn.example.test".into()),
            ..trusted.clone()
        },
        ..Default::default()
    };
    let at_ip = format!("https://127.0.0.1:{}/", ca.server_port);
    assert_eq!(get(&by_address, &at_ip).unwrap(), "hello Protocol/1.0");
    // A name the certificate doesn't carry is refused.
    let wrong_name = Reach {
        tls: TlsSettings {
            sni: Some("other.example.test".into()),
            ..trusted
        },
        ..Default::default()
    };
    assert!(get(&wrong_name, &at_ip).is_err());
}

/// A one-connection-at-a-time HTTP CONNECT proxy that sends `vpn.example.test` to the local
/// server and refuses anything else.
fn connect_proxy() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut client in listener.incoming().flatten() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let target = head
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let Some(port) = target
                .strip_prefix("vpn.example.test:")
                .and_then(|p| p.parse::<u16>().ok())
            else {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
                continue;
            };
            let server = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            let (mut a, mut b) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            thread::spawn(move || {
                let _ = std::io::copy(&mut a, &mut b);
            });
            let (mut a, mut b) = (server, client);
            thread::spawn(move || {
                let _ = std::io::copy(&mut a, &mut b);
                let _ = b.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    port
}

#[test]
fn through_an_http_proxy_by_name() {
    let ca = ca_and_server(false);
    let proxy_port = connect_proxy();
    // `.test` names never resolve: only the proxy can reach the server by its name.
    let reach = Reach {
        tls: TlsSettings {
            ca_pem: Some(ca.ca_pem.clone()),
            ..Default::default()
        },
        proxy: Some(ProxyServer {
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: proxy_port,
            login: None,
        }),
        ..Default::default()
    };
    let url = format!("https://vpn.example.test:{}/", ca.server_port);
    assert_eq!(get(&reach, &url).unwrap(), "hello Protocol/1.0");
    // A second request on the same transport works too.
    let transport = UreqTransport::reach(&reach);
    for _ in 0..2 {
        let body = transport.send(&Request::get(url.clone())).unwrap().body;
        assert!(body.starts_with("hello "), "{body}");
    }
}

#[test]
fn a_damaged_certificate_file_is_reported() {
    let e = polytunnel_http::client_identity(&ClientIdentity::Pkcs12 {
        data: Secret::new("AAAA"),
        password: Secret::new(""),
    })
    .err()
    .unwrap();
    assert!(e.contains("password"), "{e}");
}

// SChannel only takes RSA keys in PEM form (and rcgen's ring backend makes ECDSA keys), so
// the client certificate round trip runs where OpenSSL is the TLS stack.
#[cfg(target_os = "linux")]
#[test]
fn a_client_certificate_is_presented_when_the_server_asks() {
    let ca = ca_and_server(true);
    let url = format!("https://vpn.example.test:{}/", ca.server_port);
    let base = TlsSettings {
        ca_pem: Some(ca.ca_pem.clone()),
        ..Default::default()
    };
    let without = Reach {
        tls: base.clone(),
        server: fixed(),
        ..Default::default()
    };
    assert!(get(&without, &url).is_err());
    let with = Reach {
        tls: TlsSettings {
            identity: Some(ClientIdentity::Pem {
                cert: ca.client_cert_pem.clone(),
                key: Secret::new(ca.client_key_pem.clone()),
            }),
            ..base
        },
        server: fixed(),
        ..Default::default()
    };
    assert_eq!(get(&with, &url).unwrap(), "hello Protocol/1.0");
}
