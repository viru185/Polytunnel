//! End to end over real TLS: Polytunnel's Array sign-in against a local fake server with a
//! self-signed certificate (pinned). The fake answers the way an Array server does: its
//! sign-in page's script lists the sign-in methods, the login sets an `ANsession...` cookie
//! and redirects to a welcome page. Proves the session cookie survives the HTTP and TLS
//! layers.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use polytunnel_core::Secret;
use polytunnel_core::http::Transport;
use polytunnel_core::pin::CertFingerprint;
use polytunnel_http::{UreqTransport, fingerprint};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// One request as the fake server saw it.
#[derive(Debug, Clone)]
struct Seen {
    line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
}

fn read_request<S: Read>(stream: &mut S) -> Option<Seen> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let line = lines.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some(Seen {
        line,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn reply(status: &str, extra_headers: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: {content_type}\r\nContent-Length: \
         {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const SCRIPT: &str = "var _AN_aaa_method = [{\"name\": \"LocalDB\"}, {\"name\": \"Staff\"}];\n\
                      var _AN_aaa_method_idx = 1;\n";

/// The fake server: returns its port, its certificate's fingerprint, and the requests seen.
fn fake_array() -> (u16, CertFingerprint, Arc<Mutex<Vec<Seen>>>) {
    let cert = rcgen::generate_simple_self_signed(vec!["vpn.example.com".into()]).unwrap();
    let der = cert.cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    // rustls 0.23.48 deprecated its ring provider for lacking post-quantum key exchange;
    // Polytunnel stays on ring rather than adding aws-lc-rs and its C build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der.clone())], key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (config, log) = (config.clone(), log.clone());
            thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let Some(request) = read_request(&mut tls) else {
                    return;
                };
                log.lock().unwrap().push(request.clone());
                let signed_in = request.header("cookie").contains("ANsessionX1=FAKE");
                let path = request.line.split(' ').nth(1).unwrap_or("").to_string();
                let answer = match path.as_str() {
                    "/prx/000/http/localhost/an_login.js" => {
                        reply("200 OK", "", "application/javascript", SCRIPT)
                    }
                    "/prx/000/http/localhost/login"
                        if request.body.contains("method=Staff")
                            && request.body.contains("uname=a.user") =>
                    {
                        reply(
                            "302 Found",
                            "Location: /prx/000/http/localhost/welcome\r\nSet-Cookie: \
                             ANsessionX1=FAKEsession; path=/; secure\r\n",
                            "text/html",
                            "",
                        )
                    }
                    "/prx/000/http/localhost/login" => {
                        reply("200 OK", "", "text/html", "<html>Login failed</html>")
                    }
                    "/prx/000/http/localhost/welcome" | "/prx/000/http/localhost/logout"
                        if signed_in =>
                    {
                        reply("200 OK", "", "text/html", "<html>Welcome</html>")
                    }
                    _ => reply("403 Forbidden", "", "text/html", ""),
                };
                let _ = tls.write_all(&answer);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    (port, fingerprint(&der), seen)
}

fn password() -> Secret {
    Secret::new(["not", "real"].join("-"))
}

#[test]
fn signs_in_over_pinned_tls_and_logs_out() {
    let (port, pin, seen) = fake_array();
    let base = format!("https://127.0.0.1:{port}");
    let transport = UreqTransport::with_server_cert(Some(pin));
    let session = polytunnel_array::login(
        &transport,
        &base,
        "UA-test",
        "a.user",
        &password(),
        None,
        &mut |_| {},
    )
    .expect("sign-in");
    assert_eq!(session.base, base);
    assert_eq!(session.cookies.expose(), "ANsessionX1=FAKEsession");

    let logout = polytunnel_array::login::logout_request(&base, &session.cookies, "UA-test");
    assert_eq!(transport.send(&logout).expect("logout").status, 200);

    let seen = seen.lock().unwrap();
    let lines: Vec<&str> = seen.iter().map(|s| s.line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "GET /prx/000/http/localhost/an_login.js HTTP/1.1",
            "POST /prx/000/http/localhost/login HTTP/1.1",
            "GET /prx/000/http/localhost/welcome HTTP/1.1",
            "GET /prx/000/http/localhost/logout HTTP/1.1",
        ]
    );
    for request in seen.iter() {
        assert_eq!(request.header("user-agent"), "UA-test", "{request:?}");
    }
}

#[test]
fn a_wrong_password_is_turned_down() {
    let (port, pin, _) = fake_array();
    let result = polytunnel_array::login(
        &UreqTransport::with_server_cert(Some(pin)),
        &format!("https://127.0.0.1:{port}"),
        "UA-test",
        "someone.else",
        &password(),
        Some("Staff"),
        &mut |_| {},
    );
    assert!(
        matches!(result, Err(polytunnel_array::ArrayError::AuthFailed(_))),
        "{result:?}"
    );
}
