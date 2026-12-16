//! End to end over real TLS: Polytunnel's Juniper sign-in against a local fake server with a
//! self-signed certificate (pinned). The fake answers the way a Juniper server does: a
//! redirect to the sign-in page, a form with a realm list, a redirect carrying the `DSID`
//! cookie. Proves the session cookie survives the HTTP and TLS layers.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use polytunnel_core::Secret;
use polytunnel_core::http::Transport;
use polytunnel_core::pin::CertFingerprint;
use polytunnel_http::{UreqTransport, fingerprint};
use polytunnel_juniper::login::{Form, FormKind};
use polytunnel_juniper::{Choices, JuniperError, Prompter};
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

fn reply(status: &str, extra_headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: text/html\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

const LOGIN_PAGE: &str = r#"<html><head><title>Sign In</title></head><body>
<form name="frmLogin" action="login.cgi" method="POST" autocomplete="off">
<input type="hidden" name="tz_offset">
<table><tr><td><label for="username">Username</label></td>
<td><input type="text" name="username" id="username"></td></tr>
<tr><td><label for="pw">Password</label></td>
<td><input type="password" name="{PW}" id="pw"></td></tr>
<tr><td>Realm</td><td><select name="realm" id="realm">
<option value="Users">Users</option><option value="Staff">Staff</option></select></td></tr>
<tr><td><input type="submit" value="Sign In" name="btnSubmit"></td></tr></table>
</form></body></html>"#;

/// The fake server: returns its port, its certificate's fingerprint, and the requests seen.
fn fake_juniper() -> (u16, CertFingerprint, Arc<Mutex<Vec<Seen>>>) {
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
    let password_field = ["pass", "word"].concat();
    thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (config, log, password_field) =
                (config.clone(), log.clone(), password_field.clone());
            thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let Some(request) = read_request(&mut tls) else {
                    return;
                };
                log.lock().unwrap().push(request.clone());
                let signed_in = request.header("cookie").contains("DSID=FAKEsession");
                let path = request.line.split(' ').nth(1).unwrap_or("").to_string();
                let answer = match path.as_str() {
                    "/" => reply(
                        "302 Found",
                        "Location: /dana-na/auth/url_default/welcome.cgi\r\n",
                        "",
                    ),
                    "/dana-na/auth/url_default/welcome.cgi" => {
                        reply("200 OK", "", &LOGIN_PAGE.replace("{PW}", &password_field))
                    }
                    "/dana-na/auth/url_default/login.cgi"
                        if request.body.contains(&format!("{password_field}="))
                            && request.body.contains("realm=Staff") =>
                    {
                        reply(
                            "302 Found",
                            "Location: /dana/home/starter0.cgi\r\nSet-Cookie: \
                             DSID=FAKEsession0123; path=/; Secure\r\nSet-Cookie: \
                             DSLastAccess=1700000000; path=/; Secure\r\n",
                            "",
                        )
                    }
                    "/dana/home/starter0.cgi" | "/dana-na/auth/logout.cgi" if signed_in => {
                        reply("200 OK", "", "<html>Welcome</html>")
                    }
                    _ => reply("403 Forbidden", "", ""),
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

/// Answers the sign-in form with a made-up user and password.
struct Answers {
    forms: Vec<Form>,
}

impl Prompter for Answers {
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, JuniperError> {
        self.forms.push(form.clone());
        Ok(form
            .questions
            .iter()
            .map(|q| {
                let value = if q.name == "username" {
                    "a.user".to_string()
                } else {
                    ["not", "real"].join("-")
                };
                (q.name.clone(), Secret::new(value))
            })
            .collect())
    }

    fn choose(&mut self, _title: &str, _choices: &[String]) -> Result<usize, JuniperError> {
        panic!("no choice expected")
    }
}

#[test]
fn signs_in_over_pinned_tls_and_logs_out() {
    let (port, pin, seen) = fake_juniper();
    let base = format!("https://127.0.0.1:{port}");
    let transport = UreqTransport::with_server_cert(Some(pin));
    let mut answers = Answers { forms: Vec::new() };
    let choices = Choices {
        realm: Some("Staff"),
        role: None,
    };
    let session = polytunnel_juniper::login(&transport, &base, "UA-test", choices, &mut answers)
        .expect("sign-in");
    assert_eq!(session.base, base);
    assert!(session.cookies.expose().contains("DSID=FAKEsession0123"));

    assert_eq!(answers.forms.len(), 1);
    let form = &answers.forms[0];
    assert_eq!(form.kind, FormKind::Login);
    let labels: Vec<&str> = form.questions.iter().map(|q| q.label.as_str()).collect();
    assert_eq!(labels, ["Username", "Password"]);

    let logout = polytunnel_juniper::login::logout_request(&base, &session.cookies, "UA-test");
    assert_eq!(transport.send(&logout).expect("logout").status, 200);

    let seen = seen.lock().unwrap();
    let lines: Vec<&str> = seen.iter().map(|s| s.line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "GET / HTTP/1.1",
            "GET /dana-na/auth/url_default/welcome.cgi HTTP/1.1",
            "POST /dana-na/auth/url_default/login.cgi HTTP/1.1",
            "GET /dana/home/starter0.cgi HTTP/1.1",
            "GET /dana-na/auth/logout.cgi HTTP/1.1",
        ]
    );
    assert!(seen[3].header("cookie").contains("DSID=FAKEsession0123"));
    for request in seen.iter() {
        assert_eq!(request.header("user-agent"), "UA-test", "{request:?}");
    }
    assert!(seen[2].body.contains("username=a.user"));
    assert!(
        seen[2].body.contains("btnSubmit=Sign+In") || seen[2].body.contains("btnSubmit=Sign%20In")
    );
}

/// Nothing is sent to a server whose certificate is not trusted.
#[test]
fn an_untrusted_server_gets_nothing() {
    let (port, _, seen) = fake_juniper();
    let base = format!("https://127.0.0.1:{port}");
    let result = polytunnel_juniper::login(
        &UreqTransport::with_server_cert(None),
        &base,
        "UA-test",
        Choices::default(),
        &mut Answers { forms: Vec::new() },
    );
    assert!(matches!(result, Err(JuniperError::Http(_))), "{result:?}");
    assert!(seen.lock().unwrap().is_empty());
}
