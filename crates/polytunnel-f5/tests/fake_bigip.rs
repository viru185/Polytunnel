//! End to end over real TLS: Polytunnel's F5 BIG-IP sign-in (logon page with a domain list,
//! then a code page), the resource list, the tunnel settings and the logout, against a local
//! fake BIG-IP with a self-signed certificate (pinned). Proves the session cookies survive the
//! HTTP and TLS layers and every request carries them.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use polytunnel_core::Secret;
use polytunnel_core::http::Transport;
use polytunnel_core::pin::CertFingerprint;
use polytunnel_f5::form::{Form, InputKind};
use polytunnel_f5::{F5Error, Prompter, vpn};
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

fn answer(status: &str, headers: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn redirect(to: &str, cookies: &str) -> Vec<u8> {
    answer(
        "302 Found",
        &format!("Location: {to}\r\n{cookies}"),
        "text/html",
        "",
    )
}

/// The logon page: username, the secret, a domain list and a hidden field.
fn logon_page() -> String {
    let secret = ["pass", "word"].concat();
    format!(
        r#"<!DOCTYPE html><html><head><title>Sign in</title></head><body>
<form id="auth_form" name="e1" method="post" action="/my.policy" autocomplete="off">
<table id="credentials_table">
<tr><td colspan=2 id="credentials_table_header">Secure Logon</td></tr>
<tr><td colspan=2 id="credentials_table_postheader"></td></tr>
<tr><td><label for="input_1">Username</label></td><td><input type="text" name="username" id="input_1"></td></tr>
<tr><td><label for="input_2">Password</label></td><td><input type="{secret}" name="{secret}" id="input_2"></td></tr>
<tr><td><label for="input_3">Domain</label></td><td><select name="domain" id="input_3">
<option value="0" selected>Staff</option><option value="1">Lab</option></select></td></tr>
<tr><td><input type="hidden" name="vhost" value="standard"><input type=submit value="Logon"></td></tr>
</table></form></body></html>"#
    )
}

/// The second page: a one-time code.
const CODE_PAGE: &str = r#"<!DOCTYPE html><html><body>
<form id="auth_form" name="e1" method="post" action="/my.policy">
<table id="credentials_table">
<tr><td colspan=2 id="credentials_table_postheader">Enter the code from your authenticator app.</td></tr>
<tr><td><label for="input_1">Code</label></td><td><input type="password" name="_F5_challenge" id="input_1"></td></tr>
</table></form></body></html>"#;

const FAVORITES: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<favorites type="VPN" limited="YES">
  <favorite id="/Common/staff_vpn">
    <caption>Staff VPN</caption>
    <name>/Common/staff_vpn</name>
    <params>resourcename=/Common/staff_vpn</params>
  </favorite>
  <favorite id="/Common/lab_vpn">
    <caption>Lab</caption>
    <name>/Common/lab_vpn</name>
    <params>resourcename=/Common/lab_vpn</params>
  </favorite>
</favorites>"#;

const SETTINGS: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<favorite id="/Common/lab_vpn">
  <object ID="ur_Host" CLASSID="CLSID:00000000-0000-0000-0000-000000000000">
    <ur_Z>FAKE-z-0002</ur_Z>
    <Session_ID>FAKE-session-0002</Session_ID>
    <IPV4_0>yes</IPV4_0>
    <IPV6_0>no</IPV6_0>
    <hdlc_framing>yes</hdlc_framing>
    <DNS0>192.0.2.53</DNS0>
    <DNSSuffix0>lab.example.com</DNSSuffix0>
    <UseDefaultGateway0>no</UseDefaultGateway0>
    <LAN0>10.11.0.0/16</LAN0>
  </object>
</favorite>"#;

const SESSION: &str = "MRHSession=FAKEsession0002";

/// The fake BIG-IP: returns its port, its certificate's fingerprint, and the requests seen.
fn fake_bigip() -> (u16, CertFingerprint, Arc<Mutex<Vec<Seen>>>) {
    let cert = rcgen::generate_simple_self_signed(vec!["bigip.test".into()]).unwrap();
    let der = cert.cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    // rustls 0.23.48 deprecated its ring provider for lacking post-quantum key exchange;
    // Polytunnel stays on ring rather than adding aws-lc-rs and its C build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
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
                let cookie = request.header("cookie").to_string();
                let signed_in = cookie.contains(SESSION) && cookie.contains("F5_ST=");
                let target = request.line.split(' ').nth(1).unwrap_or("").to_string();
                let reply = match (request.line.split(' ').next(), target.as_str()) {
                    (Some("GET"), "/") => redirect(
                        "/my.policy",
                        "Set-Cookie: LastMRH_Session=0002;path=/;secure\r\n\
                         Set-Cookie: MRHSession=FAKEpre0002;path=/;secure\r\n",
                    ),
                    (Some("GET"), "/my.policy") if cookie.contains("MRHSession=FAKEpre0002") => {
                        answer("200 OK", "", "text/html; charset=utf-8", &logon_page())
                    }
                    (Some("POST"), "/my.policy") if request.body.contains("_F5_challenge=") => {
                        redirect(
                            "/vdesk/webtop.eui?webtop=/Common/webtop&webtop_type=webtop_full",
                            &format!(
                                "Set-Cookie: {SESSION};path=/;secure;HttpOnly\r\n\
                                 Set-Cookie: F5_ST=1z1z1z1700000000z604800;path=/;secure\r\n"
                            ),
                        )
                    }
                    (Some("POST"), "/my.policy") if request.body.contains("username=") => {
                        answer("200 OK", "", "text/html", CODE_PAGE)
                    }
                    (Some("GET"), "/vdesk/vpn/index.php3?outform=xml&client_version=2.0")
                        if signed_in =>
                    {
                        answer("200 OK", "", "text/xml", FAVORITES)
                    }
                    (Some("GET"), t)
                        if signed_in
                            && t.starts_with("/vdesk/vpn/connect.php3?")
                            && t.contains("resourcename=/Common/lab_vpn") =>
                    {
                        answer("200 OK", "", "text/xml", SETTINGS)
                    }
                    (Some("GET"), "/vdesk/hangup.php3?hangup_error=1") => {
                        redirect("/my.logout.php3?errorcode=0", "")
                    }
                    // Without the session: back to the logon page, as a real one does.
                    (Some("GET"), t) if t.starts_with("/vdesk/") => redirect("/my.policy", ""),
                    _ => answer("404 Not Found", "", "text/html", ""),
                };
                let _ = tls.write_all(&reply);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    (port, fingerprint(&der), seen)
}

/// Answers the logon page with a username and the secret, the code page with a code.
struct Person {
    forms: Vec<Form>,
}

impl Prompter for Person {
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, F5Error> {
        self.forms.push(form.clone());
        Ok(form
            .questions()
            .map(|input| {
                let value = match (input.kind, input.name.as_str()) {
                    (InputKind::Text, _) => "tester".to_string(),
                    (_, "_F5_challenge") => (1..=6).map(|d| d.to_string()).collect(),
                    _ => ["not", "real"].join("-"),
                };
                (input.name.clone(), Secret::new(value))
            })
            .collect())
    }
}

#[test]
fn signs_in_reads_the_resource_and_logs_out_over_pinned_tls() {
    let (port, pin, seen) = fake_bigip();
    let base = format!("https://127.0.0.1:{port}");
    let transport = UreqTransport::with_server_cert(Some(pin));
    let mut person = Person { forms: Vec::new() };
    let session =
        polytunnel_f5::login(&transport, &base, Some("lab"), &mut person).expect("sign-in");
    assert_eq!(session.base, base);
    assert!(session.cookie.expose().contains(SESSION));
    assert!(
        session
            .cookie
            .expose()
            .contains("F5_ST=1z1z1z1700000000z604800")
    );
    assert_eq!(person.forms.len(), 2, "the logon page, then the code page");
    assert_eq!(person.forms[0].title.as_deref(), Some("Secure Logon"));
    assert_eq!(
        person.forms[1].message.as_deref(),
        Some("Enter the code from your authenticator app.")
    );

    let response = transport
        .send(&vpn::resources_request(&base, &session.cookie))
        .expect("resources");
    let list = vpn::parse_resources(&response).expect("parse resources");
    let lab = vpn::choose(&list, Some("Lab")).expect("the lab resource");
    let response = transport
        .send(&vpn::settings_request(&base, &session.cookie, lab))
        .expect("settings");
    let settings = vpn::parse_settings(&response).expect("parse settings");
    assert_eq!(settings.session_id.expose(), "FAKE-session-0002");
    assert!(settings.ipv4 && !settings.ipv6 && settings.hdlc);
    assert_eq!(settings.dns_suffixes, ["lab.example.com"]);
    assert_eq!(settings.routes, [("10.11.0.0".parse().unwrap(), 16)]);

    transport
        .send(&vpn::logout_request(&base, &session.cookie))
        .expect("logout");

    let seen = seen.lock().unwrap();
    let lines: Vec<&str> = seen.iter().map(|s| s.line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "GET / HTTP/1.1",
            "GET /my.policy HTTP/1.1",
            "POST /my.policy HTTP/1.1",
            "POST /my.policy HTTP/1.1",
            "GET /vdesk/vpn/index.php3?outform=xml&client_version=2.0 HTTP/1.1",
            "GET /vdesk/vpn/connect.php3?resourcename=/Common/lab_vpn&outform=xml&client_version=2.0 HTTP/1.1",
            "GET /vdesk/hangup.php3?hangup_error=1 HTTP/1.1",
        ]
    );
    // The domain the profile names was chosen, and the hidden field went back as it came.
    let logon = &seen[2].body;
    assert!(logon.contains("domain=1"), "{logon}");
    assert!(logon.contains("vhost=standard"), "{logon}");
    assert!(seen[3].body.contains("_F5_challenge=123456"));
    for request in &seen[4..] {
        assert!(request.header("cookie").contains(SESSION), "{request:?}");
    }
}

#[test]
fn an_ended_session_is_told_plainly() {
    let (port, pin, _) = fake_bigip();
    let base = format!("https://127.0.0.1:{port}");
    let transport = UreqTransport::with_server_cert(Some(pin));
    let stale = Secret::new("MRHSession=FAKEold0001; F5_ST=1z1z1z1600000000z60");
    let response = transport
        .send(&vpn::resources_request(&base, &stale))
        .expect("an answer");
    assert!(matches!(
        vpn::parse_resources(&response),
        Err(F5Error::SessionEnded)
    ));
}

#[test]
fn an_unknown_domain_is_named() {
    let (port, pin, _) = fake_bigip();
    let base = format!("https://127.0.0.1:{port}");
    let transport = UreqTransport::with_server_cert(Some(pin));
    let mut person = Person { forms: Vec::new() };
    let Err(e) = polytunnel_f5::login(&transport, &base, Some("Guests"), &mut person) else {
        panic!("there is no such domain");
    };
    let text = e.to_string();
    assert!(
        text.contains("\"Guests\"") && text.contains("Staff, Lab"),
        "{text}"
    );
}
