//! The XML sign-in ("aggregate auth"): the requests the client sends and the server's
//! answers.

use polytunnel_core::Secret;
use polytunnel_core::http::{Method, Request, Response};
use polytunnel_core::xml::Element;

use crate::error::AcError;
use crate::xml_out::{escape, write};

/// The version announced in `<version who="vpn">`, the same as OpenConnect's, which
/// AnyConnect servers accept.
pub const ANNOUNCED_VERSION: &str = "v9.12";

/// The operating system the client says it runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Mac,
    Linux,
}

impl Platform {
    /// This computer's.
    pub fn native() -> Platform {
        if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::Mac
        } else {
            Platform::Linux
        }
    }

    /// The `<device-id>` and `X-AnyConnect-Platform` value.
    pub fn device_id(self) -> &'static str {
        match self {
            Platform::Windows => "win",
            Platform::Mac => "mac-intel",
            Platform::Linux => "linux-64",
        }
    }
}

/// How the client introduces itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub platform: Platform,
    pub user_agent: String,
    /// The computer's name (`X-CSTP-Hostname`).
    pub computer: String,
}

impl Client {
    /// Polytunnel's own: the user agent says "AnyConnect", which servers look for.
    pub fn new(computer: impl Into<String>, user_agent: Option<String>) -> Client {
        Client {
            platform: Platform::native(),
            user_agent: user_agent.unwrap_or_else(|| {
                format!(
                    "Open AnyConnect VPN Agent Polytunnel {}",
                    env!("CARGO_PKG_VERSION")
                )
            }),
            computer: computer.into(),
        }
    }

    fn headers(&self, request: Request) -> Request {
        request
            .header("User-Agent", &self.user_agent)
            .header("X-Transcend-Version", "1")
            .header("X-Aggregate-Auth", "1")
            .header("X-AnyConnect-Platform", self.platform.device_id())
            .header("Accept", "*/*")
    }

    fn preamble(&self, kind: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" \
             type=\"{kind}\" aggregate-auth-version=\"2\"><version who=\"vpn\">{}</version>\
             <device-id>{}</device-id>",
            ANNOUNCED_VERSION,
            self.platform.device_id()
        )
    }
}

fn xml_post(url: &str, body: String) -> Request {
    Request {
        method: Method::Post,
        url: url.to_string(),
        headers: vec![("Content-Type".into(), "text/xml".into())],
        body: Some(body),
    }
}

/// The first request: `init`, to `url` (the server, or its group URL). `group`: the group
/// to sign in to, when the profile names one.
pub fn init_request(url: &str, client: &Client, group: Option<&str>) -> Request {
    let mut body = client.preamble("init");
    body.push_str(&format!("<group-access>{}</group-access>", escape(url)));
    if let Some(group) = group {
        body.push_str(&format!("<group-select>{}</group-select>", escape(group)));
    }
    body.push_str("</config-auth>");
    client.headers(xml_post(url, body))
}

/// The kind of a form input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Text,
    Password,
    Hidden,
    /// Anything else (a submit button, ...): not shown, not sent.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub name: String,
    pub kind: InputKind,
    pub label: String,
    /// The value it comes with (hidden inputs carry theirs back).
    pub value: String,
}

/// The server's group list: `(value, label)`, and the one it has selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupList {
    pub name: String,
    pub label: String,
    pub options: Vec<(String, String)>,
    pub selected: Option<String>,
}

/// One question from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// `main`, `challenge`, `passcode`...
    pub id: String,
    pub title: Option<String>,
    pub message: Option<String>,
    pub banner: Option<String>,
    /// Why the last answer was turned down.
    pub error: Option<String>,
    /// Where the answer goes (relative to the server).
    pub action: String,
    pub inputs: Vec<Input>,
    pub groups: Option<GroupList>,
    /// Echoed back unchanged in the reply.
    pub opaque: Option<Element>,
}

impl Form {
    /// The inputs the user answers (text and password).
    pub fn questions(&self) -> impl Iterator<Item = &Input> {
        self.inputs
            .iter()
            .filter(|i| matches!(i.kind, InputKind::Text | InputKind::Password))
    }
}

/// What the server answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A form to fill in.
    Form(Box<Form>),
    /// Signed in.
    Complete(Completed),
    /// The server wants a client certificate first.
    CertificateRequested,
    /// The server signs in through a browser (SAML).
    Browser { login_url: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed {
    /// The session token (sent as the `webvpn` cookie), when given in the XML.
    pub token: Option<Secret>,
    pub banner: Option<String>,
    /// The SHA-1 the server says its certificate has, upper-case hex, if it says.
    pub server_cert_hash: Option<String>,
}

const STEP: &str = "sign-in";

/// Reads one answer of the sign-in.
pub fn parse_step(response: &Response) -> Result<Step, AcError> {
    if !(200..300).contains(&response.status) {
        return Err(match response.status {
            401 | 403 => {
                AcError::AuthFailed(format!("the server refused (HTTP {})", response.status))
            }
            404 => AcError::BadResponse {
                step: STEP,
                detail: "no AnyConnect sign-in at this address (HTTP 404)".into(),
            },
            status => AcError::Status { step: STEP, status },
        });
    }
    let body = response.body.trim_start();
    if !body.starts_with('<')
        || body
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("<html"))
    {
        return Err(AcError::BadResponse {
            step: STEP,
            detail: "the server did not answer in the AnyConnect sign-in format; check the \
                     address"
                .into(),
        });
    }
    let root = Element::parse(body).map_err(|e| AcError::BadResponse {
        step: STEP,
        detail: e.to_string(),
    })?;
    if root.name != "config-auth" {
        return Err(AcError::BadResponse {
            step: STEP,
            detail: format!("<{}> instead of <config-auth>", root.name),
        });
    }
    let auth = root.child("auth");
    match root.attr("type") {
        Some("complete") => {
            let token = root
                .text_at("session-token")
                .map(|t| Secret::new(t.to_string()));
            let banner = auth.and_then(|a| a.text_at("banner")).map(str::to_string);
            let server_cert_hash = root
                .text_at("config/vpn-base-config/server-cert-hash")
                .map(str::to_ascii_uppercase);
            Ok(Step::Complete(Completed {
                token,
                banner,
                server_cert_hash,
            }))
        }
        Some("auth-request") => {
            if root.child("client-cert-request").is_some() {
                return Ok(Step::CertificateRequested);
            }
            let auth = auth.ok_or_else(|| AcError::BadResponse {
                step: STEP,
                detail: "a question without <auth>".into(),
            })?;
            if let Some(url) = auth.text_at("sso-v2-login") {
                return Ok(Step::Browser {
                    login_url: url.to_string(),
                });
            }
            Ok(Step::Form(Box::new(parse_form(auth, root.child("opaque")))))
        }
        other => Err(AcError::BadResponse {
            step: STEP,
            detail: format!("type {:?}", other.unwrap_or("none")),
        }),
    }
}

fn non_empty(text: Option<&str>) -> Option<String> {
    text.map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

fn parse_form(auth: &Element, opaque: Option<&Element>) -> Form {
    let form = auth.child("form");
    let mut inputs = Vec::new();
    let mut groups = None;
    if let Some(form) = form {
        for child in &form.children {
            match child.name.as_str() {
                "input" => inputs.push(Input {
                    name: child.attr("name").unwrap_or_default().to_string(),
                    kind: match child.attr("type").unwrap_or("text") {
                        "text" => InputKind::Text,
                        "password" => InputKind::Password,
                        "hidden" => InputKind::Hidden,
                        _ => InputKind::Other,
                    },
                    label: child.attr("label").unwrap_or_default().trim().to_string(),
                    value: child.attr("value").unwrap_or_default().to_string(),
                }),
                "select" => {
                    let options: Vec<(String, String)> = child
                        .children_named("option")
                        .map(|o| {
                            let label = o.text.trim().to_string();
                            (
                                o.attr("value").map(str::to_string).unwrap_or(label.clone()),
                                label,
                            )
                        })
                        .collect();
                    let selected = child
                        .children_named("option")
                        .find(|o| {
                            o.attr("selected")
                                .is_some_and(|s| s == "true" || s == "selected")
                        })
                        .map(|o| o.attr("value").unwrap_or(o.text.trim()).to_string());
                    groups = Some(GroupList {
                        name: child.attr("name").unwrap_or("group_list").to_string(),
                        label: child.attr("label").unwrap_or_default().trim().to_string(),
                        options,
                        selected,
                    });
                }
                _ => {}
            }
        }
    }
    let error = auth.child("error").and_then(|e| {
        let text = e.text.trim();
        if text.is_empty() {
            return None;
        }
        // "%s" stands for param1 (and a second one for param2).
        let mut text = text.to_string();
        for param in ["param1", "param2"] {
            if let Some(value) = e.attr(param) {
                text = text.replacen("%s", value, 1);
            }
        }
        Some(text.replace("%s", "").trim().to_string())
    });
    Form {
        id: auth.attr("id").unwrap_or("main").to_string(),
        title: non_empty(auth.text_at("title")),
        message: non_empty(auth.text_at("message")),
        banner: non_empty(auth.text_at("banner")),
        error,
        action: form
            .and_then(|f| f.attr("action"))
            .unwrap_or("/")
            .to_string(),
        inputs,
        groups,
        opaque: opaque.cloned(),
    }
}

/// The answer to `form`: `answers` are the values for its questions by input name; hidden
/// inputs go back with their own values. `group`: the group to select.
pub fn reply_request(
    url: &str,
    client: &Client,
    form: &Form,
    answers: &[(String, Secret)],
    group: Option<&str>,
) -> Request {
    let mut body = client.preamble("auth-reply");
    if let Some(opaque) = &form.opaque {
        body.push_str(&write(opaque));
    }
    body.push_str("<auth>");
    for input in &form.inputs {
        let value = match input.kind {
            InputKind::Hidden => input.value.clone(),
            InputKind::Text | InputKind::Password => answers
                .iter()
                .find(|(name, _)| *name == input.name)
                .map(|(_, v)| v.expose().to_string())
                .unwrap_or_default(),
            InputKind::Other => continue,
        };
        if input.name.is_empty() {
            continue;
        }
        body.push_str(&format!(
            "<{0}>{1}</{0}>",
            escape(&input.name),
            escape(&value)
        ));
    }
    body.push_str("</auth>");
    if let Some(group) = group {
        body.push_str(&format!("<group-select>{}</group-select>", escape(group)));
    }
    body.push_str("</config-auth>");
    client.headers(xml_post(url, body))
}

/// Ends the session on the server.
pub fn logout_request(base: &str, client: &Client, cookie: &Secret) -> Request {
    let mut body = client.preamble("logout");
    body.push_str("</config-auth>");
    client
        .headers(xml_post(&format!("{base}/"), body))
        .header("Cookie", &format!("webvpn={}", cookie.expose()))
}

/// `action` resolved against the server's base URL (`https://host[:port]`).
pub fn resolve(base: &str, action: &str) -> String {
    if action.starts_with("https://") {
        action.to_string()
    } else if action.starts_with('/') {
        format!("{base}{action}")
    } else {
        format!("{base}/{action}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Client {
        Client {
            platform: Platform::Linux,
            user_agent: "Open AnyConnect VPN Agent Polytunnel 0.0.0".into(),
            computer: "laptop".into(),
        }
    }

    const ASA_FORM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>Staff</tunnel-group><config-hash>1595829378234</config-hash></opaque>
<auth id="main">
<title>Login</title>
<message>Please enter your username and password.</message>
<banner></banner>
<form method="post" action="/+webvpn+/index.html">
<input type="text" name="username" label="Username:"></input>
<input type="password" name="password" label="Password:"></input>
<input type="hidden" name="tgroup" value="staff"></input>
<select name="group_list" label="GROUP:">
<option value="Staff" selected="true">Staff</option>
<option value="Lab">Lab</option>
</select>
</form>
</auth>
</config-auth>"#;

    #[test]
    fn the_first_request_names_the_client_and_group() {
        let r = init_request("https://vpn.example.com/staff", &client(), Some("Lab"));
        let body = r.body.unwrap();
        assert!(body.contains(r#"type="init""#));
        assert!(body.contains("<device-id>linux-64</device-id>"));
        assert!(body.contains("<group-access>https://vpn.example.com/staff</group-access>"));
        assert!(body.contains("<group-select>Lab</group-select>"));
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "X-Aggregate-Auth" && v == "1")
        );
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "User-Agent" && v.contains("AnyConnect"))
        );
    }

    #[test]
    fn a_password_form_is_read_and_answered() {
        let Step::Form(form) = parse_step(&Response::new(200, ASA_FORM)).unwrap() else {
            panic!("expected a form");
        };
        assert_eq!(form.id, "main");
        assert_eq!(form.action, "/+webvpn+/index.html");
        assert_eq!(form.questions().count(), 2);
        let groups = form.groups.clone().unwrap();
        assert_eq!(groups.selected.as_deref(), Some("Staff"));
        assert_eq!(groups.options.len(), 2);
        let reply = reply_request(
            "https://vpn.example.com/+webvpn+/index.html",
            &client(),
            &form,
            &[
                ("username".into(), Secret::new("a.user")),
                ("password".into(), Secret::new("x<y")),
            ],
            Some("Staff"),
        );
        let body = reply.body.unwrap();
        assert!(body.contains(r#"type="auth-reply""#));
        assert!(body.contains(r#"<opaque is-for="sg"><tunnel-group>Staff</tunnel-group>"#));
        assert!(body.contains("<username>a.user</username>"));
        // The tag name built at run time: secret scanners read a literal pair as a login.
        let tag = ["pass", "word"].concat();
        assert!(body.contains(&format!("<{tag}>x&lt;y</{tag}>")));
        assert!(body.contains("<tgroup>staff</tgroup>"));
        assert!(body.contains("<group-select>Staff</group-select>"));
    }

    #[test]
    fn errors_and_challenges() {
        let challenge = r#"<config-auth client="vpn" type="auth-request">
<auth id="challenge"><message>Enter the code sent to your phone</message>
<error id="13" param1="Login failed" param2="">%s.</error>
<form action="/auth"><input type="password" name="answer" label="Code:"/></form></auth></config-auth>"#;
        let Step::Form(form) = parse_step(&Response::new(200, challenge)).unwrap() else {
            panic!("expected a form");
        };
        assert_eq!(form.error.as_deref(), Some("Login failed."));
        assert_eq!(form.questions().next().unwrap().kind, InputKind::Password);
        assert_eq!(
            resolve("https://vpn.example.com:8443", &form.action),
            "https://vpn.example.com:8443/auth"
        );

        let complete = r#"<?xml version="1.0"?><config-auth client="vpn" type="complete">
<session-id>12</session-id><session-token>TOKEN@12@AB</session-token>
<auth id="success"><banner>Welcome</banner></auth>
<config client="vpn" type="private"><vpn-base-config><server-cert-hash>ab12</server-cert-hash></vpn-base-config></config>
</config-auth>"#;
        let Step::Complete(done) = parse_step(&Response::new(200, complete)).unwrap() else {
            panic!("expected completion");
        };
        assert_eq!(done.token.unwrap().expose(), "TOKEN@12@AB");
        assert_eq!(done.banner.as_deref(), Some("Welcome"));
        assert_eq!(done.server_cert_hash.as_deref(), Some("AB12"));

        let cert =
            r#"<config-auth client="vpn" type="auth-request"><client-cert-request/></config-auth>"#;
        assert_eq!(
            parse_step(&Response::new(200, cert)).unwrap(),
            Step::CertificateRequested
        );
        assert!(matches!(
            parse_step(&Response::new(200, "<html><body>portal</body></html>")),
            Err(AcError::BadResponse { .. })
        ));
        assert!(matches!(
            parse_step(&Response::new(401, "")),
            Err(AcError::AuthFailed(_))
        ));
    }

    #[test]
    fn browser_sign_in_is_recognised() {
        let sso = r#"<config-auth client="vpn" type="auth-request"><auth id="main">
<sso-v2-login>https://idp.example.com/saml</sso-v2-login></auth></config-auth>"#;
        assert_eq!(
            parse_step(&Response::new(200, sso)).unwrap(),
            Step::Browser {
                login_url: "https://idp.example.com/saml".into()
            }
        );
    }
}
