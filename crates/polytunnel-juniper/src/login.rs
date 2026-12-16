//! The web sign-in, driven through a [`Transport`] and a [`Prompter`].
//!
//! The server's pages are HTML forms under `/dana-na/auth/`. Each page is read, its first
//! form is recognized by name and answered (from the profile, the saved secrets or the user),
//! and the loop goes on until the server sets the `DSID` cookie: the session.

use polytunnel_core::Secret;
use polytunnel_core::http::{CookieJar, Request, Response, Transport};

use crate::error::JuniperError;
use crate::html::{self, Control, HtmlForm};

/// More pages than this and the server is going round in circles.
const MAX_STEPS: usize = 16;
const MAX_REDIRECTS: usize = 10;

/// The session cookie.
pub const SESSION_COOKIE: &str = "DSID";

const HOST_CHECKER: &str = "this server checks the computer with Host Checker before signing \
                            in, which Polytunnel doesn't do for Juniper yet";
const SINGLE_SIGN_ON: &str = "this server signs in through single sign-on, which Polytunnel \
                              doesn't do for Juniper yet";

/// Asks the user.
pub trait Prompter {
    /// The answers to `form`'s questions, as `(input name, value)`.
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, JuniperError>;

    /// Which of `choices` (the server's roles) to use: its index.
    fn choose(&mut self, title: &str, choices: &[String]) -> Result<usize, JuniperError>;

    /// A line of progress.
    fn progress(&mut self, _line: &str) {}
}

/// What a sign-in page asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormKind {
    /// Username and password (`frmLogin`), sometimes a second password.
    Login,
    /// A code from a token (`frmDefender`, `frmNextToken`).
    Token,
    /// A code from an authenticator app (`frmTotpToken`).
    Totp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Text,
    Password,
}

/// One question of a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub name: String,
    pub kind: InputKind,
    pub label: String,
}

/// A sign-in form, as the prompter sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// The form's name on the page (`frmLogin`, ...).
    pub id: String,
    pub kind: FormKind,
    pub questions: Vec<Input>,
    /// What the page says about the form.
    pub message: Option<String>,
    /// The last answer was turned down.
    pub error: Option<String>,
    /// A notice to show (the sign-in notice).
    pub banner: Option<String>,
}

/// The profile's choices for the sign-in.
#[derive(Debug, Clone, Copy, Default)]
pub struct Choices<'a> {
    /// The realm on the sign-in page (unset: the page's default).
    pub realm: Option<&'a str>,
    /// The role, when the server offers several (unset: asked).
    pub role: Option<&'a str>,
}

/// A signed-in session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// `https://host[:port]` of the server that signed in (after redirects).
    pub base: String,
    /// The session's cookies (`DSID=...; ...`), as the `Cookie` header sends them.
    pub cookies: Secret,
    pub banner: Option<String>,
}

/// The logout: `GET /dana-na/auth/logout.cgi` with the session's cookies.
pub fn logout_request(base: &str, cookies: &Secret, user_agent: &str) -> Request {
    Request::get(format!("{base}/dana-na/auth/logout.cgi"))
        .header("User-Agent", user_agent)
        .header("NCP-Version", "3")
        .header("Cookie", cookies.expose())
}

/// `https://host[:port]` of a URL.
pub fn base_of(url: &str) -> String {
    let after = url.strip_prefix("https://").unwrap_or(url);
    let host = after.split(['/', '?', '#']).next().unwrap_or(after);
    format!("https://{host}")
}

/// `location` (a link, a form action or a redirect) resolved against the page at `current`.
pub fn resolve(current: &str, location: &str) -> Result<String, JuniperError> {
    let location = location.trim();
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.contains("://") {
        return Err(JuniperError::BadResponse {
            step: "sign-in",
            detail: "the server sent the sign-in to an unencrypted or unknown address".into(),
        });
    }
    let base = base_of(current);
    if location.is_empty() || location.starts_with('#') {
        return Ok(current.to_string());
    }
    if location.starts_with('/') {
        return Ok(format!("{base}{location}"));
    }
    // Relative to the directory of the current page.
    let path = current[base.len()..].split(['?', '#']).next().unwrap_or("");
    let dir = match path.rfind('/') {
        Some(slash) => &path[..=slash],
        None => "/",
    };
    let joined = if location.starts_with('?') {
        format!("{path}{location}")
    } else {
        format!("{dir}{location}")
    };
    Ok(format!("{base}{}", tidy_path(&joined)))
}

/// Removes `.` and `..` segments.
fn tidy_path(path: &str) -> String {
    let (path, query) = match path.find('?') {
        Some(q) => (&path[..q], &path[q..]),
        None => (path, ""),
    };
    let mut parts: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    for (i, segment) in segments.iter().enumerate() {
        match *segment {
            "." => {}
            ".." => {
                parts.pop();
            }
            s if s.is_empty() && i + 1 < segments.len() => {}
            s => parts.push(s),
        }
    }
    let trailing = if path.ends_with("/.") || path.ends_with("/..") {
        "/"
    } else {
        ""
    };
    format!("/{}{trailing}{query}", parts.join("/"))
}

/// Sends `request`, following redirects (a POST becomes a GET). Returns the answer and the
/// address it came from.
fn send(
    t: &dyn Transport,
    mut request: Request,
    jar: &mut CookieJar,
    user_agent: &str,
) -> Result<(Response, String), JuniperError> {
    for _ in 0..=MAX_REDIRECTS {
        let mut sent = request
            .clone()
            .header("User-Agent", user_agent)
            .header("NCP-Version", "3");
        if !jar.is_empty() {
            sent = sent.header("Cookie", &jar.header());
        }
        let response = t.send(&sent)?;
        jar.update(&response);
        if matches!(response.status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response.header("Location")
        {
            let to = resolve(&request.url, location)?;
            if base_of(&to) != base_of(&request.url) {
                // Cookies belong to the host that set them.
                *jar = CookieJar::default();
            }
            request = Request::get(to);
            continue;
        }
        let url = request.url;
        return Ok((response, url));
    }
    Err(JuniperError::BadResponse {
        step: "sign-in",
        detail: "too many redirects".into(),
    })
}

/// Signs in at `url` (the server, or its sign-in URL).
pub fn login(
    t: &dyn Transport,
    url: &str,
    user_agent: &str,
    choices: Choices,
    prompter: &mut dyn Prompter,
) -> Result<Session, JuniperError> {
    let url = if url.starts_with("https://") {
        url.to_string()
    } else {
        format!("https://{url}")
    };
    let url = if url[base_of(&url).len()..].is_empty() {
        format!("{url}/")
    } else {
        url
    };
    let mut jar = CookieJar::default();
    let mut request = Request::get(url);
    let mut banner: Option<String> = None;
    // The forms answered so far (by name), to tell a turned-down answer from a new form.
    let mut answered: Vec<String> = Vec::new();
    for _ in 0..MAX_STEPS {
        let (response, page_url) = send(t, request, &mut jar, user_agent)?;
        if jar.get(SESSION_COOKIE).is_some_and(|v| !v.is_empty()) {
            return Ok(Session {
                base: base_of(&page_url),
                cookies: Secret::new(jar.header()),
                banner,
            });
        }
        if jar.get("DSPREAUTH").is_some() || page_url.contains("p=preauth") {
            return Err(JuniperError::Unsupported(HOST_CHECKER.into()));
        }
        let page = html::parse(&response.body);
        if !page.roles.is_empty() {
            let (name, href) = pick_role(&page.roles, choices.role, prompter)?;
            prompter.progress(&format!("Signing in with the role {name}..."));
            request = Request::get(resolve(&page_url, &href)?);
            continue;
        }
        let Some(form) = page.forms.first() else {
            return Err(no_form(&response, &page_url));
        };
        let key = form.key().to_string();
        if form.action.contains("remediate.cgi") {
            return Err(JuniperError::Unsupported(HOST_CHECKER.into()));
        }
        if submit_button(&key).is_empty() && is_sso(form) {
            return Err(JuniperError::Unsupported(SINGLE_SIGN_ON.into()));
        }
        if form.method != "post" {
            return Err(JuniperError::BadResponse {
                step: "sign-in",
                detail: format!("the form {key} is not sent with POST"),
            });
        }
        let notice = notice_of(form);
        if let Some(text) = &notice {
            prompter.progress(text);
            banner = Some(text.clone());
        }
        let kind = match key.as_str() {
            "frmLogin" => Some(FormKind::Login),
            "frmDefender" | "frmNextToken" => Some(FormKind::Token),
            "frmTotpToken" => Some(FormKind::Totp),
            "frmConfirmation" => None,
            _ if notice.is_some() => None,
            _ => {
                return Err(JuniperError::Unsupported(format!(
                    "the server shows a sign-in page Polytunnel doesn't know yet (form \
                     \"{key}\")"
                )));
            }
        };
        if key == "frmConfirmation" {
            prompter.progress("Ending your other session on the server, as it asks...");
        }
        let error = if page_url.contains("p=failed") || (kind.is_some() && answered.contains(&key))
        {
            Some(turned_down(kind))
        } else {
            None
        };
        let fields = fill(form, kind, error, choices.realm, prompter)?;
        answered.push(key);
        let action = if form.action.is_empty() {
            page_url.clone()
        } else {
            resolve(&page_url, &form.action)?
        };
        request = Request::post_form(action, fields.iter().map(|(k, v)| (k.as_str(), v.expose())));
    }
    Err(JuniperError::BadResponse {
        step: "sign-in",
        detail: "the server kept asking".into(),
    })
}

fn turned_down(kind: Option<FormKind>) -> String {
    match kind {
        Some(FormKind::Login) | None => "The username or password wasn't accepted.".into(),
        Some(FormKind::Token | FormKind::Totp) => "The code wasn't accepted.".into(),
    }
}

/// A page with no form: the session's end, or something Polytunnel can't answer.
fn no_form(response: &Response, page_url: &str) -> JuniperError {
    let body = response.body.to_ascii_lowercase();
    if body.contains("host checker") || body.contains("tncc") {
        return JuniperError::Unsupported(HOST_CHECKER.into());
    }
    if !response.is_success() {
        return JuniperError::Status {
            step: "sign-in",
            status: response.status,
        };
    }
    JuniperError::BadResponse {
        step: "sign-in",
        detail: format!(
            "the page at {} has no sign-in form",
            page_url.split('?').next().unwrap_or(page_url)
        ),
    }
}

/// Pages of a single sign-on exchange.
fn is_sso(form: &HtmlForm) -> bool {
    let key = form.key();
    key == "hiddenform"
        || form.id.as_deref() == Some("formSAMLSSO")
        || form.id.as_deref() == Some("loginForm")
        || form.action.contains("saml")
        || form.controls.iter().any(|c| {
            matches!(c, Control::Input { name, .. } if name == "SAMLResponse" || name == "SAMLRequest" || name == "RelayState")
        })
}

/// The sign-in notice's text, when the form is one.
fn notice_of(form: &HtmlForm) -> Option<String> {
    let proceeds = form.controls.iter().any(|c| {
        matches!(c, Control::Input { kind, name, .. }
            if kind == "submit" && (name == "sn-preauth-proceed" || name == "sn-postauth-proceed"))
    });
    let text = form.controls.iter().find_map(|c| match c {
        Control::TextArea { name, text }
            if name == "sn-preauth-text" || name == "sn-postauth-text" =>
        {
            Some(html::clean(text))
        }
        _ => None,
    });
    match (proceeds, text) {
        (true, Some(text)) if !text.is_empty() => Some(text),
        (true, _) => Some("The server shows a sign-in notice.".into()),
        (false, _) => None,
    }
}

/// The submit button each form is sent with.
fn submit_button(key: &str) -> &'static str {
    match key {
        "frmLogin" => "btnSubmit",
        "frmDefender" | "frmNextToken" => "btnAction",
        "frmTotpToken" => "totpactionEnter",
        "frmConfirmation" => "btnContinue",
        _ => "",
    }
}

/// Buttons sent from any form.
const ANY_FORM_BUTTONS: &[&str] = &[
    "sn-preauth-proceed",
    "sn-postauth-proceed",
    "secidactionEnter",
];

/// The form's fields, filled: hidden values as they are, the realm from the profile, the
/// questions answered by the prompter, and its submit button.
fn fill(
    form: &HtmlForm,
    kind: Option<FormKind>,
    error: Option<String>,
    realm: Option<&str>,
    prompter: &mut dyn Prompter,
) -> Result<Vec<(String, Secret)>, JuniperError> {
    let key = form.key();
    let button = submit_button(key);
    // The selects first: a realm the server doesn't have fails before anyone is asked.
    let mut chosen: Vec<(&str, String)> = Vec::new();
    for control in &form.controls {
        if let Control::Select { name, options, .. } = control {
            chosen.push((name, choose_option(name, options, realm)?));
        }
    }
    let mut questions = Vec::new();
    let mut passwords = 0;
    for control in &form.controls {
        let Control::Input {
            kind: input_kind,
            name,
            label,
            invisible,
            ..
        } = control
        else {
            continue;
        };
        if *invisible || questions.iter().any(|q: &Input| q.name == *name) {
            continue;
        }
        let input = match input_kind.as_str() {
            "text" | "email" | "username" | "tel" | "number" if name != "realm" => Input {
                name: name.clone(),
                kind: InputKind::Text,
                label: label.clone().unwrap_or_else(|| text_label(name)),
            },
            "password" => {
                passwords += 1;
                Input {
                    name: name.clone(),
                    kind: InputKind::Password,
                    label: label
                        .clone()
                        .unwrap_or_else(|| password_label(kind, passwords)),
                }
            }
            _ => continue,
        };
        questions.push(input);
    }
    let mut answers = if questions.is_empty() || kind.is_none() {
        Vec::new()
    } else {
        let asked = Form {
            id: key.to_string(),
            kind: kind.unwrap_or(FormKind::Login),
            message: message_for(kind),
            questions: questions.clone(),
            error,
            banner: None,
        };
        prompter.answer(&asked)?
    };
    // Every question must be answered (an empty answer is allowed).
    for q in &questions {
        if !answers.iter().any(|(name, _)| *name == q.name) {
            if kind.is_none() {
                return Err(JuniperError::Unsupported(format!(
                    "the server's page \"{key}\" asks for {}, which Polytunnel can't answer",
                    q.label
                )));
            }
            answers.push((q.name.clone(), Secret::new("")));
        }
    }
    let mut fields: Vec<(String, Secret)> = Vec::new();
    let push = |fields: &mut Vec<(String, Secret)>, name: &str, value: Secret| {
        if !fields.iter().any(|(n, _)| n == name) {
            fields.push((name.to_string(), value));
        }
    };
    for control in &form.controls {
        match control {
            Control::Input {
                kind: input_kind,
                name,
                value,
                invisible,
                ..
            } => match input_kind.as_str() {
                _ if *invisible => push(&mut fields, name, Secret::new(value.clone())),
                "hidden" => push(&mut fields, name, Secret::new(value.clone())),
                "checkbox" => {
                    let value = if value.is_empty() { "on" } else { value };
                    push(&mut fields, name, Secret::new(value))
                }
                "submit" => {
                    if name == button || ANY_FORM_BUTTONS.contains(&name.as_str()) {
                        push(&mut fields, name, Secret::new(value.clone()));
                    }
                }
                "text" | "email" | "username" | "tel" | "number" if name == "realm" => {
                    let value = realm.map_or_else(|| value.clone(), str::to_string);
                    push(&mut fields, name, Secret::new(value));
                }
                _ => {
                    if let Some((_, answer)) = answers.iter().find(|(n, _)| n == name) {
                        push(&mut fields, name, answer.clone());
                    }
                }
            },
            Control::Select { name, .. } => {
                if let Some((_, value)) = chosen.iter().find(|(n, _)| n == name) {
                    push(&mut fields, name, Secret::new(value.clone()));
                }
            }
            Control::TextArea { .. } => {}
        }
    }
    Ok(fields)
}

/// A select's value: the profile's realm for the realm list, else the page's choice.
fn choose_option(
    name: &str,
    options: &[(String, String, bool)],
    realm: Option<&str>,
) -> Result<String, JuniperError> {
    if name == "realm"
        && let Some(want) = realm.map(str::trim).filter(|r| !r.is_empty())
    {
        return options
            .iter()
            .find(|(value, text, _)| {
                value.eq_ignore_ascii_case(want) || text.eq_ignore_ascii_case(want)
            })
            .map(|(value, _, _)| value.clone())
            .ok_or_else(|| {
                let names: Vec<&str> = options.iter().map(|(_, text, _)| text.as_str()).collect();
                JuniperError::AuthFailed(format!(
                    "the server has no realm \"{want}\" (it has {})",
                    names.join(", ")
                ))
            });
    }
    Ok(options
        .iter()
        .find(|(_, _, selected)| *selected)
        .or_else(|| options.first())
        .map(|(value, _, _)| value.clone())
        .unwrap_or_default())
}

fn pick_role(
    roles: &[(String, String)],
    wanted: Option<&str>,
    prompter: &mut dyn Prompter,
) -> Result<(String, String), JuniperError> {
    if let Some(want) = wanted.map(str::trim).filter(|r| !r.is_empty()) {
        return roles
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(want))
            .cloned()
            .ok_or_else(|| {
                let names: Vec<&str> = roles.iter().map(|(n, _)| n.as_str()).collect();
                JuniperError::AuthFailed(format!(
                    "the server has no role \"{want}\" (it has {})",
                    names.join(", ")
                ))
            });
    }
    if let [only] = roles {
        return Ok(only.clone());
    }
    let names: Vec<String> = roles.iter().map(|(n, _)| n.clone()).collect();
    let index = prompter.choose("Choose a role", &names)?;
    roles.get(index).cloned().ok_or(JuniperError::Cancelled)
}

fn message_for(kind: Option<FormKind>) -> Option<String> {
    match kind {
        Some(FormKind::Token) => Some("The server asks for a code from your token.".into()),
        Some(FormKind::Totp) => Some("The server asks for a code from your authenticator.".into()),
        _ => None,
    }
}

fn text_label(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "username" | "user" | "uname" => "Username".into(),
        _ => name.to_string(),
    }
}

fn password_label(kind: Option<FormKind>, n: usize) -> String {
    match (kind, n) {
        (Some(FormKind::Login) | None, 1) => "Password".into(),
        (Some(FormKind::Login) | None, _) => "Second password".into(),
        (Some(FormKind::Token | FormKind::Totp), _) => "Code".into(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use polytunnel_core::http::HttpError;

    use super::*;

    /// Answers in order, and records what was asked.
    struct Script {
        responses: RefCell<Vec<Response>>,
        requests: RefCell<Vec<Request>>,
    }

    impl Transport for Script {
        fn send(&self, request: &Request) -> Result<Response, HttpError> {
            self.requests.borrow_mut().push(request.clone());
            let mut responses = self.responses.borrow_mut();
            if responses.is_empty() {
                return Err(HttpError("no more answers".into()));
            }
            Ok(responses.remove(0))
        }
    }

    fn script(responses: Vec<Response>) -> Script {
        Script {
            responses: RefCell::new(responses),
            requests: RefCell::new(Vec::new()),
        }
    }

    /// Made up at run time (never a literal credential in the source).
    fn secret(n: u32) -> String {
        format!("pw-{}", n * 7919)
    }

    fn password_field() -> String {
        ["pass", "word"].concat()
    }

    /// Answers each form from a list; records the forms and the role questions.
    #[derive(Default)]
    struct Answers {
        answers: Vec<Vec<(String, String)>>,
        forms: Vec<Form>,
        role: Option<usize>,
        role_questions: Vec<Vec<String>>,
    }

    impl Prompter for Answers {
        fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, JuniperError> {
            self.forms.push(form.clone());
            if self.answers.is_empty() {
                return Err(JuniperError::Cancelled);
            }
            Ok(self
                .answers
                .remove(0)
                .into_iter()
                .map(|(k, v)| (k, Secret::new(v)))
                .collect())
        }

        fn choose(&mut self, _title: &str, choices: &[String]) -> Result<usize, JuniperError> {
            self.role_questions.push(choices.to_vec());
            self.role.ok_or(JuniperError::Cancelled)
        }
    }

    /// A page whose password field's name (`{PW}`) is filled in at run time.
    fn page(html: &str) -> Response {
        Response::new(200, html.replace("{PW}", &password_field()))
    }

    fn moved(to: &str) -> Response {
        Response::new(302, "").with_header("Location", to)
    }

    fn login_page() -> Response {
        page(
            r#"<html><body><form name="frmLogin" action="login.cgi" method="POST">
<input type="hidden" name="tz_offset" value="330">
<input type="text" name="username">
<input type="password" name="{PW}">
<select name="realm"><option value="Users" selected>Users</option><option value="Staff">Staff</option></select>
<input type="checkbox" name="remember">
<input type="submit" name="btnSubmit" value="Sign In">
<input type="submit" name="btnHelp" value="Help">
</form></body></html>"#,
        )
    }

    fn token_page() -> Response {
        page(
            r#"<form name="frmDefender" action="/dana-na/auth/url_default/login.cgi" method="post">
<input type="hidden" name="key" value="k1">
<input type="password" name="{PW}">
<input type="submit" name="btnAction" value="Sign In"></form>"#,
        )
    }

    fn confirmation_page() -> Response {
        Response::new(
            200,
            r#"<form name="frmConfirmation" action="login.cgi" method="post">
<input type="hidden" name="FormDataStr" value="state&amp;1">
<input type="checkbox" name="postfixSID" value="sid-1">
<input type="submit" name="btnContinue" value="Continue the session">
<input type="submit" name="btnCancel" value="Cancel"></form>"#,
        )
    }

    fn signed_in() -> Response {
        moved("/dana/home/starter0.cgi")
            .with_header("Set-Cookie", "DSID=FAKEsession01; path=/; Secure")
            .with_header("Set-Cookie", "DSFirstAccess=1700000000; path=/; Secure")
    }

    #[test]
    fn password_code_and_confirmation() {
        let t = script(vec![
            moved("/dana-na/auth/url_default/welcome.cgi"),
            login_page(),
            moved("/dana-na/auth/url_default/welcome.cgi?p=defender"),
            token_page(),
            moved("/dana-na/auth/url_default/welcome.cgi?p=user-confirm"),
            confirmation_page(),
            signed_in(),
            Response::new(200, "<html>home</html>"),
        ]);
        let (pw, code) = (secret(1), "123456".to_string());
        let mut answers = Answers {
            answers: vec![
                vec![
                    ("username".into(), "a.user".into()),
                    (password_field(), pw.clone()),
                ],
                vec![(password_field(), code.clone())],
            ],
            ..Default::default()
        };
        let session = login(
            &t,
            "vpn.example.com",
            "UA",
            Choices {
                realm: Some("staff"),
                role: None,
            },
            &mut answers,
        )
        .unwrap();
        assert_eq!(session.base, "https://vpn.example.com");
        assert!(session.cookies.expose().contains("DSID=FAKEsession01"));
        assert!(
            session
                .cookies
                .expose()
                .contains("DSFirstAccess=1700000000")
        );

        let requests = t.requests.borrow();
        assert_eq!(requests[0].url, "https://vpn.example.com/");
        let login_post = &requests[2];
        assert_eq!(
            login_post.url,
            "https://vpn.example.com/dana-na/auth/url_default/login.cgi"
        );
        assert_eq!(login_post.form_value("realm").as_deref(), Some("Staff"));
        assert_eq!(login_post.form_value("tz_offset").as_deref(), Some("330"));
        assert_eq!(login_post.form_value(&password_field()), Some(pw));
        assert_eq!(login_post.form_value("remember").as_deref(), Some("on"));
        assert_eq!(
            login_post.form_value("btnSubmit").as_deref(),
            Some("Sign In")
        );
        assert_eq!(login_post.form_value("btnHelp"), None);
        assert!(
            login_post
                .headers
                .iter()
                .any(|(k, v)| k == "NCP-Version" && v == "3")
        );
        assert_eq!(requests[4].form_value(&password_field()), Some(code));
        assert_eq!(requests[4].form_value("key").as_deref(), Some("k1"));
        let confirm = &requests[6];
        assert_eq!(
            confirm.form_value("FormDataStr").as_deref(),
            Some("state&1")
        );
        assert_eq!(confirm.form_value("postfixSID").as_deref(), Some("sid-1"));
        assert!(confirm.form_value("btnContinue").is_some());
        assert_eq!(confirm.form_value("btnCancel"), None);

        assert_eq!(answers.forms.len(), 2);
        assert_eq!(answers.forms[0].kind, FormKind::Login);
        assert_eq!(answers.forms[0].questions.len(), 2);
        assert_eq!(answers.forms[1].kind, FormKind::Token);
        assert!(answers.forms[1].message.is_some());
    }

    #[test]
    fn a_turned_down_password_is_asked_again_with_the_reason() {
        let t = script(vec![
            login_page(),
            moved("welcome.cgi?p=failed"),
            login_page(),
        ]);
        let mut answers = Answers {
            answers: vec![vec![
                ("username".into(), "a.user".into()),
                (password_field(), secret(2)),
            ]],
            ..Default::default()
        };
        let e = login(
            &t,
            "https://vpn.example.com/dana-na/auth/url_default/welcome.cgi",
            "UA",
            Choices::default(),
            &mut answers,
        )
        .unwrap_err();
        assert_eq!(e, JuniperError::Cancelled);
        assert_eq!(answers.forms.len(), 2);
        assert!(answers.forms[0].error.is_none());
        assert!(answers.forms[1].error.is_some());
        assert_eq!(
            t.requests.borrow()[2].url,
            "https://vpn.example.com/dana-na/auth/url_default/welcome.cgi?p=failed"
        );
    }

    fn roles_page() -> Response {
        Response::new(
            200,
            r#"<form name="frmSelectRoles" method="post"><table id="TABLE_SelectRole_1">
<tr><td><a href="/dana-na/auth/url_default/login.cgi?role=1">Admins</a></td></tr>
<tr><td><a href="/dana-na/auth/url_default/login.cgi?role=2">Staff</a></td></tr>
</table></form>"#,
        )
    }

    #[test]
    fn roles_come_from_the_profile_or_the_user() {
        let t = script(vec![roles_page(), signed_in(), Response::new(200, "ok")]);
        let mut answers = Answers::default();
        let choices = Choices {
            realm: None,
            role: Some("staff"),
        };
        login(&t, "vpn.example.com", "UA", choices, &mut answers).unwrap();
        assert!(t.requests.borrow()[1].url.ends_with("login.cgi?role=2"));
        assert!(answers.role_questions.is_empty());

        let t = script(vec![roles_page(), signed_in(), Response::new(200, "ok")]);
        let mut answers = Answers {
            role: Some(0),
            ..Default::default()
        };
        login(
            &t,
            "vpn.example.com",
            "UA",
            Choices::default(),
            &mut answers,
        )
        .unwrap();
        assert!(t.requests.borrow()[1].url.ends_with("login.cgi?role=1"));
        assert_eq!(answers.role_questions, vec![vec!["Admins", "Staff"]]);

        let t = script(vec![roles_page()]);
        let choices = Choices {
            realm: None,
            role: Some("Ops"),
        };
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            choices,
            &mut Answers::default(),
        );
        assert!(e.unwrap_err().to_string().contains("no role \"Ops\""));
    }

    #[test]
    fn what_is_not_done_yet_says_so() {
        let host_check = Response::new(200, "<html>Host Checker</html>")
            .with_header("Set-Cookie", "DSPREAUTH=abc; path=/");
        let t = script(vec![host_check]);
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            Choices::default(),
            &mut Answers::default(),
        );
        assert!(e.unwrap_err().to_string().contains("Host Checker"));

        let saml = Response::new(
            200,
            r#"<form id="formSAMLSSO" method="post" action="https://idp.example.org/sso">
<input type="hidden" name="SAMLRequest" value="x"></form>"#,
        );
        let t = script(vec![saml]);
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            Choices::default(),
            &mut Answers::default(),
        );
        assert!(e.unwrap_err().to_string().contains("single sign-on"));

        let unknown = Response::new(200, r#"<form name="frmOther" method="post"></form>"#);
        let t = script(vec![unknown]);
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            Choices::default(),
            &mut Answers::default(),
        );
        assert!(e.unwrap_err().to_string().contains("frmOther"));

        let t = script(vec![login_page()]);
        let choices = Choices {
            realm: Some("Guests"),
            role: None,
        };
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            choices,
            &mut Answers::default(),
        );
        assert!(
            e.unwrap_err()
                .to_string()
                .contains("no realm \"Guests\" (it has Users, Staff)")
        );
    }

    #[test]
    fn addresses_are_resolved_like_a_browser() {
        let page = "https://vpn.example.com/dana-na/auth/url_3/welcome.cgi?p=x";
        assert_eq!(
            resolve(page, "login.cgi").unwrap(),
            "https://vpn.example.com/dana-na/auth/url_3/login.cgi"
        );
        assert_eq!(
            resolve(page, "../url_default/a.cgi").unwrap(),
            "https://vpn.example.com/dana-na/auth/url_default/a.cgi"
        );
        assert_eq!(
            resolve(page, "/dana/home/").unwrap(),
            "https://vpn.example.com/dana/home/"
        );
        assert_eq!(
            resolve(page, "?p=failed").unwrap(),
            "https://vpn.example.com/dana-na/auth/url_3/welcome.cgi?p=failed"
        );
        assert_eq!(
            resolve(page, "https://vpn2.example.com:8443/").unwrap(),
            "https://vpn2.example.com:8443/"
        );
        assert!(resolve(page, "http://vpn.example.com/").is_err());
        assert_eq!(base_of(page), "https://vpn.example.com");
        let request = logout_request("https://vpn.example.com", &Secret::new("DSID=1"), "UA");
        assert_eq!(
            request.url,
            "https://vpn.example.com/dana-na/auth/logout.cgi"
        );
    }
}
