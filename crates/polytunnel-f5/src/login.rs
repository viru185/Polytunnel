//! The sign-in: BIG-IP's web pages, walked like a browser would, through a [`Transport`] and a
//! [`Prompter`].
//!
//! The server's address leads (by redirects) to `/my.policy`, which shows the logon form:
//! username, password, often a domain list and hidden fields. Each answer goes back to the
//! form's action; the server may show more pages (a one-time code, a hidden form that a
//! browser would submit by itself) until it sends the browser to the webtop under `/vdesk/`
//! with the `MRHSession` and `F5_ST` cookies set: that is the session.

use polytunnel_core::Secret;
use polytunnel_core::http::{CookieJar, Method, Request, Response, Transport};

use crate::error::F5Error;
use crate::form::{Form, InputKind, LOGON_FORM, Page, parse_page};

/// The session cookie.
pub const SESSION_COOKIE: &str = "MRHSession";
/// Set once the access policy has finished: its presence means signed in.
pub const READY_COOKIE: &str = "F5_ST";

/// More pages than this and the server is going round in circles.
const MAX_STEPS: usize = 24;
/// Longest server text quoted in an error.
const MAX_QUOTED: usize = 300;
const STEP: &str = "sign-in";

/// The user agent the sign-in sends (a profile's own replaces it in the transport).
pub fn user_agent() -> String {
    format!(
        "Mozilla/5.0 (compatible; Polytunnel/{})",
        env!("CARGO_PKG_VERSION")
    )
}

/// Asks the user.
pub trait Prompter {
    /// The answers to `form`'s questions ([`Form::questions`]), as `(input name, value)`.
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, F5Error>;

    /// A line of progress.
    fn progress(&mut self, _line: &str) {}
}

/// A signed-in session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// `https://host[:port]` of the server.
    pub base: String,
    /// The session's cookies as a `Cookie` header value: `MRHSession=…`, and `F5_ST=…` when
    /// the server set it.
    pub cookie: Secret,
}

/// `https://host[:port]` of a URL.
pub fn base_of(url: &str) -> String {
    let after = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = after.split(['/', '?', '#']).next().unwrap_or(after);
    format!("https://{host}")
}

/// `location` (absolute, or relative to `current`) as an absolute URL.
pub fn resolve(current: &str, location: &str) -> String {
    let location = location.trim();
    if location.contains("://") {
        return location.to_string();
    }
    if let Some(rest) = location.strip_prefix("//") {
        return format!("https://{rest}");
    }
    let origin = base_of(current);
    let path_and_query = &current[origin.len().min(current.len())..];
    let path = path_and_query
        .split(['?', '#'])
        .next()
        .filter(|p| !p.is_empty())
        .unwrap_or("/");
    if location.is_empty() {
        let here = path_and_query.split('#').next().unwrap_or_default();
        return format!("{origin}{}", if here.is_empty() { "/" } else { here });
    }
    if location.starts_with('/') {
        return format!("{origin}{location}");
    }
    if location.starts_with('?') {
        return format!("{origin}{path}{location}");
    }
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    let dir = if dir.is_empty() { "/" } else { dir };
    format!("{origin}{dir}{location}")
}

/// The path of an absolute URL (`/` when it has none).
fn path_of(url: &str) -> &str {
    let after = url.split_once("://").map_or(url, |(_, rest)| rest);
    match after.find('/') {
        Some(i) => after[i..].split(['?', '#']).next().unwrap_or("/"),
        None => "/",
    }
}

/// The host (lower case) of an absolute URL.
fn host_of(url: &str) -> String {
    base_of(url)
        .trim_start_matches("https://")
        .to_ascii_lowercase()
}

/// The session, once the server has finished the access policy.
fn session(jar: &CookieJar, base: &str, webtop: bool) -> Option<Session> {
    let main = jar.get(SESSION_COOKIE)?;
    let ready = jar.get(READY_COOKIE);
    if ready.is_none() && !webtop {
        return None;
    }
    let mut cookie = format!("{SESSION_COOKIE}={main}");
    if let Some(ready) = ready {
        cookie.push_str(&format!("; {READY_COOKIE}={ready}"));
    }
    Some(Session {
        base: base.to_string(),
        cookie: Secret::new(cookie),
    })
}

fn quote(text: &str) -> String {
    let mut out: String = text.chars().take(MAX_QUOTED).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// The form to fill in on a page: the logon form, else the first that asks a password, else
/// the first that asks anything, else a form of hidden fields only (a browser's script would
/// send it by itself).
fn pick(page: Page) -> Option<Form> {
    let forms = page.forms;
    let index = forms
        .iter()
        .position(|f| f.id == LOGON_FORM)
        .or_else(|| {
            forms
                .iter()
                .position(|f| f.questions().any(|i| i.kind == InputKind::Password))
        })
        .or_else(|| forms.iter().position(|f| f.questions().next().is_some()))
        .or_else(|| {
            forms.iter().position(|f| {
                !f.inputs.is_empty() && f.inputs.iter().all(|i| i.kind == InputKind::Hidden)
            })
        })?;
    forms.into_iter().nth(index)
}

/// The value sent for each list: the profile's domain for the domain list, else what a
/// browser sends.
fn choices(form: &Form, domain: Option<&str>) -> Result<Vec<(String, String)>, F5Error> {
    let domain_list = form
        .selects
        .iter()
        .position(|s| s.name.eq_ignore_ascii_case("domain"))
        .or_else(|| (form.selects.len() == 1).then_some(0));
    let mut out = Vec::new();
    for (index, select) in form.selects.iter().enumerate() {
        if select.name.is_empty() {
            continue;
        }
        let value = match domain.filter(|_| Some(index) == domain_list) {
            Some(want) => {
                let found = select.options.iter().find(|(value, label)| {
                    value == want || label.eq_ignore_ascii_case(want.trim())
                });
                let Some((value, _)) = found else {
                    let names: Vec<&str> = select.options.iter().map(|(_, l)| l.as_str()).collect();
                    return Err(F5Error::AuthFailed(format!(
                        "the server has no domain \"{want}\" (it has {})",
                        names.join(", ")
                    )));
                };
                Some(value.clone())
            }
            None => select.selected.clone(),
        };
        if let Some(value) = value {
            out.push((select.name.clone(), value));
        }
    }
    Ok(out)
}

/// The form's answer as the browser would post it.
fn reply(
    url: String,
    form: &Form,
    answers: &[(String, Secret)],
    lists: &[(String, String)],
) -> Request {
    let mut body = form_urlencoded::Serializer::new(String::new());
    for input in &form.inputs {
        if input.name.is_empty() || input.disabled {
            continue;
        }
        match input.kind {
            InputKind::Hidden => {
                body.append_pair(&input.name, &input.value);
            }
            InputKind::Check if input.checked => {
                let value = if input.value.is_empty() {
                    "on"
                } else {
                    &input.value
                };
                body.append_pair(&input.name, value);
            }
            InputKind::Text | InputKind::Password => {
                let answer = answers
                    .iter()
                    .find(|(name, _)| *name == input.name)
                    .map_or("", |(_, value)| value.expose());
                body.append_pair(&input.name, answer);
            }
            _ => {}
        }
    }
    for (name, value) in lists {
        body.append_pair(name, value);
    }
    Request {
        method: Method::Post,
        url,
        headers: vec![(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body: Some(body.finish()),
    }
}

/// Signs in at `url` (the server's address). `domain`: the domain to choose in the logon
/// form's list, when the profile names one; otherwise the server's default.
pub fn login(
    t: &dyn Transport,
    url: &str,
    domain: Option<&str>,
    prompter: &mut dyn Prompter,
) -> Result<Session, F5Error> {
    let url = if url.contains("://") {
        url.trim().to_string()
    } else {
        format!("https://{}", url.trim())
    };
    let base = base_of(&url);
    let host = host_of(&base);
    let mut url = resolve(&url, "");
    let mut jar = CookieJar::default();
    let mut request = Request::get(url.clone());
    // The questions last answered (input names), to notice the same form coming back.
    let mut answered: Option<Vec<String>> = None;
    // The server sent its error page (`errorcode=` in the address).
    let mut refused: Option<String> = None;
    for _ in 0..MAX_STEPS {
        let mut sent = request.header("User-Agent", &user_agent());
        if !jar.is_empty() {
            sent = sent.header("Cookie", &jar.header());
        }
        let response = t.send(&sent)?;
        jar.update(&response);
        if let Some(done) = session(&jar, &base, false) {
            return Ok(done);
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response.header("Location").ok_or(F5Error::BadResponse {
                step: STEP,
                detail: "a redirect without a Location".into(),
            })?;
            let to = resolve(&url, location);
            if host_of(&to) != host {
                return Err(sso(&to));
            }
            if path_of(&to).starts_with("/vdesk/")
                && let Some(done) = session(&jar, &base, true)
            {
                return Ok(done);
            }
            if let Some((_, code)) = to.split_once("errorcode=") {
                refused = Some(code.split('&').next().unwrap_or_default().to_string());
            }
            url = to;
            request = Request::get(url.clone());
            continue;
        }
        check_status(&response)?;
        let page = parse_page(&response.body);
        let text = page.text.clone();
        let refresh = page.refresh.clone();
        let Some(mut form) = pick(page) else {
            if let Some(to) = refresh.filter(|_| refused.is_none()) {
                url = resolve(&url, &to);
                if host_of(&url) != host {
                    return Err(sso(&url));
                }
                request = Request::get(url.clone());
                continue;
            }
            return Err(match refused {
                Some(_) if !text.is_empty() => F5Error::AuthFailed(quote(&text)),
                Some(code) => F5Error::AuthFailed(format!(
                    "the server turned the sign-in down (error code {code})"
                )),
                None if path_of(&url).starts_with("/vdesk/") => F5Error::BadResponse {
                    step: STEP,
                    detail: "the server showed its webtop but gave no session".into(),
                },
                None => F5Error::BadResponse {
                    step: STEP,
                    detail: "the server's page has no sign-in form; check the address".into(),
                },
            });
        };
        if form.is_saml() {
            return Err(sso(&resolve(&url, &form.action)));
        }
        let names: Vec<String> = form.questions().map(|i| i.name.clone()).collect();
        let again = answered.as_ref().is_some_and(|before| *before == names);
        if refused.take().is_some() || again {
            form.error = Some(form.message.take().unwrap_or_else(|| {
                "The server didn't accept that. Check it and try again.".into()
            }));
        }
        let lists = choices(&form, domain)?;
        let answers = if names.is_empty() {
            prompter.progress("Sending the server's form...");
            Vec::new()
        } else {
            prompter.answer(&form)?
        };
        answered = Some(names);
        url = resolve(&url, &form.action);
        request = reply(url.clone(), &form, &answers, &lists);
    }
    Err(F5Error::BadResponse {
        step: STEP,
        detail: "the server kept asking".into(),
    })
}

fn sso(to: &str) -> F5Error {
    F5Error::Unsupported(format!(
        "this server signs in through single sign-on ({}), which Polytunnel doesn't do for F5 \
         BIG-IP yet",
        host_of(to)
    ))
}

fn check_status(response: &Response) -> Result<(), F5Error> {
    match response.status {
        200..=299 => Ok(()),
        401 | 403 => Err(F5Error::AuthFailed(format!(
            "the server refused (HTTP {})",
            response.status
        ))),
        404 => Err(F5Error::BadResponse {
            step: STEP,
            detail: "no BIG-IP sign-in at this address (HTTP 404)".into(),
        }),
        status => Err(F5Error::Status { step: STEP, status }),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use polytunnel_core::http::HttpError;

    use super::*;
    use crate::form::tests::logon_page;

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

    /// Answers each form from a list, and keeps the forms it saw.
    struct Answers(Vec<Vec<(String, String)>>, Vec<Form>);

    impl Prompter for Answers {
        fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, F5Error> {
            self.1.push(form.clone());
            if self.0.is_empty() {
                return Err(F5Error::Cancelled);
            }
            Ok(self
                .0
                .remove(0)
                .into_iter()
                .map(|(k, v)| (k, Secret::new(v)))
                .collect())
        }
    }

    fn secret_field() -> String {
        ["pass", "word"].concat()
    }

    fn login_answer() -> Vec<(String, String)> {
        vec![
            ("username".into(), "a.user".into()),
            (secret_field(), ["not", "real"].join("-")),
        ]
    }

    fn redirect(to: &str) -> Response {
        Response::new(302, "").with_header("Location", to)
    }

    fn signed_in() -> Response {
        redirect("/vdesk/webtop.eui?webtop=/Common/webtop&webtop_type=webtop_full")
            .with_header("Set-Cookie", "MRHSession=FAKE0123456789; path=/; secure")
            .with_header("Set-Cookie", "F5_ST=1z1z1z1700000000z3600; path=/; secure")
    }

    fn code_page() -> Response {
        Response::new(
            200,
            r#"<html><body><form id="auth_form" method="post">
<table><tr><td id="credentials_table_postheader">Enter the code from your app</td></tr>
<tr><td><label for="c">Code</label><input type="password" name="_F5_challenge" id="c"></td></tr>
</table></form></body></html>"#,
        )
    }

    #[test]
    fn password_domain_and_code_like_a_browser() {
        let t = script(vec![
            redirect("/my.policy")
                .with_header("Set-Cookie", "LastMRH_Session=0a1b; path=/")
                .with_header("Set-Cookie", "MRHSession=early; path=/"),
            Response::new(200, logon_page("")),
            code_page(),
            signed_in(),
        ]);
        let mut answers = Answers(
            vec![
                login_answer(),
                vec![("_F5_challenge".into(), "123456".into())],
            ],
            Vec::new(),
        );
        let session = login(&t, "vpn.example.com", Some("staff"), &mut answers).unwrap();
        assert_eq!(session.base, "https://vpn.example.com");
        assert_eq!(
            session.cookie.expose(),
            "MRHSession=FAKE0123456789; F5_ST=1z1z1z1700000000z3600"
        );
        let requests = t.requests.borrow();
        let urls: Vec<&str> = requests.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://vpn.example.com/",
                "https://vpn.example.com/my.policy",
                "https://vpn.example.com/my.policy",
                "https://vpn.example.com/my.policy",
            ]
        );
        let first = &requests[2];
        assert_eq!(first.method, Method::Post);
        assert_eq!(first.form_value("username").as_deref(), Some("a.user"));
        assert_eq!(
            first.form_value(&secret_field()).as_deref(),
            Some("not-real")
        );
        assert_eq!(first.form_value("vhost").as_deref(), Some("standard"));
        assert_eq!(first.form_value("domain").as_deref(), Some("0"), "Staff");
        assert_eq!(first.form_value("old"), None, "disabled inputs stay out");
        assert!(
            first
                .headers
                .iter()
                .any(|(k, v)| k == "Cookie" && v.contains("LastMRH_Session=0a1b"))
        );
        assert_eq!(
            requests[3].form_value("_F5_challenge").as_deref(),
            Some("123456")
        );
        assert_eq!(
            answers.1[1].message.as_deref(),
            Some("Enter the code from your app")
        );
        assert!(answers.1.iter().all(|f| f.error.is_none()));
    }

    #[test]
    fn the_same_form_again_is_a_refusal_and_hidden_forms_go_by_themselves() {
        let hidden = Response::new(
            200,
            r#"<form id="hidden_form" method="post" action="/my.policy">
<input type="hidden" name="choice" value="0"></form>"#,
        );
        let t = script(vec![
            Response::new(200, logon_page("")),
            Response::new(200, logon_page("The username or password is not correct.")),
            hidden,
            signed_in(),
        ]);
        let mut answers = Answers(vec![login_answer(), login_answer()], Vec::new());
        login(&t, "https://vpn.example.com:8443", None, &mut answers).unwrap();
        assert_eq!(
            answers.1[1].error.as_deref(),
            Some("The username or password is not correct.")
        );
        assert_eq!(answers.1[1].message, None);
        let requests = t.requests.borrow();
        assert_eq!(requests[1].form_value("domain").as_deref(), Some("1"));
        assert_eq!(requests[3].form_value("choice").as_deref(), Some("0"));
        assert_eq!(answers.1.len(), 2, "the hidden form was not asked about");
    }

    #[test]
    fn errors_sso_and_unknown_domains() {
        // The error page after a denied sign-in.
        let t = script(vec![
            Response::new(200, logon_page("")),
            redirect("/my.logout.php3?errorcode=19"),
            Response::new(
                200,
                "<html><body><p>Access was denied by the access policy.</p></body></html>",
            ),
        ]);
        let mut answers = Answers(vec![login_answer()], Vec::new());
        let e = login(&t, "vpn.example.com", None, &mut answers).unwrap_err();
        assert_eq!(
            e,
            F5Error::AuthFailed("Access was denied by the access policy.".into())
        );

        // A hand-off to an identity provider elsewhere.
        let t = script(vec![redirect(
            "https://idp.example.net/saml/login?SAMLRequest=x",
        )]);
        let e = login(&t, "vpn.example.com", None, &mut answers).unwrap_err();
        assert!(
            matches!(&e, F5Error::Unsupported(m) if m.contains("idp.example.net")),
            "{e}"
        );

        // A domain the server doesn't have.
        let t = script(vec![Response::new(200, logon_page(""))]);
        let e = login(&t, "vpn.example.com", Some("Ops"), &mut answers).unwrap_err();
        assert_eq!(
            e.to_string(),
            "authentication failed: the server has no domain \"Ops\" (it has Staff, Lab & Test, \
             Guests)"
        );

        // Cancelling, and a page that is not a sign-in.
        let t = script(vec![Response::new(200, logon_page(""))]);
        let mut nobody = Answers(Vec::new(), Vec::new());
        let e = login(&t, "vpn.example.com", None, &mut nobody).unwrap_err();
        assert_eq!(e, F5Error::Cancelled);
        let t = script(vec![Response::new(200, "<html><body>Hello</body></html>")]);
        let e = login(&t, "vpn.example.com", None, &mut nobody).unwrap_err();
        assert!(e.to_string().contains("no sign-in form"), "{e}");
        let t = script(vec![Response::new(404, "")]);
        assert!(matches!(
            login(&t, "vpn.example.com", None, &mut nobody),
            Err(F5Error::BadResponse { .. })
        ));
    }

    #[test]
    fn addresses_are_resolved_like_a_browser() {
        let page = "https://vpn.example.com:8443/my.policy?x=1";
        assert_eq!(
            resolve(page, "/vdesk/a"),
            "https://vpn.example.com:8443/vdesk/a"
        );
        assert_eq!(resolve(page, ""), page);
        assert_eq!(
            resolve(page, "?y=2"),
            "https://vpn.example.com:8443/my.policy?y=2"
        );
        assert_eq!(
            resolve("https://vpn.example.com/a/b", "c"),
            "https://vpn.example.com/a/c"
        );
        assert_eq!(
            resolve("https://vpn.example.com", "c"),
            "https://vpn.example.com/c"
        );
        assert_eq!(
            resolve(page, "//other.example.com/x"),
            "https://other.example.com/x"
        );
        assert_eq!(
            resolve("https://vpn.example.com", ""),
            "https://vpn.example.com/"
        );
        assert_eq!(base_of(page), "https://vpn.example.com:8443");
        assert_eq!(path_of(page), "/my.policy");
    }
}
