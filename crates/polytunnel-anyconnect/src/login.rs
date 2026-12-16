//! The sign-in, driven through a [`Transport`] and a [`Prompter`].

use polytunnel_core::Secret;
use polytunnel_core::http::{CookieJar, Request, Response, Transport};

use crate::auth::{Client, Form, Step, init_request, parse_step, reply_request, resolve};
use crate::error::AcError;

/// More answers than this and the server is going round in circles.
const MAX_STEPS: usize = 16;
const MAX_REDIRECTS: usize = 4;

/// Asks the user.
pub trait Prompter {
    /// The answers to `form`'s questions, as `(input name, value)`.
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, AcError>;

    /// A line of progress.
    fn progress(&mut self, _line: &str) {}
}

/// A signed-in session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// `https://host[:port]` of the server that signed in (after redirects).
    pub base: String,
    /// The session token, sent as the `webvpn` cookie.
    pub cookie: Secret,
    pub banner: Option<String>,
}

/// `https://host[:port]` of a URL.
pub fn base_of(url: &str) -> String {
    let rest = url.trim_end_matches('/');
    let after = rest.strip_prefix("https://").unwrap_or(rest);
    let host = after.split(['/', '?']).next().unwrap_or(after);
    format!("https://{host}")
}

fn send(
    t: &dyn Transport,
    mut request: Request,
    jar: &mut CookieJar,
    base: &mut String,
) -> Result<Response, AcError> {
    for _ in 0..=MAX_REDIRECTS {
        let mut sent = request.clone();
        if !jar.is_empty() {
            sent = sent.header("Cookie", &jar.header());
        }
        let response = t.send(&sent)?;
        jar.update(&response);
        if matches!(response.status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response.header("Location")
        {
            let to = resolve(base, location);
            *base = base_of(&to);
            request.url = to;
            continue;
        }
        return Ok(response);
    }
    Err(AcError::BadResponse {
        step: "sign-in",
        detail: "too many redirects".into(),
    })
}

/// Signs in at `url` (the server, or its group URL). `group`: the group to sign in to, when
/// the profile names one; otherwise the server's choice.
pub fn login(
    t: &dyn Transport,
    url: &str,
    client: &Client,
    group: Option<&str>,
    prompter: &mut dyn Prompter,
) -> Result<Session, AcError> {
    let url = if url.starts_with("https://") {
        url.to_string()
    } else {
        format!("https://{url}")
    };
    let mut base = base_of(&url);
    let mut jar = CookieJar::default();
    // First without a group: the answer lists the server's groups, so an unknown one is
    // caught here (a server asked for one it lacks just turns the password down later).
    let mut request = init_request(&url, client, None);
    let mut switched = false;
    for _ in 0..MAX_STEPS {
        let response = send(t, request, &mut jar, &mut base)?;
        let form = match parse_step(&response)? {
            Step::Complete(done) => {
                let cookie = done
                    .token
                    .or_else(|| jar.get("webvpn").map(|c| Secret::new(c.to_string())))
                    .ok_or_else(|| AcError::BadResponse {
                        step: "sign-in",
                        detail: "signed in, but the server gave no session".into(),
                    })?;
                return Ok(Session {
                    base,
                    cookie,
                    banner: done.banner,
                });
            }
            Step::CertificateRequested => return Err(AcError::CertificateRequired),
            Step::Browser { .. } => {
                return Err(AcError::Unsupported(
                    "this server signs in through a browser (single sign-on), which \
                     Polytunnel doesn't do for AnyConnect yet"
                        .into(),
                ));
            }
            Step::Form(form) => *form,
        };
        // The profile's group, when the server has selected another: ask again for that
        // group's form (once).
        let mut chosen = form.groups.as_ref().and_then(|g| g.selected.clone());
        if let (Some(want), Some(list)) = (group, &form.groups) {
            let found = list
                .options
                .iter()
                .find(|(value, label)| value == want || label.eq_ignore_ascii_case(want));
            let Some((value, _)) = found else {
                let names: Vec<&str> = list.options.iter().map(|(_, l)| l.as_str()).collect();
                return Err(AcError::AuthFailed(format!(
                    "the server has no group \"{want}\" (it has {})",
                    names.join(", ")
                )));
            };
            if list.selected.as_deref() != Some(value.as_str()) && !switched {
                switched = true;
                prompter.progress(&format!("Choosing the group {want}..."));
                request = init_request(&url, client, Some(value));
                continue;
            }
            chosen = Some(value.clone());
        } else if let (Some(want), None) = (group, &form.groups) {
            // No list to choose from: name the group in the answer and let the server decide.
            chosen = Some(want.to_string());
        }
        let answers = if form.questions().next().is_some() {
            prompter.answer(&form)?
        } else {
            Vec::new()
        };
        request = reply_request(
            &resolve(&base, &form.action),
            client,
            &form,
            &answers,
            chosen.as_deref(),
        );
    }
    Err(AcError::BadResponse {
        step: "sign-in",
        detail: "the server kept asking".into(),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use polytunnel_core::http::HttpError;

    use super::*;
    use crate::auth::Platform;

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

    struct Answers(Vec<Vec<(&'static str, &'static str)>>, Vec<Form>);

    impl Prompter for Answers {
        fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, AcError> {
            self.1.push(form.clone());
            if self.0.is_empty() {
                return Err(AcError::Cancelled);
            }
            Ok(self
                .0
                .remove(0)
                .into_iter()
                .map(|(k, v)| (k.to_string(), Secret::new(v)))
                .collect())
        }
    }

    fn client() -> Client {
        Client {
            platform: Platform::Windows,
            user_agent: "Open AnyConnect VPN Agent Polytunnel 0.0.0".into(),
            computer: "laptop".into(),
        }
    }

    fn form(groups: &str, selected: &str) -> Response {
        let options: String = groups
            .split(',')
            .map(|g| {
                let sel = if g == selected {
                    r#" selected="true""#
                } else {
                    ""
                };
                format!("<option{sel}>{g}</option>")
            })
            .collect();
        Response::new(
            200,
            format!(
                r#"<config-auth client="vpn" type="auth-request"><auth id="main">
<form action="/auth"><input type="text" name="username" label="Username:"/>
<input type="password" name="password" label="Password:"/>
<select name="group_list" label="GROUP:">{options}</select></form></auth></config-auth>"#
            ),
        )
    }

    fn ocserv_complete() -> Response {
        let mut r = Response::new(
            200,
            r#"<config-auth client="vpn" type="complete"><version who="sg">0.1(1)</version><auth id="success"><title>SSL VPN Service</title></auth></config-auth>"#,
        );
        r.headers
            .push(("Set-Cookie".into(), "webvpn=SESSION0123; Secure".into()));
        r
    }

    #[test]
    fn password_then_code_like_ocserv() {
        let code = Response::new(
            200,
            r#"<config-auth client="vpn" type="auth-request"><auth id="otp"><message>Code</message>
<form action="/auth"><input type="password" name="secondary_password" label="Code:"/></form></auth></config-auth>"#,
        );
        let t = script(vec![form("Default", "Default"), code, ocserv_complete()]);
        let mut answers = Answers(
            vec![
                vec![("username", "a.user"), ("password", "pw")],
                vec![("secondary_password", "123456")],
            ],
            Vec::new(),
        );
        let session = login(&t, "vpn.example.com:8443", &client(), None, &mut answers).unwrap();
        assert_eq!(session.base, "https://vpn.example.com:8443");
        assert_eq!(session.cookie.expose(), "SESSION0123");
        let requests = t.requests.borrow();
        assert_eq!(requests[1].url, "https://vpn.example.com:8443/auth");
        assert!(
            requests[2]
                .body
                .as_ref()
                .unwrap()
                .contains("<secondary_password>123456</secondary_password>")
        );
        assert_eq!(answers.1.len(), 2);
    }

    #[test]
    fn the_profiles_group_is_chosen_first() {
        let t = script(vec![
            form("Staff,Lab", "Staff"),
            form("Staff,Lab", "Lab"),
            ocserv_complete(),
        ]);
        let mut answers = Answers(vec![vec![("username", "u"), ("password", "p")]], Vec::new());
        login(
            &t,
            "https://vpn.example.com",
            &client(),
            Some("Lab"),
            &mut answers,
        )
        .unwrap();
        let requests = t.requests.borrow();
        assert!(
            requests[1]
                .body
                .as_ref()
                .unwrap()
                .contains(r#"type="init""#)
        );
        assert!(
            requests[1]
                .body
                .as_ref()
                .unwrap()
                .contains("<group-select>Lab</group-select>")
        );
        assert!(
            requests[2]
                .body
                .as_ref()
                .unwrap()
                .contains("<group-select>Lab</group-select>")
        );

        let t = script(vec![form("Staff,Lab", "Staff")]);
        let mut answers = Answers(vec![], Vec::new());
        let e = login(
            &t,
            "https://vpn.example.com",
            &client(),
            Some("Ops"),
            &mut answers,
        )
        .unwrap_err();
        assert!(e.to_string().contains("no group \"Ops\""), "{e}");
    }

    #[test]
    fn without_a_list_the_group_goes_in_the_answer() {
        let plain = Response::new(
            200,
            r#"<config-auth client="vpn" type="auth-request"><auth id="main">
<form action="/auth"><input type="text" name="username" label="Username:"/>
<input type="password" name="password" label="Password:"/></form></auth></config-auth>"#,
        );
        let t = script(vec![plain, ocserv_complete()]);
        let mut answers = Answers(vec![vec![("username", "u"), ("password", "p")]], Vec::new());
        login(
            &t,
            "https://vpn.example.com",
            &client(),
            Some("Lab"),
            &mut answers,
        )
        .unwrap();
        let requests = t.requests.borrow();
        assert!(
            !requests[0]
                .body
                .as_ref()
                .unwrap()
                .contains("<group-select>")
        );
        assert!(
            requests[1]
                .body
                .as_ref()
                .unwrap()
                .contains("<group-select>Lab</group-select>")
        );
    }

    #[test]
    fn redirects_and_cookies_are_followed() {
        let mut moved = Response::new(302, "");
        moved
            .headers
            .push(("Location".into(), "https://vpn2.example.com/".into()));
        moved
            .headers
            .push(("Set-Cookie".into(), "webvpncontext=00@ctx; Secure".into()));
        let t = script(vec![moved, form("A", "A"), ocserv_complete()]);
        let mut answers = Answers(vec![vec![("username", "u"), ("password", "p")]], Vec::new());
        let session = login(&t, "https://vpn.example.com", &client(), None, &mut answers).unwrap();
        assert_eq!(session.base, "https://vpn2.example.com");
        let requests = t.requests.borrow();
        assert_eq!(requests[1].url, "https://vpn2.example.com/");
        assert!(
            requests[2]
                .headers
                .iter()
                .any(|(k, v)| k == "Cookie" && v.contains("webvpncontext=00@ctx"))
        );
    }

    #[test]
    fn cancelling_and_certificates() {
        let t = script(vec![form("A", "A")]);
        let mut answers = Answers(vec![], Vec::new());
        assert_eq!(
            login(&t, "https://vpn.example.com", &client(), None, &mut answers),
            Err(AcError::Cancelled)
        );
        let t = script(vec![Response::new(
            200,
            r#"<config-auth client="vpn" type="auth-request"><client-cert-request/></config-auth>"#,
        )]);
        assert_eq!(
            login(&t, "https://vpn.example.com", &client(), None, &mut answers),
            Err(AcError::CertificateRequired)
        );
    }
}
