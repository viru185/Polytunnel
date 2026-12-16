//! The sign-in: a username and password posted to the server's login page, redirects
//! followed, and the session cookie (`ANsession...`) kept.

use polytunnel_core::Secret;
use polytunnel_core::http::{CookieJar, Request, Response, Transport};

use crate::ArrayError;

/// Where the sign-in form is posted.
pub const LOGIN_PATH: &str = "/prx/000/http/localhost/login";
/// The sign-in page's script, which lists the server's sign-in methods.
pub const METHODS_PATH: &str = "/prx/000/http/localhost/an_login.js";
/// The logout.
pub const LOGOUT_PATH: &str = "/prx/000/http/localhost/logout";
/// The session cookie's name starts with this.
pub const SESSION_COOKIE: &str = "ANsession";

const MAX_REDIRECTS: usize = 8;

/// A signed-in session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// `https://host[:port]` of the server that signed in.
    pub base: String,
    /// Every cookie the server set, as the `Cookie` header sends them.
    pub cookies: Secret,
}

/// `https://host[:port]` of a URL.
pub fn base_of(url: &str) -> String {
    let after = url.strip_prefix("https://").unwrap_or(url);
    let host = after.split(['/', '?', '#']).next().unwrap_or(after);
    format!("https://{host}")
}

fn bad(step: &'static str, detail: impl Into<String>) -> ArrayError {
    ArrayError::BadResponse {
        step,
        detail: detail.into(),
    }
}

/// Where a redirect from `current` to `location` goes. Only `https://` is followed.
fn resolve(current: &str, location: &str) -> Result<String, ArrayError> {
    let location = location.trim();
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.contains("://") {
        return Err(bad(
            "sign-in",
            "the server sent the sign-in to an unencrypted or unknown address",
        ));
    }
    let base = base_of(current);
    if location.starts_with('/') {
        return Ok(format!("{base}{location}"));
    }
    let path = current[base.len()..].split(['?', '#']).next().unwrap_or("");
    let dir = path.rfind('/').map_or("/", |slash| &path[..=slash]);
    Ok(format!("{base}{dir}{location}"))
}

/// Sends `request` and follows redirects (as a GET, the way a browser does), keeping the
/// cookies in `jar`.
fn send(
    t: &dyn Transport,
    mut request: Request,
    jar: &mut CookieJar,
    user_agent: &str,
) -> Result<Response, ArrayError> {
    for _ in 0..=MAX_REDIRECTS {
        let mut sent = request.clone().header("User-Agent", user_agent);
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
                return Err(bad(
                    "sign-in",
                    "the server sent the sign-in to another server",
                ));
            }
            request = Request::get(to);
            continue;
        }
        return Ok(response);
    }
    Err(bad("sign-in", "too many redirects"))
}

/// The sign-in methods the page's script lists, and the one it chooses by default:
/// `var _AN_aaa_method = [{"name": ...}, ...]` and `var _AN_aaa_method_idx = N`.
pub fn methods(script: &str) -> (Vec<String>, Option<usize>) {
    let value_of = |name: &str| -> Option<&str> {
        let start = script.find(name)? + name.len();
        let rest = script[start..].trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        Some(rest)
    };
    let list = value_of("_AN_aaa_method ").or_else(|| value_of("_AN_aaa_method="));
    let names: Vec<String> = list
        .and_then(|rest| {
            serde_json::Deserializer::from_str(rest)
                .into_iter::<serde_json::Value>()
                .next()?
                .ok()
        })
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|m| m.get("name")?.as_str().map(str::to_string))
        .collect();
    let index = value_of("_AN_aaa_method_idx").and_then(|rest| {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<usize>().ok()
    });
    let index = index.filter(|i| *i < names.len());
    (names, index)
}

/// The server's default sign-in method, from its sign-in page's script. `None` when the
/// script can't be read or lists none.
fn default_method(
    t: &dyn Transport,
    base: &str,
    jar: &mut CookieJar,
    user_agent: &str,
) -> Result<Option<String>, ArrayError> {
    let response = send(
        t,
        Request::get(format!("{base}{METHODS_PATH}")),
        jar,
        user_agent,
    )?;
    if !response.is_success() {
        return Ok(None);
    }
    let (names, index) = methods(&response.body);
    Ok(index
        .or((!names.is_empty()).then_some(0))
        .map(|i| names[i].clone()))
}

/// Signs in to `server` (`https://host[:port]`) with a username and password. `method`: the
/// sign-in method to use; `None` takes the server's default (read from its sign-in page).
pub fn login(
    t: &dyn Transport,
    server: &str,
    user_agent: &str,
    username: &str,
    password: &Secret,
    method: Option<&str>,
    progress: &mut dyn FnMut(&str),
) -> Result<Session, ArrayError> {
    let base = base_of(&if server.starts_with("https://") {
        server.to_string()
    } else {
        format!("https://{server}")
    });
    let mut jar = CookieJar::default();
    let (method, chosen) = match method.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => (m.to_string(), true),
        None => match default_method(t, &base, &mut jar, user_agent)? {
            Some(m) => {
                progress(&format!("Signing in with the server's method \"{m}\"..."));
                (m, false)
            }
            None => {
                progress("The server lists no sign-in method; leaving it to the server...");
                (String::new(), false)
            }
        },
    };
    let fields = [
        ("method", method.as_str()),
        ("uname", username),
        ("pwd", password.expose()),
    ];
    let request = Request::post_form(format!("{base}{LOGIN_PATH}"), fields);
    let response = send(t, request, &mut jar, user_agent)?;
    let session = jar
        .header()
        .split("; ")
        .any(|pair| pair.starts_with(SESSION_COOKIE));
    if response.status == 200 && !response.body.trim().is_empty() && session {
        return Ok(Session {
            base,
            cookies: Secret::new(jar.header()),
        });
    }
    if !response.is_success() {
        return Err(ArrayError::Status {
            step: "sign-in",
            status: response.status,
        });
    }
    Err(ArrayError::AuthFailed(if chosen {
        "the server didn't accept the username or password".into()
    } else {
        "the server didn't accept the username or password (if they are right, set the \
         profile's sign-in method)"
            .into()
    }))
}

/// The logout: `GET /prx/000/http/localhost/logout` with the session's cookies.
pub fn logout_request(base: &str, cookies: &Secret, user_agent: &str) -> Request {
    Request::get(format!("{base}{LOGOUT_PATH}"))
        .header("User-Agent", user_agent)
        .header("Cookie", cookies.expose())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use polytunnel_core::http::HttpError;

    use super::*;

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
    fn secret() -> Secret {
        Secret::new(format!("pw-{}", 6007 * 3))
    }

    const SCRIPT: &str = r#"var x = 1;
var _AN_aaa_method = [ {"name": "LocalDB", "desc": "Local"}, {"name": "Radius", "desc": "Token"} ];
var _AN_aaa_method_idx = 1;
"#;

    fn signed_in() -> Vec<Response> {
        vec![
            Response::new(302, "")
                .with_header("Location", "/prx/000/http/localhost/welcome")
                .with_header("Set-Cookie", "ANsession01234=FAKEsession; path=/; secure"),
            Response::new(200, "<html>welcome</html>")
                .with_header("Set-Cookie", "ANStatus=1; path=/"),
        ]
    }

    #[test]
    fn the_method_list() {
        let (names, index) = methods(SCRIPT);
        assert_eq!(names, ["LocalDB", "Radius"]);
        assert_eq!(index, Some(1));
        assert_eq!(methods("var _AN_aaa_method_idx = 3;"), (Vec::new(), None));
        assert_eq!(methods("nothing here"), (Vec::new(), None));
    }

    #[test]
    fn signs_in_with_the_servers_default_method() {
        let mut responses = vec![Response::new(200, SCRIPT)];
        responses.extend(signed_in());
        let t = script(responses);
        let mut lines = Vec::new();
        let session = login(
            &t,
            "vpn.example.com:8443",
            "UA",
            "a.user",
            &secret(),
            None,
            &mut |l| lines.push(l.to_string()),
        )
        .unwrap();
        assert_eq!(session.base, "https://vpn.example.com:8443");
        assert_eq!(
            session.cookies.expose(),
            "ANsession01234=FAKEsession; ANStatus=1"
        );
        assert!(lines[0].contains("\"Radius\""));
        let requests = t.requests.borrow();
        assert_eq!(
            requests[0].url,
            "https://vpn.example.com:8443/prx/000/http/localhost/an_login.js"
        );
        let post = &requests[1];
        assert_eq!(
            post.url,
            "https://vpn.example.com:8443/prx/000/http/localhost/login"
        );
        assert_eq!(post.form_value("method").as_deref(), Some("Radius"));
        assert_eq!(post.form_value("uname").as_deref(), Some("a.user"));
        assert_eq!(post.form_value("pwd").as_deref(), Some(secret().expose()));
        assert!(
            requests[2]
                .headers
                .iter()
                .any(|(k, v)| k == "Cookie" && v.contains("ANsession01234=FAKEsession"))
        );
        let logout = logout_request(&session.base, &session.cookies, "UA");
        assert!(logout.url.ends_with("/prx/000/http/localhost/logout"));
    }

    #[test]
    fn the_profiles_method_and_a_refusal() {
        let t = script(vec![Response::new(200, "<html>Login failed</html>")]);
        let e = login(
            &t,
            "https://vpn.example.com",
            "UA",
            "a.user",
            &secret(),
            Some("LocalDB"),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(e, ArrayError::AuthFailed(_)));
        assert!(!e.to_string().contains("method"));
        assert_eq!(
            t.requests.borrow()[0].form_value("method").as_deref(),
            Some("LocalDB")
        );

        // No method anywhere: an empty one, and a hint when it fails.
        let t = script(vec![
            Response::new(404, ""),
            Response::new(200, "<html>Login failed</html>"),
        ]);
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            "a.user",
            &secret(),
            None,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(e.to_string().contains("sign-in method"));
        assert_eq!(
            t.requests.borrow()[1].form_value("method").as_deref(),
            Some("")
        );

        let t = script(vec![Response::new(500, "")]);
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            "u",
            &secret(),
            Some("m"),
            &mut |_| {},
        );
        assert!(matches!(e, Err(ArrayError::Status { status: 500, .. })));
    }

    #[test]
    fn redirects_stay_on_the_server() {
        let t = script(vec![
            Response::new(302, "").with_header("Location", "https://elsewhere.example.org/"),
        ]);
        let e = login(
            &t,
            "vpn.example.com",
            "UA",
            "u",
            &secret(),
            Some("m"),
            &mut |_| {},
        );
        assert!(e.unwrap_err().to_string().contains("another server"));
        assert_eq!(
            resolve(
                "https://vpn.example.com/prx/000/http/localhost/login",
                "welcome"
            )
            .unwrap(),
            "https://vpn.example.com/prx/000/http/localhost/welcome"
        );
        assert!(resolve("https://vpn.example.com/", "http://vpn.example.com/").is_err());
    }
}
