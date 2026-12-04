//! `polytunnel-sso`: Polytunnel's optional embedded login window, for single sign-on when the
//! default-browser hand-off is not possible.
//!
//! ```text
//! polytunnel-sso --url <login URL> [--title <text>] [--local-proxy]
//! polytunnel-sso --html [--title <text>] [--local-proxy]   (the page comes on standard input)
//! ```
//!
//! `--local-proxy` (Windows): the kill switch is holding traffic, which lets this program out but
//! not the web view's own processes, so the web view goes through a proxy in this program.
//!
//! The web view keeps its data (the sign-in cookies) in `%LOCALAPPDATA%\Polytunnel\WebView2`:
//! its default, next to the program, is inside Program Files, where it can't be created.
//!
//! It shows the login in an embedded web view (WebView2 on Windows, WKWebView on macOS),
//! catches the `globalprotectcallback:` link the portal ends with, or a final page that carries
//! the SAML result in its source, and prints one JSON line to standard output:
//! `{"result":"callback","value":...}`, `{"result":"page","value":...}` or
//! `{"result":"closed"}`. Linux builds print `{"result":"unavailable"}`: use the default
//! browser there.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
// Elsewhere only the "unavailable" stub is built, so the window's helpers go unused.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]

use std::io::Read;

#[cfg_attr(not(windows), allow(dead_code))]
mod proxy;

/// What the window ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Callback(String),
    Page(String),
    Closed,
}

impl Outcome {
    fn json(&self) -> String {
        let (result, value) = match self {
            Outcome::Callback(v) => ("callback", Some(v)),
            Outcome::Page(v) => ("page", Some(v)),
            Outcome::Closed => ("closed", None),
        };
        let mut map = serde_json::Map::new();
        map.insert("result".into(), result.into());
        if let Some(v) = value {
            map.insert("value".into(), v.clone().into());
        }
        serde_json::Value::Object(map).to_string()
    }
}

/// What to show.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Url(String),
    Html(String),
}

struct Args {
    source: Source,
    title: String,
    /// Send the web view's traffic through this program (see the module notes).
    local_proxy: bool,
}

fn parse_args(
    args: &[String],
    stdin: impl FnOnce() -> std::io::Result<String>,
) -> Result<Args, String> {
    let mut url = None;
    let mut html = false;
    let mut title = "Sign in".to_string();
    let mut local_proxy = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--url" => url = Some(it.next().ok_or("--url needs a value")?.clone()),
            "--html" => html = true,
            "--local-proxy" => local_proxy = true,
            "--title" => title = it.next().ok_or("--title needs a value")?.clone(),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let source = match (url, html) {
        (Some(u), false) if u.starts_with("https://") || u.starts_with("http://127.0.0.1") => {
            Source::Url(u)
        }
        (Some(_), false) => return Err("--url must be an https:// address".into()),
        (None, true) => Source::Html(stdin().map_err(|e| e.to_string())?),
        _ => return Err("give either --url <address> or --html".into()),
    };
    Ok(Args {
        source,
        title,
        local_proxy,
    })
}

/// Whether a page's source carries a SAML result (GlobalProtect puts it in a comment).
fn carries_result(source: &str) -> bool {
    source.contains("<saml-auth-status>") || source.contains("<prelogin-cookie>")
}

/// Runs in every page: hands the whole source to us once it is loaded, if it has a result.
const PAGE_SCRIPT: &str = r#"
window.addEventListener('DOMContentLoaded', function () {
  try {
    var source = new XMLSerializer().serializeToString(document);
    if (source.indexOf('<saml-auth-status>') >= 0 || source.indexOf('<prelogin-cookie>') >= 0) {
      window.ipc.postMessage(source);
    }
  } catch (e) {}
});
"#;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args, || {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map(|_| s)
    }) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("polytunnel-sso: {e}");
            std::process::exit(2);
        }
    };
    window::run(args);
}

#[cfg(any(windows, target_os = "macos"))]
mod window {
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::window::WindowBuilder;
    use wry::{WebContext, WebViewBuilder};

    use super::{Args, Outcome, PAGE_SCRIPT, Source, carries_result};

    /// Where the web view keeps its data: per user, and apart for the proxied mode (the web
    /// view refuses to share a folder between different start options).
    #[cfg(windows)]
    fn data_folder(local_proxy: bool) -> Result<Option<std::path::PathBuf>, String> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
        let dir = std::path::PathBuf::from(base)
            .join("Polytunnel")
            .join(if local_proxy {
                "WebView2-held"
            } else {
                "WebView2"
            });
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create the web view's folder {}: {e}", dir.display()))?;
        Ok(Some(dir))
    }

    #[cfg(not(windows))]
    fn data_folder(_local_proxy: bool) -> Result<Option<std::path::PathBuf>, String> {
        Ok(None)
    }

    fn fail(message: &str) -> ! {
        eprintln!("polytunnel-sso: {message}");
        std::process::exit(1);
    }

    pub fn run(args: Args) -> ! {
        let event_loop = EventLoopBuilder::<Outcome>::with_user_event().build();
        let window = match WindowBuilder::new()
            .with_title(&args.title)
            .with_inner_size(LogicalSize::new(520.0, 720.0))
            .build(&event_loop)
        {
            Ok(w) => w,
            Err(e) => {
                eprintln!("polytunnel-sso: cannot open a window: {e}");
                std::process::exit(1);
            }
        };
        let on_navigate = event_loop.create_proxy();
        let on_ipc = event_loop.create_proxy();
        let mut context =
            WebContext::new(data_folder(args.local_proxy).unwrap_or_else(|e| fail(&e)));
        let builder = WebViewBuilder::new_with_web_context(&mut context);
        #[cfg(windows)]
        let builder = if args.local_proxy {
            let address = super::proxy::start(443)
                .unwrap_or_else(|e| fail(&format!("cannot start the sign-in proxy: {e}")));
            builder.with_proxy_config(wry::ProxyConfig::Http(wry::ProxyEndpoint {
                host: address.ip().to_string(),
                port: address.port().to_string(),
            }))
        } else {
            builder
        };
        let builder = builder
            .with_initialization_script(PAGE_SCRIPT)
            .with_navigation_handler(move |url| {
                if url
                    .to_ascii_lowercase()
                    .starts_with("globalprotectcallback:")
                {
                    let _ = on_navigate.send_event(Outcome::Callback(url));
                    return false;
                }
                true
            })
            .with_ipc_handler(move |request| {
                let body = request.into_body();
                if carries_result(&body) {
                    let _ = on_ipc.send_event(Outcome::Page(body));
                }
            });
        let builder = match args.source {
            Source::Url(url) => builder.with_url(url),
            Source::Html(html) => builder.with_html(html),
        };
        let webview = match builder.build(&window) {
            Ok(w) => w,
            Err(e) => {
                let text = e.to_string();
                let hint = if text.contains("0x80070002") {
                    " (is the Microsoft Edge WebView2 Runtime installed?)"
                } else {
                    ""
                };
                fail(&format!("cannot start the web view: {text}{hint}"));
            }
        };
        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::Wait;
            let _ = (&webview, &context);
            let outcome = match event {
                Event::UserEvent(outcome) => Some(outcome),
                Event::WindowEvent {
                    event: WindowEvent::CloseRequested,
                    ..
                } => Some(Outcome::Closed),
                _ => None,
            };
            if let Some(outcome) = outcome {
                println!("{}", outcome.json());
                std::process::exit(0);
            }
        })
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod window {
    use super::Args;

    pub fn run(_args: Args) -> ! {
        println!(r#"{{"result":"unavailable"}}"#);
        std::process::exit(3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn arguments() {
        let a = parse_args(
            &args(&["--url", "https://login.example.com/x"]),
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(a.source, Source::Url("https://login.example.com/x".into()));
        assert_eq!(a.title, "Sign in");
        let a = parse_args(&args(&["--html", "--title", "Portal"]), || {
            Ok("<html/>".into())
        })
        .unwrap();
        assert_eq!(a.source, Source::Html("<html/>".into()));
        assert_eq!(a.title, "Portal");
        for bad in [
            &["--url", "file:///etc/passwd"][..],
            &["--url"],
            &[],
            &["--url", "https://a.example.com", "--html"],
            &["-x"],
        ] {
            assert!(
                parse_args(&args(bad), || Ok(String::new())).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn outcomes_are_one_json_line() {
        assert_eq!(Outcome::Closed.json(), r#"{"result":"closed"}"#);
        let line = Outcome::Callback("globalprotectcallback:abc".into()).json();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["result"], "callback");
        assert_eq!(v["value"], "globalprotectcallback:abc");
        assert!(!Outcome::Page("a\nb".into()).json().contains('\n'));
    }

    #[test]
    fn result_pages_are_recognised() {
        assert!(carries_result(
            "<!-- <saml-auth-status>1</saml-auth-status> -->"
        ));
        assert!(!carries_result("<html><body>Welcome</body></html>"));
    }
}
