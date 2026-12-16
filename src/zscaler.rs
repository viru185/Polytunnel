//! Zscaler Internet Access through the company's PAC file ([ADR 0007]). There is no tunnel:
//! "connected" means the user's own system proxy uses the PAC file ([`crate::sysproxy`]).
//! The service is not involved, so the window, the tray and `polytunnel status` read this
//! connection from the proxy journal ([`with_proxy`]).
//!
//! One connection at a time: connecting a Zscaler profile ends the service's tunnel, and a
//! tunnel turns the proxy off before it comes up ([`off_for_tunnel`]).
//!
//! [ADR 0007]: ../docs/adr/0007-zscaler-proxy-only.md

use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use polytunnel_core::http::{Request, Transport};
use polytunnel_core::ipc::Status;
use polytunnel_core::profile::{Profile, ZscalerProfile, host_of, normalize_server};
use polytunnel_http::UreqTransport;

use crate::cli::{AuthArgs, AuthTarget};
use crate::sysproxy::{self, Journal, ProxyBackend, Record};
use crate::{auth, browser, connect};

/// Zscaler's page that says whether this computer's web traffic goes through Zscaler. It is
/// opened in the browser (which uses the system proxy) only when the user clicks "Check";
/// Polytunnel itself never contacts it.
pub const CHECK_URL: &str = "https://ip.zscaler.com";

/// The `transport` of the status a Zscaler connection shows.
pub const TRANSPORT: &str = "proxy";

/// What a connected Zscaler profile does, in one sentence.
pub const CONNECTED: &str = "Web traffic goes through Zscaler (proxy)";

/// How many redirects fetching the PAC file follows.
const MAX_REDIRECTS: usize = 3;

/// How long connecting waits for the service to end its tunnel.
const TUNNEL_STOP: Duration = Duration::from_secs(15);

/// An `https://` address a person typed, as it is used: `https://` is added when no scheme is
/// given; other schemes, user names, spaces and quotes are refused. `what` names it in errors.
pub fn check_url(input: &str, what: &str) -> Result<String, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err(format!("Enter the {what}."));
    }
    let url = match text.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => format!("https://{rest}"),
        Some(_) => return Err(format!("The {what} must start with https://.")),
        None => format!("https://{text}"),
    };
    if url.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '<' | '>' | '`')
    }) {
        return Err(format!("The {what} can't contain spaces or quotes."));
    }
    normalize_server(&url).map_err(|e| format!("The {what} isn't usable: {e}."))?;
    Ok(url)
}

/// The PAC file's address, checked ([`check_url`]).
pub fn check_pac_url(input: &str) -> Result<String, String> {
    check_url(input, "PAC address")
}

/// Does `body` look like a PAC file (a script with `FindProxyForURL`)?
pub fn is_pac(body: &str) -> bool {
    body.contains("FindProxyForURL")
}

/// Fetches the PAC file once and checks that it is one. Follows a few redirects, to
/// `https://` addresses only.
pub fn check_pac(transport: &dyn Transport, url: &str) -> Result<(), String> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let response = transport
            .send(&Request::get(&url).header("Accept", "*/*"))
            .map_err(|e| format!("the PAC address can't be reached ({e})"))?;
        match response.status {
            301 | 302 | 303 | 307 | 308 => {
                let next = response
                    .header("location")
                    .ok_or("the PAC address redirects without saying where")?;
                url = match next.strip_prefix('/') {
                    // A path on the same server.
                    Some(path) if !path.starts_with('/') => {
                        let base = normalize_server(&url).map_err(|e| e.to_string())?;
                        format!("{base}/{path}")
                    }
                    _ if next.starts_with("https://") => next.to_string(),
                    _ => return Err("the PAC address redirects to a non-HTTPS address".into()),
                };
            }
            200 if is_pac(&response.body) => return Ok(()),
            200 => {
                return Err("the PAC address doesn't give a PAC file (it has no \
                            FindProxyForURL). Check the address with IT"
                    .into());
            }
            status => return Err(format!("the PAC address answered HTTP {status}")),
        }
    }
    Err("the PAC address redirects too many times".into())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What connecting uses; tests put fakes here.
pub struct Setup<'a> {
    pub transport: &'a dyn Transport,
    pub system: &'a mut dyn ProxyBackend,
    pub journal: &'a Journal,
    /// Opens a page in the default browser.
    pub open: &'a dyn Fn(&str) -> Result<(), String>,
    pub now_unix: u64,
}

/// Connects `profile` (called `name`): checks the PAC file, points the system proxy at it and
/// opens the sign-in page. `cancelled` is asked before and after the proxy changes; a
/// cancelled connection leaves the proxy as it was. Ends with what to tell the user.
pub fn connect_with(
    name: &str,
    profile: &ZscalerProfile,
    setup: Setup,
    progress: &mut dyn FnMut(String),
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let pac_url = check_pac_url(&profile.pac_url)?;
    let sign_in = match profile.sign_in_url.as_deref() {
        Some(url) => Some(check_url(url, "sign-in page")?),
        None => None,
    };
    progress(format!("Checking the PAC file at {}...", host_of(&pac_url)));
    check_pac(setup.transport, &pac_url)?;
    if cancelled() {
        return Err(connect::CANCELLED.into());
    }
    progress("Setting this computer's proxy to the PAC file...".into());
    sysproxy::turn_on(setup.system, setup.journal, name, &pac_url, setup.now_unix)?;
    if cancelled() {
        sysproxy::turn_off(setup.system, setup.journal)?;
        return Err(connect::CANCELLED.into());
    }
    if let Some(url) = sign_in {
        progress("Opening your company's sign-in page...".into());
        if let Err(e) = (setup.open)(&url) {
            progress(format!(
                "The sign-in page didn't open ({e}). Open {url} in your browser."
            ));
        }
    }
    Ok(format!("Connected to {name}. {CONNECTED}."))
}

/// [`connect_with`] on this computer, after ending a tunnel the service has on.
pub fn connect(
    name: &str,
    profile: &ZscalerProfile,
    progress: &mut dyn FnMut(String),
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    if let Ok(status) = connect::status()
        && tunnel_active(&status)
    {
        progress("Disconnecting the VPN first...".into());
        connect::disconnect()?;
        let started = Instant::now();
        while connect::status().is_ok_and(|s| tunnel_active(&s))
            && started.elapsed() < TUNNEL_STOP
            && !cancelled()
        {
            thread::sleep(Duration::from_millis(250));
        }
    }
    let mut system = sysproxy::native();
    connect_with(
        name,
        profile,
        Setup {
            transport: &UreqTransport::new(),
            system: &mut *system,
            journal: &Journal::native(),
            open: &browser::open,
            now_unix: now_unix(),
        },
        progress,
        cancelled,
    )
}

/// Turns the Zscaler proxy off when it is on, putting the user's own settings back; `None`
/// when it wasn't on.
pub fn turn_off() -> Result<Option<Record>, String> {
    let journal = Journal::native();
    if !journal.path().exists() {
        return Ok(None);
    }
    sysproxy::turn_off(&mut *sysproxy::native(), &journal)
}

/// Disconnect, whatever is connected: the Zscaler proxy when it is on, else the service's
/// tunnel (also when the proxy journal can't be read, so a tunnel can always be ended).
pub fn disconnect() -> Result<(), String> {
    match turn_off() {
        Ok(Some(_)) => Ok(()),
        Ok(None) => connect::disconnect(),
        Err(e) => {
            let _ = connect::disconnect();
            Err(e)
        }
    }
}

/// Before the service brings a tunnel up: the Zscaler proxy goes off (one connection at a
/// time). A problem is told through `progress` and does not stop the tunnel.
pub fn off_for_tunnel(progress: &mut dyn FnMut(String)) {
    match turn_off() {
        Ok(Some(record)) => progress(format!(
            "Turned off the Zscaler proxy of {}; your own proxy settings are back.",
            record.profile
        )),
        Ok(None) => {}
        Err(e) => progress(format!("Couldn't turn off the Zscaler proxy: {e}")),
    }
}

/// When the tray starts: a journal left behind means Polytunnel stopped (a crash, a restart)
/// while a Zscaler profile was connected, so the user's own settings go back. What happened,
/// for the app log.
pub fn recover() -> Option<String> {
    match turn_off() {
        Ok(Some(record)) => Some(format!(
            "put back the proxy settings that Zscaler profile '{}' had replaced",
            record.profile
        )),
        Ok(None) => None,
        Err(e) => Some(format!("cannot put back the proxy settings: {e}")),
    }
}

/// Does the service have a tunnel on, or on its way?
fn tunnel_active(status: &Status) -> bool {
    matches!(
        status,
        Status::Connecting { .. }
            | Status::NeedsInput { .. }
            | Status::Connected { .. }
            | Status::Reconnecting { .. }
            | Status::Disconnecting { .. }
    )
}

/// The status a connected Zscaler profile shows.
pub fn status_of(record: &Record) -> Status {
    Status::Connected {
        profile: record.profile.clone(),
        server: host_of(&record.pac_url),
        addresses: Vec::new(),
        transport: TRANSPORT.into(),
        since_unix: record.since_unix,
        notice: None,
        gateway: None,
        bytes_in: 0,
        bytes_out: 0,
    }
}

/// Is `status` a Zscaler connection ([`status_of`])?
pub fn is_proxy(status: &Status) -> bool {
    matches!(status, Status::Connected { transport, .. } if transport == TRANSPORT)
}

/// The status to show: the service's, unless a Zscaler profile is connected (`proxy`) and the
/// service has no tunnel on (or can't be asked).
pub fn overlay(service: Result<Status, String>, proxy: Option<&Record>) -> Result<Status, String> {
    match (proxy, &service) {
        (Some(record), Ok(status)) if !tunnel_active(status) => Ok(status_of(record)),
        (Some(record), Err(_)) => Ok(status_of(record)),
        _ => service,
    }
}

/// [`overlay`] with the user's proxy journal (read on every status poll; it is tiny).
pub fn with_proxy(service: Result<Status, String>) -> Result<Status, String> {
    let record = Journal::native().read().ok().flatten();
    overlay(service, record.as_ref())
}

/// `polytunnel connect <profile>` when the profile is a Zscaler one; `None` for every other
/// kind (and for a profile that can't be read: the usual path says why).
pub fn run_connect(args: &AuthArgs) -> Option<i32> {
    let AuthTarget::Profile(name) = &args.target else {
        return None;
    };
    let Ok(Profile::Zscaler(_)) = auth::load_profile(name) else {
        return None;
    };
    let result = auth::resolve(args).and_then(|profile| match profile {
        Profile::Zscaler(p) => connect(name, &p, &mut |line| eprintln!("{line}"), &|| false),
        _ => Err(format!("'{name}' is no longer a Zscaler profile")),
    });
    Some(match result {
        Ok(message) => {
            println!("{message}");
            0
        }
        Err(e) => {
            eprintln!("polytunnel: could not connect: {e}");
            1
        }
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use polytunnel_core::http::{HttpError, Response};

    use super::*;
    use crate::sysproxy::{Memory, PAC_ONLY, temp_journal};

    /// Answers each URL from a list; never touches the network.
    struct FakeServer {
        pages: Vec<(&'static str, Response)>,
        asked: RefCell<Vec<String>>,
    }

    impl Transport for FakeServer {
        fn send(&self, request: &Request) -> Result<Response, HttpError> {
            self.asked.borrow_mut().push(request.url.clone());
            self.pages
                .iter()
                .find(|(url, _)| *url == request.url)
                .map(|(_, r)| r.clone())
                .ok_or_else(|| HttpError("no route to host".into()))
        }
    }

    const PAC_URL: &str = "https://pac.example.net/org/proxy.pac";
    const PAC: &str =
        "function FindProxyForURL(url, host) {\n  return \"PROXY 192.0.2.10:80; DIRECT\";\n}\n";

    fn server(pages: Vec<(&'static str, Response)>) -> FakeServer {
        FakeServer {
            pages,
            asked: RefCell::new(Vec::new()),
        }
    }

    fn profile() -> ZscalerProfile {
        ZscalerProfile {
            pac_url: PAC_URL.into(),
            sign_in_url: Some("https://login.example.com/start".into()),
            ..ZscalerProfile::default()
        }
    }

    #[test]
    fn addresses_are_checked() {
        assert_eq!(
            check_pac_url(" HTTPS://pac.example.net/a.pac ").unwrap(),
            "https://pac.example.net/a.pac"
        );
        assert_eq!(
            check_pac_url("pac.example.net/a.pac").unwrap(),
            "https://pac.example.net/a.pac"
        );
        assert_eq!(
            check_pac_url("https://pac.example.net:8443/a.pac?org=1").unwrap(),
            "https://pac.example.net:8443/a.pac?org=1"
        );
        for bad in [
            "",
            "http://pac.example.net/a.pac",
            "file:///etc/proxy.pac",
            "https://someone@pac.example.net/a.pac",
            "https://pac.example.net/a b.pac",
            "https://pac.example.net/a'.pac",
            "https://bad host.example.net/",
            "https://pac.example.net:0/a.pac",
        ] {
            assert!(check_pac_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pac_files_are_recognized() {
        assert!(is_pac(PAC));
        assert!(!is_pac("<html><body>Sign in</body></html>"));
        assert!(!is_pac(""));
        let ok = server(vec![(PAC_URL, Response::new(200, PAC))]);
        check_pac(&ok, PAC_URL).unwrap();
        // A sign-in page instead of the script, an error, no answer.
        let html = server(vec![(PAC_URL, Response::new(200, "<html>Sign in</html>"))]);
        assert!(
            check_pac(&html, PAC_URL)
                .unwrap_err()
                .contains("FindProxyForURL")
        );
        let missing = server(vec![(PAC_URL, Response::new(404, ""))]);
        assert!(check_pac(&missing, PAC_URL).unwrap_err().contains("404"));
        assert!(
            check_pac(&server(vec![]), PAC_URL)
                .unwrap_err()
                .contains("can't be reached")
        );
    }

    #[test]
    fn pac_redirects_stay_on_https() {
        let moved = server(vec![
            (
                PAC_URL,
                Response::new(302, "").with_header("Location", "/v2/proxy.pac"),
            ),
            (
                "https://pac.example.net/v2/proxy.pac",
                Response::new(200, PAC),
            ),
        ]);
        check_pac(&moved, PAC_URL).unwrap();
        let plain = server(vec![(
            PAC_URL,
            Response::new(301, "").with_header("Location", "http://pac.example.net/proxy.pac"),
        )]);
        assert!(check_pac(&plain, PAC_URL).is_err());
        let looping = server(vec![(
            PAC_URL,
            Response::new(302, "").with_header("Location", PAC_URL),
        )]);
        assert!(
            check_pac(&looping, PAC_URL)
                .unwrap_err()
                .contains("too many")
        );
        assert_eq!(looping.asked.borrow().len(), MAX_REDIRECTS + 1);
    }

    #[test]
    fn connecting_sets_the_proxy_and_opens_the_sign_in_page() {
        let journal = temp_journal("zscaler-connect");
        let mut system = Memory {
            flags: 0x1,
            ..Memory::default()
        };
        let opened = RefCell::new(Vec::new());
        let open = |url: &str| -> Result<(), String> {
            opened.borrow_mut().push(url.to_string());
            Ok(())
        };
        let mut lines = Vec::new();
        let message = connect_with(
            "web",
            &profile(),
            Setup {
                transport: &server(vec![(PAC_URL, Response::new(200, PAC))]),
                system: &mut system,
                journal: &journal,
                open: &open,
                now_unix: 42,
            },
            &mut |line| lines.push(line),
            &|| false,
        )
        .unwrap();
        assert!(message.contains(CONNECTED), "{message}");
        assert_eq!(system.flags, PAC_ONLY);
        assert_eq!(system.autoconfig_url.as_deref(), Some(PAC_URL));
        assert_eq!(*opened.borrow(), ["https://login.example.com/start"]);

        // The window and the tray show it, the service's state notwithstanding.
        let record = journal.read().unwrap().unwrap();
        let shown = overlay(Ok(Status::Idle {}), Some(&record)).unwrap();
        assert!(is_proxy(&shown));
        let Status::Connected {
            profile,
            server,
            since_unix,
            ..
        } = &shown
        else {
            panic!("{shown:?}");
        };
        assert_eq!(
            (profile.as_str(), server.as_str(), *since_unix),
            ("web", "pac.example.net", 42)
        );
        assert!(is_proxy(
            &overlay(
                Err("cannot reach the Polytunnel service".into()),
                Some(&record)
            )
            .unwrap()
        ));
        // A tunnel the service has on is shown instead; without a record nothing changes.
        let tunnel = Status::Connecting {
            profile: "vpn".into(),
        };
        assert_eq!(
            overlay(Ok(tunnel.clone()), Some(&record)),
            Ok(tunnel.clone())
        );
        assert_eq!(overlay(Ok(Status::Idle {}), None), Ok(Status::Idle {}));

        sysproxy::turn_off(&mut system, &journal).unwrap();
        assert_eq!(system.flags, 0x1);
        assert_eq!(system.autoconfig_url, None);
    }

    #[test]
    fn a_bad_pac_file_changes_nothing() {
        let journal = temp_journal("zscaler-bad-pac");
        let mut system = Memory::default();
        let open = |_: &str| -> Result<(), String> { panic!("nothing to open") };
        let result = connect_with(
            "web",
            &profile(),
            Setup {
                transport: &server(vec![(PAC_URL, Response::new(200, "<html></html>"))]),
                system: &mut system,
                journal: &journal,
                open: &open,
                now_unix: 1,
            },
            &mut |_| {},
            &|| false,
        );
        assert!(result.is_err());
        assert_eq!(system, Memory::default());
        assert!(!journal.path().exists());
    }

    #[test]
    fn cancelling_leaves_the_proxy_as_it_was() {
        let journal = temp_journal("zscaler-cancel");
        let mut system = Memory::default();
        let open = |_: &str| -> Result<(), String> { Ok(()) };
        // Cancelled while the proxy was being set.
        let asked = RefCell::new(0);
        let cancelled = || {
            *asked.borrow_mut() += 1;
            *asked.borrow() > 1
        };
        let result = connect_with(
            "web",
            &profile(),
            Setup {
                transport: &server(vec![(PAC_URL, Response::new(200, PAC))]),
                system: &mut system,
                journal: &journal,
                open: &open,
                now_unix: 1,
            },
            &mut |_| {},
            &cancelled,
        );
        assert_eq!(result, Err(connect::CANCELLED.to_string()));
        assert_eq!(system, Memory::default());
        assert!(!journal.path().exists());
    }

    #[test]
    fn a_sign_in_page_that_does_not_open_is_only_reported() {
        let journal = temp_journal("zscaler-no-browser");
        let mut system = Memory::default();
        let open = |_: &str| -> Result<(), String> { Err("no browser".into()) };
        let mut lines = Vec::new();
        connect_with(
            "web",
            &profile(),
            Setup {
                transport: &server(vec![(PAC_URL, Response::new(200, PAC))]),
                system: &mut system,
                journal: &journal,
                open: &open,
                now_unix: 1,
            },
            &mut |line| lines.push(line),
            &|| false,
        )
        .unwrap();
        assert!(
            lines.iter().any(|l| l.contains("login.example.com/start")),
            "{lines:?}"
        );
        sysproxy::turn_off(&mut system, &journal).unwrap();
    }

    #[test]
    fn statuses_read_well() {
        let record = Record {
            profile: "web".into(),
            pac_url: PAC_URL.into(),
            since_unix: 0,
            previous: sysproxy::Saved::Windows {
                flags: 1,
                autoconfig_url: None,
            },
        };
        let text = connect::describe(&status_of(&record));
        assert!(text.contains(CONNECTED) && text.contains("web"), "{text}");
    }
}
