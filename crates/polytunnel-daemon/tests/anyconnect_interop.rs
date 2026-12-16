//! Cisco AnyConnect against ocserv (OpenConnect VPN Server), an independent implementation
//! of the protocol: the sign-in, the CSTP tunnel over TLS, DTLS over UDP, a wrong password
//! and choosing a group.
//!
//! Needs root (TUN, routes) and a server; `.github/workflows/interop.yml` sets both up and
//! passes the details in `POLYTUNNEL_INTEROP_*`. Run with `--ignored --test-threads=1`.

use std::process::Command;
use std::time::{Duration, Instant};

use polytunnel_anyconnect::auth::{Form, InputKind};
use polytunnel_anyconnect::{AcError, Client, Platform, Prompter, Session};
use polytunnel_core::Secret;
use polytunnel_core::ipc::{AnyConnectConnect, Status, TunnelOptions};
use polytunnel_daemon::anyconnect;
use polytunnel_daemon::common::StatusCell;
use polytunnel_http::{Reach, UreqTransport};
use tokio::sync::watch;

/// The name in the server's certificate; the address comes from `POLYTUNNEL_INTEROP_GATEWAY`.
const SERVER: &str = "gateway.test";

fn env(name: &str) -> String {
    std::env::var(format!("POLYTUNNEL_INTEROP_{name}"))
        .unwrap_or_else(|_| panic!("POLYTUNNEL_INTEROP_{name} is not set"))
}

fn options() -> TunnelOptions {
    let mut options = TunnelOptions {
        server_ip: Some(env("GATEWAY").parse().expect("the server's address")),
        ..Default::default()
    };
    options.tls.ca_pem = Some(std::fs::read_to_string(env("CA_FILE")).expect("the CA"));
    options
}

fn client() -> Client {
    Client {
        platform: Platform::native(),
        user_agent: "Open AnyConnect VPN Agent Polytunnel interop".into(),
        computer: "interop".into(),
    }
}

/// Answers the username and password; a form that comes back with an error fails.
struct Login {
    password: String,
}

impl Prompter for Login {
    fn answer(&mut self, form: &Form) -> Result<Vec<(String, Secret)>, AcError> {
        if let Some(error) = &form.error {
            return Err(AcError::AuthFailed(error.clone()));
        }
        Ok(form
            .questions()
            .map(|input| {
                let value = match input.kind {
                    InputKind::Password => self.password.clone(),
                    _ => env("USER"),
                };
                (input.name.clone(), Secret::new(value))
            })
            .collect())
    }
}

fn sign_in(password: String, group: Option<&str>) -> Result<Session, AcError> {
    let transport = UreqTransport::reach(&Reach::new(None, &options(), SERVER));
    polytunnel_anyconnect::login(
        &transport,
        &format!("https://{SERVER}"),
        &client(),
        group,
        &mut Login { password },
    )
}

fn request(session: Session, allow_dtls: bool) -> AnyConnectConnect {
    let client = client();
    AnyConnectConnect {
        profile: "interop".into(),
        server: session.base,
        cookie: session.cookie,
        server_cert: None,
        computer: client.computer,
        user_agent: client.user_agent,
        allow_dtls,
        options: options(),
    }
}

/// A running connection in the daemon's AnyConnect engine.
struct Connection {
    runtime: tokio::runtime::Runtime,
    status: StatusCell,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Connection {
    fn start(request: AnyConnectConnect) -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let status = StatusCell::new().next_run();
        status.force(Status::Connecting {
            profile: "interop".into(),
        });
        let (stop, stop_rx) = watch::channel(false);
        let task = runtime.spawn(anyconnect::run(request, status.clone(), stop_rx));
        Self {
            runtime,
            status,
            stop,
            task,
        }
    }

    /// Waits until connected or failed.
    fn settle(&self) -> Status {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let s = self.status.get();
            match s {
                Status::Connected { .. } | Status::Failed { .. } | Status::Idle {} => return s,
                _ if Instant::now() > deadline => panic!("still {s:?} after 60 s"),
                _ => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    fn disconnect(self) -> Status {
        let Connection {
            runtime,
            status,
            stop,
            task,
        } = self;
        let _ = stop.send(true);
        runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(20), task).await })
            .expect("the engine stops")
            .unwrap();
        status.get()
    }
}

fn ping(target: &str) -> bool {
    Command::new("ping")
        .args(["-c", "3", "-W", "3", target])
        .status()
        .is_ok_and(|s| s.success())
}

/// Signs in, connects, pings, disconnects.
fn round_trip(allow_dtls: bool, transport: &str) {
    let session = sign_in(env("PASSWORD"), None).expect("signed in");
    let c = Connection::start(request(session, allow_dtls));
    let s = c.settle();
    let Status::Connected {
        addresses,
        transport: used,
        ..
    } = &s
    else {
        panic!("not connected: {s:?}");
    };
    println!("connected with {addresses:?} over {used}");
    assert_eq!(used, transport);
    assert!(ping(&env("PING")), "ping through the tunnel");
    // Still up after a few keepalive periods' worth of quiet.
    std::thread::sleep(Duration::from_secs(5));
    assert!(ping(&env("PING")), "ping again");
    assert_eq!(c.disconnect(), Status::Idle {});
}

#[test]
#[ignore = "needs root and ocserv"]
fn tls_tunnel() {
    round_trip(false, "tls");
}

#[test]
#[ignore = "needs root and ocserv"]
fn dtls_tunnel() {
    round_trip(true, "dtls");
}

#[test]
#[ignore = "needs ocserv"]
fn wrong_password_is_turned_down() {
    let error = sign_in(format!("{}-wrong", env("PASSWORD")), None).unwrap_err();
    assert!(matches!(error, AcError::AuthFailed(_)), "{error}");
}

#[test]
#[ignore = "needs ocserv"]
fn a_group_is_chosen() {
    sign_in(env("PASSWORD"), Some("lab")).expect("signed in to the lab group");
    // Caught from the server's list when it sends one, else turned down by the server.
    let error = sign_in(env("PASSWORD"), Some("nowhere")).unwrap_err();
    println!("unknown group: {error}");
    assert!(
        error.to_string().contains("no group") || matches!(error, AcError::AuthFailed(_)),
        "{error}"
    );
}
