//! The browser's hand-off goes through the real window program, as the registered link handler
//! runs it: `polytunnelw --callback <link>` must reach the sign-in waiting in this process.

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use polytunnel::callback::Listener;

#[test]
fn the_window_program_hands_a_browser_link_to_the_waiting_sign_in() {
    let listener = Listener::start().expect("start the callback listener");
    let link = "globalprotectcallback:FAKE-handoff-test";
    let mut child = Command::new(env!("CARGO_BIN_EXE_polytunnelw"))
        .args(["--callback", link])
        .spawn()
        .expect("start polytunnelw");
    let got = listener.receiver().recv_timeout(Duration::from_secs(30));
    // A failure would show a message box and wait: never wait for that forever.
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("check polytunnelw") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(got.expect("the link arrives"), link);
    assert!(status.expect("polytunnelw ends").success());
}
