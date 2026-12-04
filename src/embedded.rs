//! The optional embedded login window: the `polytunnel-sso` helper installed next to this
//! program (Windows and macOS). Used when a profile asks for it or with `--embedded`.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use polytunnel_core::ipc::KillSwitchMode;
use polytunnel_gp::prelogin::SamlRequest;
use polytunnel_gp::sso::{self, SsoResult};

/// The helper's path, if it is installed.
pub fn helper() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "polytunnel-sso.exe"
    } else {
        "polytunnel-sso"
    };
    let path = std::env::current_exe().ok()?.parent()?.join(name);
    path.is_file().then_some(path)
}

/// How long a sign-in may take, as in the browser.
const TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Whether the kill switch is blocking traffic outside a tunnel: then the web view's own
/// processes can't get out, and the helper has to carry its traffic.
fn kill_switch_blocking() -> bool {
    matches!(crate::connect::killswitch(None),
        Ok((settings, true, None)) if settings.mode != KillSwitchMode::Off)
}

/// Shows the login in the embedded window and returns its result. When `cancel` is set the
/// window is closed and the login ends as cancelled.
pub fn login(request: &SamlRequest, title: &str, cancel: &AtomicBool) -> Result<SsoResult, String> {
    let exe = helper().ok_or(
        "the embedded login window (polytunnel-sso) is not installed; sign in with the browser",
    )?;
    let mut command = Command::new(exe);
    command
        .arg("--title")
        .arg(title)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if cfg!(windows) && kill_switch_blocking() {
        command.arg("--local-proxy");
    }
    match request {
        SamlRequest::Redirect { url } => {
            command.arg("--url").arg(url).stdin(Stdio::null());
        }
        SamlRequest::Post { .. } => {
            command.arg("--html").stdin(Stdio::piped());
        }
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot open the login window: {e}"))?;
    if let (SamlRequest::Post { html }, Some(mut stdin)) = (request, child.stdin.take()) {
        stdin
            .write_all(html.as_bytes())
            .map_err(|e| format!("cannot hand the login page over: {e}"))?;
    }
    // Its problems, read as they come so the pipe never fills up.
    let (errors_tx, errors) = mpsc::channel();
    if let Some(err) = child.stderr.take() {
        thread::spawn(move || {
            let mut text = String::new();
            let _ = err.take(16 * 1024).read_to_string(&mut text);
            let _ = errors_tx.send(text);
        });
    }
    // The helper prints one short line at the end, so its output pipe never fills up.
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let timed_out = Instant::now() > deadline;
        if timed_out || cancel.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(if timed_out {
                "timed out waiting for the sign-in".into()
            } else {
                "cancelled".into()
            });
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => thread::sleep(Duration::from_millis(150)),
            Err(e) => return Err(format!("the login window failed: {e}")),
        }
    }
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    let result = parse_output(&stdout);
    if result.is_err() {
        // The web view's processes may keep the pipe open a moment longer: don't wait on them.
        let problem = errors
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default();
        // Only the helper's own lines: the web view logs its own noise there too.
        if let Some(problem) = problem
            .lines()
            .rev()
            .find_map(|l| l.trim().strip_prefix("polytunnel-sso: "))
        {
            crate::applog::write("WARN", &format!("sign-in window: {problem}"));
            if stdout.trim().is_empty() {
                return Err(format!("the sign-in window couldn't start: {problem}"));
            }
        }
    }
    result
}

/// The helper's one JSON line, turned into a login result.
fn parse_output(stdout: &str) -> Result<SsoResult, String> {
    let line = stdout
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or_default();
    let v: serde_json::Value =
        serde_json::from_str(line).map_err(|_| "the login window gave no result".to_string())?;
    match v.get("result").and_then(|r| r.as_str()) {
        Some("callback" | "page") => {
            let value = v.get("value").and_then(|r| r.as_str()).unwrap_or_default();
            sso::parse_callback(value).map_err(|e| format!("the login did not complete: {e}"))
        }
        Some("closed") => Err("the login window was closed".into()),
        Some("unavailable") => Err(
            "the embedded login window is not available on this system; sign in with the browser"
                .into(),
        ),
        _ => Err("the login window gave no result".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_output() {
        assert_eq!(
            parse_output(r#"{"result":"closed"}"#).unwrap_err(),
            "the login window was closed"
        );
        assert!(
            parse_output(r#"{"result":"unavailable"}"#)
                .unwrap_err()
                .contains("browser")
        );
        assert!(parse_output("").is_err());
        assert!(parse_output("garbage").is_err());
        // A link that is not a valid login result is reported, not accepted.
        assert!(parse_output(r#"{"result":"callback","value":"globalprotectcallback:"}"#).is_err());
    }
}
