//! macOS: the automatic proxy of every enabled network service (Wi-Fi, Ethernet, ...),
//! through `networksetup`. macOS may ask for an administrator's password.

use std::process::Command;

use super::{MacService, ProxyBackend, Saved, other_system};

pub struct NetworkSetup;

/// Runs `networksetup`; its standard output. It reports most errors there, with a zero exit
/// status, as lines starting with `**`.
fn run(args: &[&str]) -> Result<String, String> {
    let out = Command::new("networksetup")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run networksetup: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let error = text.lines().find(|l| l.trim_start().starts_with("**"));
    if !out.status.success() || error.is_some() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let why = error
            .or_else(|| stderr.lines().find(|l| !l.trim().is_empty()))
            .unwrap_or("it failed")
            .trim()
            .trim_start_matches('*')
            .trim();
        return Err(format!(
            "networksetup {}: {why}",
            args.first().unwrap_or(&"")
        ));
    }
    Ok(text)
}

/// The enabled services in `networksetup -listallnetworkservices`: the first line explains
/// that disabled ones start with `*`.
pub fn enabled_services(listing: &str) -> Vec<String> {
    listing
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*') && !l.starts_with("An asterisk"))
        .map(str::to_string)
        .collect()
}

/// The address and state in `networksetup -getautoproxyurl`:
/// `URL: (null)` (no address) and `Enabled: No`.
pub fn auto_proxy(text: &str) -> (Option<String>, bool) {
    let mut url = None;
    let mut enabled = false;
    for line in text.lines() {
        if let Some(value) = line.trim().strip_prefix("URL:") {
            let value = value.trim();
            url = (!value.is_empty() && value != "(null)").then(|| value.to_string());
        } else if let Some(value) = line.trim().strip_prefix("Enabled:") {
            enabled = value.trim().eq_ignore_ascii_case("yes");
        }
    }
    (url, enabled)
}

fn services() -> Result<Vec<String>, String> {
    let services = enabled_services(&run(&["-listallnetworkservices"])?);
    if services.is_empty() {
        return Err("macOS lists no enabled network service".into());
    }
    Ok(services)
}

impl ProxyBackend for NetworkSetup {
    fn read(&mut self) -> Result<Saved, String> {
        let mut saved = Vec::new();
        for name in services()? {
            let (url, enabled) = auto_proxy(&run(&["-getautoproxyurl", &name])?);
            saved.push(MacService { name, url, enabled });
        }
        Ok(Saved::Mac { services: saved })
    }

    fn set_pac(&mut self, url: &str) -> Result<(), String> {
        for name in services()? {
            run(&["-setautoproxyurl", &name, url])?;
            run(&["-setautoproxystate", &name, "on"])?;
        }
        Ok(())
    }

    fn restore(&mut self, saved: &Saved) -> Result<(), String> {
        let Saved::Mac { services } = saved else {
            return Err(other_system());
        };
        // Every service is put back even when one fails; the first problem is reported.
        let mut first = None;
        for service in services {
            let name = service.name.as_str();
            let url = match &service.url {
                Some(url) => run(&["-setautoproxyurl", name, url]).map(drop),
                // There was no address. Some versions refuse an empty one; turning the
                // setting off below is what matters.
                None => {
                    let _ = run(&["-setautoproxyurl", name, ""]);
                    Ok(())
                }
            };
            let state = if service.enabled { "on" } else { "off" };
            let result = url.and_then(|()| run(&["-setautoproxystate", name, state]).map(drop));
            if let Err(e) = result {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_only_enabled_services() {
        let listing = "An asterisk (*) denotes that a network service is disabled.\n\
                       Wi-Fi\n*Bluetooth PAN\nUSB 10/100/1000 LAN\n\n";
        assert_eq!(enabled_services(listing), ["Wi-Fi", "USB 10/100/1000 LAN"]);
    }

    #[test]
    fn reads_the_automatic_proxy() {
        assert_eq!(auto_proxy("URL: (null)\nEnabled: No\n"), (None, false));
        assert_eq!(
            auto_proxy("URL: https://pac.example.net/proxy.pac\nEnabled: Yes\n"),
            (Some("https://pac.example.net/proxy.pac".into()), true)
        );
    }
}
