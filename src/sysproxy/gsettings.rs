//! Linux: GNOME's proxy settings (`org.gnome.system.proxy`) through `gsettings`. Desktops
//! without it get a message saying what to set by hand.

use std::io;
use std::process::Command;

use super::{ProxyBackend, Saved, other_system};

const SCHEMA: &str = "org.gnome.system.proxy";

/// When `gsettings` is missing.
pub const NO_GSETTINGS: &str = "Polytunnel sets the proxy through GNOME's gsettings, which this \
                                computer doesn't have. Set your desktop's proxy to automatic \
                                with the PAC address instead.";

pub struct Gsettings;

/// Runs `gsettings`; its output without the line break.
fn run(args: &[&str]) -> Result<String, String> {
    let out = Command::new("gsettings")
        .args(args)
        .output()
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => NO_GSETTINGS.to_string(),
            _ => format!("cannot run gsettings: {e}"),
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let why = stderr.lines().next().unwrap_or("it failed").trim();
        return Err(format!("gsettings: {why}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `text` as a GVariant string (`'text'`, with `\` and `'` escaped), so gsettings never
/// reads it as anything else.
pub fn gvariant_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for c in text.chars() {
        if matches!(c, '\\' | '\'') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
    out
}

impl ProxyBackend for Gsettings {
    fn read(&mut self) -> Result<Saved, String> {
        Ok(Saved::Gnome {
            mode: run(&["get", SCHEMA, "mode"])?,
            autoconfig_url: run(&["get", SCHEMA, "autoconfig-url"])?,
        })
    }

    fn set_pac(&mut self, url: &str) -> Result<(), String> {
        run(&["set", SCHEMA, "autoconfig-url", &gvariant_string(url)])?;
        run(&["set", SCHEMA, "mode", "'auto'"]).map(drop)
    }

    fn restore(&mut self, saved: &Saved) -> Result<(), String> {
        let Saved::Gnome {
            mode,
            autoconfig_url,
        } = saved
        else {
            return Err(other_system());
        };
        // What `read` printed goes back as it was.
        run(&["set", SCHEMA, "autoconfig-url", autoconfig_url])?;
        run(&["set", SCHEMA, "mode", mode]).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_quoted_for_gsettings() {
        assert_eq!(
            gvariant_string("https://pac.example.net/proxy.pac"),
            "'https://pac.example.net/proxy.pac'"
        );
        assert_eq!(gvariant_string(r"a'b\c"), r"'a\'b\\c'");
    }
}
