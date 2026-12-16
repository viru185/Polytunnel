//! The profile form's connection settings: Sign-in (save password, authenticator codes,
//! sign-in certificate), Security (the organization's CA, a fingerprint added by hand) and
//! Advanced (network, how Polytunnel introduces itself, the server's address and name).

use eframe::egui::{self, Ui};
use polytunnel_core::options::ProxyMode;
use polytunnel_core::pin::CertFingerprint;

use crate::connections::{self, ConnectionDefaults};
use crate::gui::icons::Icon;
use crate::gui::options_form::{RECONNECT_CHOICES, caps, duration_words};
use crate::gui::widgets::{self, Kind as Button, Lead};
use crate::gui::{Editor, Kind};

/// What the form shows besides the profile: where secrets are saved, and the app's
/// defaults (for "Default (…)").
pub(in crate::gui) struct FormEnv {
    pub keychain_name: &'static str,
    pub keychain_error: Option<String>,
    pub defaults: ConnectionDefaults,
}

/// "Saved in …" under Save password.
fn save_desc(editor: &Editor, env: &FormEnv) -> String {
    if let Some(e) = &env.keychain_error {
        return e.clone();
    }
    match (editor.opts.save_password, editor.opts.saved.password) {
        (true, true) => format!("Saved in {}", env.keychain_name),
        (true, false) => "Saved after your next sign-in".into(),
        (false, _) => "Asked each time you connect".into(),
    }
}

pub(super) fn save_password_row(ui: &mut Ui, editor: &mut Editor, env: &FormEnv, first: bool) {
    let mut on = editor.opts.save_password && env.keychain_error.is_none();
    if widgets::toggle_row(
        ui,
        "Save password",
        Some(&save_desc(editor, env)),
        env.keychain_error.is_none(),
        &mut on,
        first,
        false,
    ) {
        editor.opts.save_password = on;
    }
}

/// The authenticator codes row; true when "Set up" or "Change" was pressed.
pub(super) fn codes_row(ui: &mut Ui, editor: &Editor, env: &FormEnv, first: bool) -> bool {
    let staged = editor
        .opts
        .pending
        .iter()
        .find(|p| p.item == crate::keychain::Item::Otp);
    let has_secret = match staged {
        Some(p) => p.value.is_some(),
        None => editor.opts.saved.otp,
    };
    let set_up = editor.opts.otp.is_some() && has_secret;
    let desc = if env.keychain_error.is_some() {
        "Needs a keychain to keep the secret".to_string()
    } else if set_up {
        "Fills in the code when the server asks".to_string()
    } else {
        "For servers that ask for a one-time code".to_string()
    };
    let mut open = false;
    widgets::list_row(
        ui,
        Lead::Icon(Icon::Clock),
        "Authenticator codes",
        &desc,
        false,
        first,
        false,
        |ui| {
            ui.add_enabled_ui(env.keychain_error.is_none(), |ui| {
                let label = if set_up { "Change" } else { "Set up" };
                if widgets::button(ui, Button::Secondary, label, None, true).clicked() {
                    open = true;
                }
            });
        },
    );
    open
}

/// Picks a file: the Open dialog on Windows; elsewhere the path is typed in the field.
fn pick(title: &str, filter: &[(&str, &str)]) -> Option<String> {
    #[cfg(windows)]
    {
        crate::win::pick_file(title, filter).map(|p| p.display().to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (title, filter);
        None
    }
}

const CERT_FILES: &[(&str, &str)] = &[
    (
        "Certificates (*.p12, *.pfx, *.pem, *.crt)",
        "*.p12;*.pfx;*.pem;*.crt",
    ),
    ("All files", "*.*"),
];

/// "Until 2027-03-01 · name.p12", or why the file can't be read.
fn file_line(path: &str) -> (String, bool) {
    let file = std::path::Path::new(path)
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string());
    match connections::certificate_summary(path) {
        Ok(info) => {
            let until = info.not_after.clone().unwrap_or_else(|| "?".into());
            match info.validity() {
                polytunnel_http::x509::Validity::Expired => {
                    (format!("Expired {until} · ask IT for a new one"), true)
                }
                _ => (format!("Until {until} · {file}"), false),
            }
        }
        Err(e) if e == "pkcs12" => (file, false),
        Err(_) if !std::path::Path::new(path).exists() => (format!("{file} is missing"), true),
        Err(e) => (e, true),
    }
}

/// The sign-in certificate row (and its password when it has one).
pub(super) fn client_cert_rows(ui: &mut Ui, editor: &mut Editor, env: &FormEnv, first: bool) {
    let path = editor.opts.client_cert.trim().to_string();
    let (desc, bad) = if path.is_empty() {
        ("Only if IT gave you one".to_string(), false)
    } else {
        file_line(&path)
    };
    let mut choose = false;
    let mut remove = false;
    let desc = if bad { format!("! {desc}") } else { desc };
    widgets::list_row(
        ui,
        Lead::Icon(Icon::Rosette),
        "Sign-in certificate",
        desc.trim_start_matches("! "),
        false,
        first,
        path.is_empty() && cfg!(windows),
        |ui| {
            if !path.is_empty() && widgets::link(ui, "Remove", false, None).clicked() {
                remove = true;
            }
            if widgets::button(ui, Button::Secondary, "Choose…", None, true).clicked() {
                choose = true;
            }
        },
    );
    if remove {
        editor.opts.client_cert.clear();
        editor.opts.cert_password.clear();
    }
    if choose && let Some(file) = pick("Choose your sign-in certificate", CERT_FILES) {
        editor.opts.client_cert = file;
    }
    let pkcs12 = !path.is_empty()
        && connections::is_pkcs12(
            std::path::Path::new(&path),
            &std::fs::read(&path).unwrap_or_default(),
        );
    if !cfg!(windows) || pkcs12 {
        egui::Frame::NONE
            .inner_margin(egui::Margin {
                left: 16,
                right: 16,
                top: 4,
                bottom: 16,
            })
            .show(ui, |ui| {
                if !cfg!(windows) {
                    widgets::Field::new("Certificate file")
                        .hint("/path/to/certificate.p12")
                        .show(ui, &mut editor.opts.client_cert);
                    ui.add_space(12.0);
                }
                if pkcs12 {
                    let hint = if editor.opts.saved.cert_password {
                        "Saved · type to replace"
                    } else {
                        "None"
                    };
                    let help = if env.keychain_error.is_some() {
                        "Asked when you connect (nothing can be saved on this computer)."
                    } else {
                        "Saved in the keychain. Leave empty if it has none."
                    };
                    widgets::Field::new("Certificate password")
                        .hint(hint)
                        .help(help)
                        .secret()
                        .show(ui, &mut editor.opts.cert_password);
                }
            });
    }
}

const CA_FILES: &[(&str, &str)] = &[
    ("CA certificates (*.pem, *.crt, *.cer)", "*.pem;*.crt;*.cer"),
    ("All files", "*.*"),
];

/// The organization's root certificate, and whether only it is trusted.
pub(super) fn ca_rows(ui: &mut Ui, editor: &mut Editor) {
    let path = editor.opts.ca_file.trim().to_string();
    let desc = if path.is_empty() {
        "Only if IT gave you one".to_string()
    } else {
        let file = std::path::Path::new(&path)
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| path.clone());
        if std::path::Path::new(&path).exists() {
            file
        } else {
            format!("{file} is missing")
        }
    };
    let mut choose = false;
    let mut remove = false;
    widgets::card(ui, false, |ui| {
        widgets::list_row(
            ui,
            Lead::Icon(Icon::ShieldCheck),
            "IT's root certificate (CA)",
            &desc,
            false,
            true,
            path.is_empty() && cfg!(windows),
            |ui| {
                if !path.is_empty() && widgets::link(ui, "Remove", false, None).clicked() {
                    remove = true;
                }
                if widgets::button(ui, Button::Secondary, "Choose…", None, true).clicked() {
                    choose = true;
                }
            },
        );
        if !cfg!(windows) {
            egui::Frame::NONE
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    widgets::Field::new("CA certificate file")
                        .hint("/path/to/ca.pem")
                        .show(ui, &mut editor.opts.ca_file);
                });
        }
        if !path.is_empty() {
            widgets::toggle_row(
                ui,
                "Trust only this CA",
                Some("Certificates from public authorities are refused"),
                true,
                &mut editor.opts.ca_only,
                false,
                true,
            );
        }
    });
    if remove {
        editor.opts.ca_file.clear();
        editor.opts.ca_only = false;
    }
    if choose && let Some(file) = pick("Choose IT's root certificate", CA_FILES) {
        editor.opts.ca_file = file;
    }
}

/// "Add a fingerprint": a gateway and the SHA-256 fingerprint IT gave, trusted like one
/// accepted with Always trust.
pub(super) fn add_pin(ui: &mut Ui, editor: &mut Editor, draft: &mut Option<(String, String)>) {
    let Some((gateway, fingerprint)) = draft else {
        ui.add_space(4.0);
        if widgets::link(ui, "Add a fingerprint", true, Some(Icon::Plus)).clicked() {
            *draft = Some((editor.server.trim().to_string(), String::new()));
        }
        return;
    };
    let mut error = None;
    let parsed: Option<CertFingerprint> = fingerprint.trim().parse().ok();
    if !fingerprint.trim().is_empty() && parsed.is_none() {
        error = Some("Use the SHA-256 fingerprint: 64 hex digits, colons allowed.");
    }
    let key = polytunnel_core::profile::gateway_key(gateway.trim()).ok();
    let mut done = None;
    ui.add_space(8.0);
    widgets::card(ui, true, |ui| {
        widgets::Field::new("Gateway")
            .hint("vpn.example.com:10443")
            .show(ui, gateway);
        ui.add_space(12.0);
        widgets::Field::new("SHA-256 fingerprint")
            .hint("3F:9A:5C:2E:…")
            .error(error)
            .show(ui, fingerprint);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.add_enabled_ui(parsed.is_some() && key.is_some(), |ui| {
                if widgets::button(ui, Button::Primary, "Add", None, true).clicked() {
                    done = Some(true);
                }
            });
            if widgets::button(ui, Button::Secondary, "Cancel", None, true).clicked() {
                done = Some(false);
            }
        });
    });
    match done {
        Some(true) => {
            if let (Some(key), Some(pin)) = (key, parsed) {
                editor.forti_base.trusted_certs.insert(key, pin);
            }
            *draft = None;
        }
        Some(false) => *draft = None,
        None => {}
    }
}

/// A small header inside the Advanced card.
fn subhead(ui: &mut Ui, text: &str) {
    let p = widgets::pal(ui);
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: 16,
            right: 16,
            top: 16,
            bottom: 4,
        })
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(text)
                    .font(crate::gui::theme::semibold(12.0))
                    .color(p.text2),
            );
        });
}

fn padded(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: 16,
            right: 16,
            top: 8,
            bottom: 12,
        })
        .show(ui, add);
}

fn on_off(v: bool) -> &'static str {
    if v { "On" } else { "Off" }
}

fn proxy_word(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::None => "No proxy",
        ProxyMode::System => "System",
        ProxyMode::Manual => "Manual",
    }
}

/// Network: UDP, proxy, reconnecting, MTU, IPv6 and the networks through the VPN.
pub(super) fn network_rows(ui: &mut Ui, editor: &mut Editor, env: &FormEnv) {
    let caps = caps(editor.kind);
    let d = &env.defaults;
    let o = &mut editor.opts;
    subhead(ui, "Network · defaults come from Settings");
    if caps.udp {
        let choices = vec![
            format!("Default ({})", on_off(d.udp)),
            "On".to_string(),
            "Off".to_string(),
        ];
        let current = match o.udp {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        if let Some(i) = widgets::picker_row(
            ui,
            "Faster mode (UDP)",
            Some("Falls back to TLS when UDP is blocked"),
            current,
            &choices,
            true,
            false,
        ) {
            o.udp = [None, Some(true), Some(false)][i];
        }
    }
    if caps.tls {
        let choices = vec![
            format!("Default ({})", proxy_word(d.proxy)),
            "No proxy".to_string(),
            "System".to_string(),
            "Manual".to_string(),
        ];
        let options = [
            None,
            Some(ProxyMode::None),
            Some(ProxyMode::System),
            Some(ProxyMode::Manual),
        ];
        let current = options.iter().position(|m| *m == o.proxy).unwrap_or(0);
        if let Some(i) = widgets::picker_row(
            ui,
            "Proxy",
            Some("For networks that only allow a proxy"),
            current,
            &choices,
            true,
            false,
        ) {
            o.proxy = options[i];
        }
        if o.proxy == Some(ProxyMode::Manual) {
            padded(ui, |ui| {
                widgets::Field::new("Proxy address")
                    .hint("http://proxy.example.com:3128")
                    .help("http:// or socks5://, with the port.")
                    .show(ui, &mut o.proxy_url);
                ui.add_space(12.0);
                let hint = if o.saved.proxy {
                    "Saved · type to replace"
                } else {
                    "None"
                };
                widgets::Field::new("Proxy user name")
                    .hint(hint)
                    .show(ui, &mut o.proxy_user);
                if !o.proxy_user.trim().is_empty() {
                    ui.add_space(12.0);
                    widgets::Field::new("Proxy password")
                        .secret()
                        .show(ui, &mut o.proxy_password);
                }
            });
        }
    }
    let mut choices = vec![format!("Default ({})", duration_words(d.reconnect_for))];
    choices.extend(RECONNECT_CHOICES.iter().map(|s| duration_words(*s)));
    let current = o
        .reconnect_for
        .and_then(|s| RECONNECT_CHOICES.iter().position(|c| *c == s))
        .map_or(0, |i| i + 1);
    if let Some(i) = widgets::picker_row(
        ui,
        "Keep reconnecting for",
        Some("When the connection drops"),
        current,
        &choices,
        true,
        false,
    ) {
        o.reconnect_for = (i > 0).then(|| RECONNECT_CHOICES[i - 1]);
    }
    let choices = vec![
        "Default (Yes)".to_string(),
        "Yes".to_string(),
        "No".to_string(),
    ];
    let current = match o.ipv6 {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    };
    if let Some(i) = widgets::picker_row(
        ui,
        "IPv6 through the VPN",
        Some("When the server offers it"),
        current,
        &choices,
        true,
        false,
    ) {
        o.ipv6 = [None, Some(true), Some(false)][i];
    }
    let choices = vec!["Server decides".to_string(), "Only these".to_string()];
    if let Some(i) = widgets::picker_row(
        ui,
        "Traffic through the VPN",
        None,
        usize::from(o.own_routes),
        &choices,
        true,
        false,
    ) {
        o.own_routes = i == 1;
    }
    padded(ui, |ui| {
        if o.own_routes {
            widgets::Field::new("Networks through the VPN")
                .hint("10.0.0.0/8, 192.0.2.0/24")
                .help("Everything else stays on your own connection.")
                .show(ui, &mut o.routes);
            ui.add_space(12.0);
        }
        widgets::Field::new("Keep outside the VPN")
            .hint("None")
            .help("Networks that never go through the VPN, like a printer's.")
            .show(ui, &mut o.exclude_routes);
        ui.add_space(12.0);
        widgets::Field::new("Packet size (MTU)")
            .hint("Automatic")
            .help("Only change it if IT asks: 576 to 9000.")
            .show(ui, &mut o.mtu);
    });
}

/// How Polytunnel introduces itself, the server's address and name, and old encryption.
pub(super) fn identity_rows(ui: &mut Ui, editor: &mut Editor) {
    let caps = caps(editor.kind);
    if !caps.tls {
        return;
    }
    let o = &mut editor.opts;
    subhead(ui, "How Polytunnel introduces itself");
    padded(ui, |ui| {
        widgets::Field::new("Client name (user agent)")
            .hint("Polytunnel's own")
            .help("Only if the server expects a particular client.")
            .show(ui, &mut o.user_agent);
        if caps.hostname {
            ui.add_space(12.0);
            widgets::Field::new("Computer name")
                .hint("This computer's name")
                .show(ui, &mut o.hostname);
        }
    });
    subhead(ui, "Server");
    padded(ui, |ui| {
        if caps.server_ip {
            widgets::Field::new("Server IP address")
                .hint("Found automatically")
                .help("Connects to this address instead of asking DNS.")
                .show(ui, &mut o.server_ip);
            ui.add_space(12.0);
        }
        widgets::Field::new("Server name to send (SNI)")
            .hint("The server's own name")
            .show(ui, &mut o.sni);
    });
    widgets::toggle_row(
        ui,
        "Allow old encryption",
        Some("TLS 1.0 and 1.1, for old servers only"),
        true,
        &mut o.legacy_tls,
        false,
        true,
    );
}

/// Whether the form shows the connection settings' fields for this kind.
pub(super) fn shows_tls(kind: Kind) -> bool {
    caps(kind).tls
}
