//! Juniper Network Connect (Juniper SSL VPN, later Pulse Connect Secure servers that still
//! offer it): what OpenConnect calls the "nc" protocol.
//!
//! Everything here is "sans I/O": [`login::login`] drives the web sign-in through a
//! caller-supplied [`Transport`] and [`login::Prompter`]; [`oncp`] builds and takes apart the
//! tunnel's bytes; [`config`] reads the server's settings and ESP keys. Written from the
//! protocol's public description (OpenConnect's documentation); no third-party code is
//! copied.
//!
//! The exchange:
//!
//! 1. **Sign-in** (HTML forms under `/dana-na/auth/`): the username, password and realm
//!    (`frmLogin`), token codes (`frmDefender`, `frmNextToken`, `frmTotpToken`), the choice of
//!    a role, and "continue" pages, until the server sets the `DSID` cookie.
//! 2. **Tunnel** (oNCP): `POST /dana/js?prot=1&svc=4` over TLS with the cookie; the server
//!    sends its configuration (address, routes, DNS, ESP keys), the client answers with its
//!    MTU and its own ESP keys, and packets travel in KMP data messages.
//! 3. **ESP** (optional, IPv4 only): AES-CBC with HMAC-MD5 or HMAC-SHA1 over UDP. Once a
//!    probe gets an answer, the client tells the server over TLS to use it; when ESP stops
//!    answering, packets go back over TLS.
//!
//! Not yet: Host Checker and single sign-on (each stops with a message that says so), and
//! compressed ESP.
//!
//! [`Transport`]: polytunnel_core::http::Transport

pub mod config;
pub mod error;
pub mod html;
pub mod login;
pub mod oncp;

pub use error::JuniperError;
pub use login::{Choices, Prompter, Session, login};

/// The user agent the sign-in and the tunnel send unless the profile sets one.
pub fn default_user_agent() -> String {
    format!(
        "Mozilla/5.0 (compatible; Polytunnel {}; Network Connect)",
        env!("CARGO_PKG_VERSION")
    )
}
