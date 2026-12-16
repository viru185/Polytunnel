//! Array Networks AG SSL VPN: what OpenConnect calls the "array" protocol. Experimental:
//! written from the protocol's public description (OpenConnect's documentation and
//! protocol notes) and tested against local fakes only; no third-party code is copied.
//!
//! Everything here is "sans I/O": [`login::login`] signs in through a caller-supplied
//! [`Transport`]; [`tunnel`] builds and takes apart the tunnel's bytes.
//!
//! The exchange:
//!
//! 1. **Sign-in**: the username and password posted to `/prx/000/http/localhost/login` with
//!    the sign-in method (the profile's, else the one the sign-in page's script chooses).
//!    The server sets an `ANsession...` cookie.
//! 2. **Tunnel**: `GET /vpntunnel` over TLS with the cookies and a client id; then two
//!    settings exchanges (the tunnel's options, then the network settings, each a JSON
//!    object); then IP packets back to back in the TLS stream, with the server's control
//!    packets (an IPv4 header with protocol 255) among them.
//!
//! Not yet: the UDP ("speed") tunnel, other sign-in steps (codes, certificates), and IPv6
//! inside the tunnel.
//!
//! [`Transport`]: polytunnel_core::http::Transport

pub mod error;
pub mod login;
pub mod tunnel;

pub use error::ArrayError;
pub use login::{Session, login};

/// The user agent the sign-in and the tunnel send unless the profile sets one.
pub fn default_user_agent() -> String {
    format!(
        "Mozilla/5.0 (compatible; Polytunnel {}; Array)",
        env!("CARGO_PKG_VERSION")
    )
}
