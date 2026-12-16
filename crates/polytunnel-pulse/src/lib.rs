//! Pulse Connect Secure (now Ivanti Connect Secure), the protocol OpenConnect calls `pulse`.
//!
//! Everything here is "sans I/O": [`auth::SignIn`] reads the server's messages and says what
//! to send or ask, [`login::login`] drives it over a blocking connection with a
//! [`login::Prompter`], and [`config`] reads the tunnel's settings and ESP keys. The protocol
//! follows the TCG's IF-T/TLS binding, RFC 3748 (EAP) and the public protocol notes of the
//! OpenConnect project; no third-party code is copied.
//!
//! The exchange, all on one TLS connection:
//!
//! 1. **Upgrade**: `GET /` with `Upgrade: IF-T/TLS 1.0` and `Content-Type: EAP`; the server
//!    answers `101 Switching Protocols`, and IF-T messages follow ([`ift`]).
//! 2. **Sign-in**: EAP inside IF-T, with Juniper's expanded EAP types carrying attributes
//!    ([`avp`], [`eap`], [`auth`]): realm, role, password, one-time codes, too many sessions.
//!    The result is the session cookie (`DSID`).
//! 3. **Configuration**: address, DNS, routes, MTU and ESP keys ([`config`]), then the client's
//!    ESP keys in return.
//! 4. **Tunnel**: IP packets as IF-T messages on the same connection, or ESP over UDP (RFC
//!    4303, UDP port 4500 by default) once the server answers a probe there.
//!
//! A dropped connection comes back with the cookie: the client sends it with its first
//! answer, and the server skips the questions.

pub mod auth;
pub mod avp;
pub mod config;
pub mod eap;
pub mod error;
#[cfg(any(test, feature = "fake-server"))]
pub mod fake;
pub mod ift;
pub mod login;

pub use auth::{Answer, Client, Credentials, Question, SessionInfo, SignIn, Step};
pub use error::PulseError;
pub use login::{Preset, Prompter, Target, login};
