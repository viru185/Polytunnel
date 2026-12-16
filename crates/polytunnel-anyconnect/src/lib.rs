//! Cisco AnyConnect, and the OpenConnect server (ocserv) that speaks the same protocol.
//!
//! Everything here is "sans I/O": functions build [`Request`]s and parse [`Response`]s, and
//! [`login::login`] drives the sign-in through a caller-supplied [`Transport`] and
//! [`login::Prompter`]. The tunnel side gives the `CONNECT` request, parses the server's
//! answer ([`cstp::TunnelSettings`]), frames packets ([`cstp`]) and runs the DTLS handshake
//! and records ([`dtls`]). The protocol follows its public description (the OpenConnect VPN
//! protocol Internet-Draft, draft-mavrogiannopoulos-openconnect, and RFC 6347 for DTLS 1.2);
//! no third-party code is copied.
//!
//! The exchange:
//!
//! 1. **Sign-in** (XML "aggregate auth"): `init`, then the server's forms (`auth-request`)
//!    answered with `auth-reply` until it is `complete`. The result is the session token, sent
//!    as the `webvpn` cookie.
//! 2. **Tunnel** (CSTP): `CONNECT /CSCOSSLC/tunnel` over TLS; the answer's `X-CSTP-*` headers
//!    carry the address, DNS, routes, MTU and timers. Packets travel in 8-byte `STF` frames.
//! 3. **DTLS** (optional): the client picks the DTLS master secret and sends it with the
//!    `CONNECT`; the server's session ID lets the client resume that session over UDP with an
//!    abbreviated DTLS 1.2 handshake. Packets then go over UDP, with TLS as the fallback.
//!
//! [`Request`]: polytunnel_core::http::Request
//! [`Response`]: polytunnel_core::http::Response
//! [`Transport`]: polytunnel_core::http::Transport

pub mod auth;
pub mod cstp;
pub mod dtls;
pub mod error;
pub mod login;
mod xml_out;

pub use auth::{Client, Platform};
pub use error::AcError;
pub use login::{Prompter, Session, login};
