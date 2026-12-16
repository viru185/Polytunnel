//! F5 BIG-IP SSL VPN (the network access of BIG-IP Access Policy Manager).
//!
//! Everything here is "sans I/O": functions build [`Request`]s and parse [`Response`]s, and
//! [`login::login`] drives the sign-in through a caller-supplied [`Transport`] and
//! [`login::Prompter`]. The tunnel side gives the request that opens the tunnel, parses the
//! server's answer, splits the byte stream into PPP frames ([`framing`]) and runs IPv6CP
//! ([`ipv6cp`]); LCP and IPCP come from the PPP state machine of `polytunnel-forti`. The
//! protocol follows its public description (OpenConnect's documentation of the F5 protocol,
//! RFC 1661, RFC 1662 and RFC 5072); no third-party code is copied.
//!
//! The exchange:
//!
//! 1. **Sign-in**: the server's web pages (`/my.policy`): username, password, a domain list,
//!    more pages for codes. Done when the `MRHSession` and `F5_ST` cookies are set.
//! 2. **Resources**: `/vdesk/vpn/index.php3` lists the network access resources; the
//!    chosen one's `/vdesk/vpn/connect.php3` gives the tunnel's settings (its ticket `ur_Z`,
//!    IPv4/IPv6, DNS, routes, framing).
//! 3. **Tunnel**: `GET /myvpn?...` on a new TLS connection; after the answer's head, PPP
//!    frames in F5 framing (or HDLC-like framing when the settings ask for it).
//! 4. **Logout**: `/vdesk/hangup.php3`.
//!
//! [`Request`]: polytunnel_core::http::Request
//! [`Response`]: polytunnel_core::http::Response
//! [`Transport`]: polytunnel_core::http::Transport

pub mod error;
pub mod form;
pub mod framing;
pub mod ipv6cp;
pub mod login;
pub mod vpn;

pub use error::F5Error;
pub use login::{Prompter, Session, login};
