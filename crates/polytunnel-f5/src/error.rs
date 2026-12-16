use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum F5Error {
    /// Network or TLS failure.
    Http(String),
    /// Unexpected HTTP status for a step.
    Status { step: &'static str, status: u16 },
    /// The server answered something that is not the BIG-IP protocol.
    BadResponse { step: &'static str, detail: String },
    /// The server turned the sign-in down, with its reason.
    AuthFailed(String),
    /// The server wants something Polytunnel does not do (yet).
    Unsupported(String),
    /// The session is over on the server (it sends the sign-in page again).
    SessionEnded,
    /// The server lists no network access resource for this account.
    NoResource,
    /// The user cancelled.
    Cancelled,
}

impl fmt::Display for F5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            F5Error::Http(e) => write!(f, "network error: {e}"),
            F5Error::Status { step, status } => {
                write!(f, "{step}: unexpected HTTP status {status}")
            }
            F5Error::BadResponse { step, detail } => {
                write!(f, "{step}: unexpected response ({detail})")
            }
            F5Error::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            F5Error::Unsupported(msg) => f.write_str(msg),
            F5Error::SessionEnded => {
                f.write_str("the server no longer accepts this session; sign in again")
            }
            F5Error::NoResource => f.write_str(
                "the server lists no network access for this account (its VPN resource list \
                 is empty); ask your administrator to assign one",
            ),
            F5Error::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for F5Error {}

impl From<polytunnel_core::http::HttpError> for F5Error {
    fn from(e: polytunnel_core::http::HttpError) -> Self {
        F5Error::Http(e.to_string())
    }
}
