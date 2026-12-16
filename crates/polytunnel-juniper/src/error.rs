use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JuniperError {
    /// Network or TLS failure.
    Http(String),
    /// Unexpected HTTP status for a step.
    Status { step: &'static str, status: u16 },
    /// The server answered something that is not the Network Connect protocol.
    BadResponse { step: &'static str, detail: String },
    /// The server turned the sign-in down, with its reason.
    AuthFailed(String),
    /// The server wants something Polytunnel does not do (yet).
    Unsupported(String),
    /// The server no longer accepts the session: signing in again is the only way back.
    SessionGone(String),
    /// The user cancelled.
    Cancelled,
}

impl fmt::Display for JuniperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JuniperError::Http(e) => write!(f, "network error: {e}"),
            JuniperError::Status { step, status } => {
                write!(f, "{step}: unexpected HTTP status {status}")
            }
            JuniperError::BadResponse { step, detail } => {
                write!(f, "{step}: unexpected response ({detail})")
            }
            JuniperError::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            JuniperError::Unsupported(msg) => f.write_str(msg),
            JuniperError::SessionGone(msg) => {
                write!(f, "the server no longer accepts this session ({msg})")
            }
            JuniperError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for JuniperError {}

impl From<polytunnel_core::http::HttpError> for JuniperError {
    fn from(e: polytunnel_core::http::HttpError) -> Self {
        JuniperError::Http(e.to_string())
    }
}
