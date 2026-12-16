use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrayError {
    /// Network or TLS failure.
    Http(String),
    /// Unexpected HTTP status for a step.
    Status { step: &'static str, status: u16 },
    /// The server answered something that is not the Array protocol as Polytunnel knows it.
    BadResponse { step: &'static str, detail: String },
    /// The server turned the sign-in down.
    AuthFailed(String),
    /// The server no longer accepts the session: signing in again is the only way back.
    SessionGone(String),
    /// The user cancelled.
    Cancelled,
}

impl fmt::Display for ArrayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArrayError::Http(e) => write!(f, "network error: {e}"),
            ArrayError::Status { step, status } => {
                write!(f, "{step}: unexpected HTTP status {status}")
            }
            ArrayError::BadResponse { step, detail } => {
                write!(f, "{step}: unexpected response ({detail})")
            }
            ArrayError::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            ArrayError::SessionGone(msg) => {
                write!(f, "the server no longer accepts this session ({msg})")
            }
            ArrayError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for ArrayError {}

impl From<polytunnel_core::http::HttpError> for ArrayError {
    fn from(e: polytunnel_core::http::HttpError) -> Self {
        ArrayError::Http(e.to_string())
    }
}
