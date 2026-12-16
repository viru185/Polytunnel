use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PulseError {
    /// Network or TLS failure.
    Network(String),
    /// The server answered something that is not the Pulse protocol.
    BadResponse { step: &'static str, detail: String },
    /// The server turned the sign-in down, with its reason.
    AuthFailed(String),
    /// The server wants something Polytunnel does not do (yet).
    Unsupported(String),
    /// The server no longer takes the session: signing in again is the only way back.
    SessionRejected,
    /// The user cancelled.
    Cancelled,
}

impl PulseError {
    pub(crate) fn bad(step: &'static str, detail: impl Into<String>) -> PulseError {
        PulseError::BadResponse {
            step,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for PulseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PulseError::Network(e) => write!(f, "network error: {e}"),
            PulseError::BadResponse { step, detail } => {
                write!(f, "{step}: unexpected response ({detail})")
            }
            PulseError::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            PulseError::Unsupported(msg) => f.write_str(msg),
            PulseError::SessionRejected => {
                f.write_str("the server no longer accepts this session; connect again to sign in")
            }
            PulseError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for PulseError {}

impl From<std::io::Error> for PulseError {
    fn from(e: std::io::Error) -> Self {
        PulseError::Network(e.to_string())
    }
}
