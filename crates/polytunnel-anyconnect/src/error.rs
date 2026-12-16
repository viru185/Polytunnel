use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcError {
    /// Network or TLS failure.
    Http(String),
    /// Unexpected HTTP status for a step.
    Status { step: &'static str, status: u16 },
    /// The server answered something that is not the AnyConnect protocol.
    BadResponse { step: &'static str, detail: String },
    /// The server turned the sign-in down, with its reason.
    AuthFailed(String),
    /// The server wants something Polytunnel does not do (yet).
    Unsupported(String),
    /// The server asks for a client certificate and the profile has none.
    CertificateRequired,
    /// The user cancelled.
    Cancelled,
}

impl fmt::Display for AcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcError::Http(e) => write!(f, "network error: {e}"),
            AcError::Status { step, status } => {
                write!(f, "{step}: unexpected HTTP status {status}")
            }
            AcError::BadResponse { step, detail } => {
                write!(f, "{step}: unexpected response ({detail})")
            }
            AcError::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            AcError::Unsupported(msg) => write!(f, "{msg}"),
            AcError::CertificateRequired => f.write_str(
                "the server asks for a sign-in certificate: choose one in the profile's \
                 Sign-in section",
            ),
            AcError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for AcError {}

impl From<polytunnel_core::http::HttpError> for AcError {
    fn from(e: polytunnel_core::http::HttpError) -> Self {
        AcError::Http(e.to_string())
    }
}
