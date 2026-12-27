use crate::ssh::SshError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("Connection startup was cancelled")]
    Cancelled,
    #[error("{0}")]
    Active(String),
    #[error("Supervisor control listener stopped unexpectedly")]
    IpcFailed,
    #[error("{0}")]
    IpcTimeout(String),
    #[error("{0}")]
    GatewayFailed(String),
}

impl SupervisorError {
    pub(crate) const ACTIVE_CODE: &'static str = "AP_CONNECTION_ACTIVE";
    pub(crate) const CANCELLED_CODE: &'static str = "AP_CONNECTION_CANCELLED";

    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => Self::CANCELLED_CODE,
            Self::Active(_) => Self::ACTIVE_CODE,
            Self::IpcFailed => "AP_SUPERVISOR_IPC_FAILED",
            Self::IpcTimeout(_) => "AP_SUPERVISOR_IPC_TIMEOUT",
            Self::GatewayFailed(_) => "AP_GATEWAY_LISTENER_FAILED",
        }
    }
}

#[derive(Debug, Error)]
pub enum ApError {
    #[error("{code}: {0}", code = .0.code())]
    Ssh(#[from] SshError),
    #[error("{code}: {0}", code = .0.code())]
    Supervisor(#[from] SupervisorError),

    #[error("{code}: {message}")]
    Coded { code: String, message: String },

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl ApError {
    pub(crate) fn cancelled() -> Self {
        SupervisorError::Cancelled.into()
    }

    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Ssh(error) => error.code(),
            Self::Supervisor(error) => error.code(),
            Self::Coded { code, .. } => code.as_str(),
            Self::Io(_) => "AP_IO_ERROR",
        }
    }
}

pub type Result<T> = std::result::Result<T, ApError>;
