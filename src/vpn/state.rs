use std::fmt;

/// Application-level connection state. This is what the GPUI dashboard will render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnState {
    Disconnected,
    Starting,
    Connecting,
    Connected {
        local_ip: Option<String>,
        remote: Option<String>,
    },
    Reconnecting {
        reason: Option<String>,
    },
    Disconnecting,
    Failed {
        reason: String,
    },
}

impl Default for VpnState {
    fn default() -> Self {
        Self::Disconnected
    }
}

impl fmt::Display for VpnState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disconnected => write!(f, "Disconnected"),
            Self::Starting => write!(f, "Starting"),
            Self::Connecting => write!(f, "Connecting"),
            Self::Connected { .. } => write!(f, "Connected"),
            Self::Reconnecting { .. } => write!(f, "Reconnecting"),
            Self::Disconnecting => write!(f, "Disconnecting"),
            Self::Failed { .. } => write!(f, "Failed"),
        }
    }
}

/// The state names emitted by OpenVPN's management interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenVpnPhase {
    Initial,
    Connecting,
    Wait,
    Auth,
    GetConfig,
    AssignIp,
    AddRoutes,
    Connected,
    Reconnecting,
    Exiting,
    Resolve,
    TcpConnect,
    AuthPending,
    Unknown(String),
}

impl OpenVpnPhase {
    pub fn from_name(name: &str) -> Self {
        let normalized = name.trim().to_ascii_uppercase();
        match normalized.as_str() {
            "INITIAL" => Self::Initial,
            "CONNECTING" => Self::Connecting,
            "WAIT" => Self::Wait,
            "AUTH" => Self::Auth,
            "GET_CONFIG" => Self::GetConfig,
            "ASSIGN_IP" => Self::AssignIp,
            "ADD_ROUTES" => Self::AddRoutes,
            "CONNECTED" => Self::Connected,
            "RECONNECTING" => Self::Reconnecting,
            "EXITING" => Self::Exiting,
            "RESOLVE" => Self::Resolve,
            "TCP_CONNECT" => Self::TcpConnect,
            "AUTH_PENDING" => Self::AuthPending,
            other => Self::Unknown(other.to_string()),
        }
    }
}
