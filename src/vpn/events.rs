use super::state::OpenVpnPhase;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVpnStateEvent {
    pub timestamp: Option<u64>,
    pub phase: OpenVpnPhase,
    pub description: Option<String>,
    pub local_ip: Option<String>,
    pub remote: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagementEvent {
    State(OpenVpnStateEvent),
    Log {
        timestamp: Option<u64>,
        flags: String,
        message: String,
    },
    ByteCount {
        bytes_in: u64,
        bytes_out: u64,
    },
    Hold(String),
    Fatal(String),
    Password(String),
    NeedOk(String),
    NeedStr(String),
    Info(String),
    Unknown {
        kind: String,
        payload: String,
    },
}

fn optional_field(value: Option<&&str>) -> Option<String> {
    value
        .copied()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// Parse one asynchronous management-interface notification line.
/// Non-notification command responses (SUCCESS, ERROR, END, etc.) are ignored.
pub fn parse_management_line(line: &str) -> Option<ManagementEvent> {
    let line = line.trim_end_matches(|character| character == '\r' || character == '\n');
    let notification = line.strip_prefix('>')?;
    let (kind, payload) = notification.split_once(':')?;

    match kind {
        "STATE" => {
            let fields: Vec<&str> = payload.splitn(5, ',').collect();
            if fields.len() < 2 {
                return None;
            }

            Some(ManagementEvent::State(OpenVpnStateEvent {
                timestamp: fields[0].parse().ok(),
                phase: OpenVpnPhase::from_name(fields[1]),
                description: optional_field(fields.get(2)),
                local_ip: optional_field(fields.get(3)),
                remote: optional_field(fields.get(4)),
            }))
        }
        "LOG" => {
            let fields: Vec<&str> = payload.splitn(3, ',').collect();
            if fields.len() < 3 {
                return None;
            }

            Some(ManagementEvent::Log {
                timestamp: fields[0].parse().ok(),
                flags: fields[1].to_string(),
                message: fields[2].to_string(),
            })
        }
        "BYTECOUNT" => {
            let (bytes_in, bytes_out) = payload.split_once(',')?;
            Some(ManagementEvent::ByteCount {
                bytes_in: bytes_in.parse().ok()?,
                bytes_out: bytes_out.parse().ok()?,
            })
        }
        "HOLD" => Some(ManagementEvent::Hold(payload.to_string())),
        "FATAL" => Some(ManagementEvent::Fatal(payload.to_string())),
        "PASSWORD" => Some(ManagementEvent::Password(payload.to_string())),
        "NEED-OK" => Some(ManagementEvent::NeedOk(payload.to_string())),
        "NEED-STR" => Some(ManagementEvent::NeedStr(payload.to_string())),
        "INFO" => Some(ManagementEvent::Info(payload.to_string())),
        other => Some(ManagementEvent::Unknown {
            kind: other.to_string(),
            payload: payload.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connected_state() {
        let event =
            parse_management_line(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,198.51.100.10\r\n");

        assert_eq!(
            event,
            Some(ManagementEvent::State(OpenVpnStateEvent {
                timestamp: Some(1_700_000_000),
                phase: OpenVpnPhase::Connected,
                description: Some("SUCCESS".to_string()),
                local_ip: Some("10.8.0.2".to_string()),
                remote: Some("198.51.100.10".to_string()),
            }))
        );
    }

    #[test]
    fn parses_bytecount() {
        assert_eq!(
            parse_management_line(">BYTECOUNT:12345,6789"),
            Some(ManagementEvent::ByteCount {
                bytes_in: 12_345,
                bytes_out: 6_789,
            })
        );
    }

    #[test]
    fn preserves_commas_in_log_message() {
        assert_eq!(
            parse_management_line(">LOG:1700000000,I,first, second"),
            Some(ManagementEvent::Log {
                timestamp: Some(1_700_000_000),
                flags: "I".to_string(),
                message: "first, second".to_string(),
            })
        );
    }

    #[test]
    fn ignores_command_responses() {
        assert_eq!(
            parse_management_line("SUCCESS: hold release succeeded"),
            None
        );
        assert_eq!(parse_management_line("END"), None);
    }
}
