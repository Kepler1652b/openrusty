use std::path::Path;

use anyhow::{Context, Result, ensure};
use uuid::Uuid;

use super::model::{RemoteEndpoint, VpnProfile};

pub const MAX_PROFILE_SIZE_BYTES: usize = 4 * 1024 * 1024;

pub fn parse_ovpn(path: &Path, contents: &str) -> Result<VpnProfile> {
    ensure!(
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ovpn")),
        "Only .ovpn files are supported"
    );

    ensure!(
        contents.len() <= MAX_PROFILE_SIZE_BYTES,
        "Configuration file exceeds the 4 MiB import limit"
    );

    let mut remotes: Vec<RemoteEndpoint> = Vec::new();

    let mut protocol: Option<String> = None;

    let mut device: Option<String> = None;

    let mut default_port: Option<u16> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();

        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();

        let Some(directive) = parts.first() else {
            continue;
        };

        match directive.to_ascii_lowercase().as_str() {
            "remote" => {
                if parts.len() < 2 {
                    continue;
                }

                let host = parts[1].to_string();

                let mut port = None;
                let mut remote_protocol = None;

                if let Some(value) = parts.get(2) {
                    if let Ok(parsed_port) = value.parse::<u16>() {
                        port = Some(parsed_port);

                        remote_protocol = parts.get(3).map(|value| value.to_string());
                    } else {
                        remote_protocol = Some(value.to_string());
                    }
                }

                remotes.push(RemoteEndpoint {
                    host,
                    port,
                    protocol: remote_protocol,
                });
            }

            "proto" => {
                if protocol.is_none() {
                    protocol = parts.get(1).map(|value| value.to_string());
                }
            }

            "dev" => {
                if device.is_none() {
                    device = parts.get(1).map(|value| value.to_string());
                }
            }

            "port" => {
                if default_port.is_none() {
                    default_port = parts.get(1).and_then(|value| value.parse().ok());
                }
            }

            _ => {}
        }
    }

    // Apply global configuration defaults to remote entries.
    for remote in &mut remotes {
        if remote.port.is_none() {
            remote.port = default_port;
        }

        if remote.protocol.is_none() {
            remote.protocol = protocol.clone();
        }
    }

    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

    let name = path
        .file_stem()
        .and_then(|name| name.to_str())
        .context("Invalid profile filename")?
        .to_string();

    Ok(VpnProfile {
        id: Uuid::new_v4().to_string(),
        name,
        source_path: path,
        protocol,
        device,
        remotes,
        favorite: false,
        category: "General".to_string(),
        options: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_profile() {
        let path = Path::new("/tmp/germany.ovpn");

        let contents = r#"
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
        "#;

        let profile = parse_ovpn(path, contents).unwrap();

        assert_eq!(profile.name, "germany");
        assert_eq!(profile.protocol.as_deref(), Some("udp"));
        assert_eq!(profile.device.as_deref(), Some("tun"));
        assert_eq!(profile.category, "General");
        assert!(!profile.favorite);

        assert_eq!(profile.remotes.len(), 1);
        assert_eq!(profile.remotes[0].host, "vpn.example.com");

        assert_eq!(profile.remotes[0].port, Some(1194));
    }

    #[test]
    fn parses_multiple_remote_endpoints() {
        let path = Path::new("/tmp/multi.ovpn");

        let contents = r#"
            proto tcp-client
            port 443

            remote vpn1.example.com
            remote vpn2.example.com
        "#;

        let profile = parse_ovpn(path, contents).unwrap();

        assert_eq!(profile.remotes.len(), 2);

        assert_eq!(profile.remotes[0].port, Some(443));
        assert_eq!(profile.remotes[1].protocol.as_deref(), Some("tcp-client"));
    }

    #[test]
    fn rejects_non_ovpn_files() {
        let path = Path::new("/tmp/config.txt");

        let result = parse_ovpn(path, "client");

        assert!(result.is_err());
    }
}
