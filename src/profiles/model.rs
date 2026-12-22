use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::options::OpenVpnOptions;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnProfile {
    pub id: String,

    pub name: String,

    pub source_path: PathBuf,

    pub protocol: Option<String>,

    pub device: Option<String>,

    pub remotes: Vec<RemoteEndpoint>,

    /// User-facing grouping and favorite state.
    #[serde(default)]
    pub favorite: bool,

    #[serde(default = "default_profile_category")]
    pub category: String,

    /// App-level CLI overrides, defaulted when loading older profile databases.
    #[serde(default)]
    pub options: OpenVpnOptions,
}

fn default_profile_category() -> String {
    "General".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteEndpoint {
    pub host: String,

    pub port: Option<u16>,

    pub protocol: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_profile_json_gets_default_metadata_and_options() {
        let json = r#"{
            "id": "legacy-id",
            "name": "Legacy",
            "source_path": "/tmp/legacy.ovpn",
            "protocol": "udp",
            "device": "tun",
            "remotes": []
        }"#;

        let profile: VpnProfile = serde_json::from_str(json).unwrap();

        assert!(!profile.favorite);
        assert_eq!(profile.category, "General");
        assert_eq!(profile.options.verbosity, 4);
        assert_eq!(
            profile.options.data_ciphers,
            "AES-256-GCM:AES-128-GCM:AES-256-CBC"
        );
    }
}
