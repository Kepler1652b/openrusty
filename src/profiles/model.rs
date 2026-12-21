use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnProfile {
    pub id: String,

    pub name: String,

    pub source_path: PathBuf,

    pub protocol: Option<String>,

    pub device: Option<String>,

    pub remotes: Vec<RemoteEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteEndpoint {
    pub host: String,

    pub port: Option<u16>,

    pub protocol: Option<String>,
}
