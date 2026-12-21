use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use directories::ProjectDirs;

use super::model::VpnProfile;

#[derive(Debug, Clone)]
pub struct ProfileStore {
    file_path: PathBuf,
}

impl ProfileStore {
    pub fn new() -> Result<Self> {
        let project_dirs = ProjectDirs::from("com", "OpenRusty", "OpenRusty")
            .context("Could not determine application config directory")?;

        let config_dir = project_dirs.config_dir();

        fs::create_dir_all(config_dir).context("Could not create application config directory")?;

        Ok(Self {
            file_path: config_dir.join("profiles.json"),
        })
    }

    pub fn load(&self) -> Result<Vec<VpnProfile>> {
        if !self.file_path.exists() {
            return Ok(Vec::new());
        }

        let contents = fs::read(&self.file_path).context("Could not read profiles database")?;

        let profiles: Vec<VpnProfile> =
            serde_json::from_slice(&contents).context("Could not deserialize profiles database")?;

        Ok(profiles)
    }

    pub fn save(&self, profiles: &[VpnProfile]) -> Result<()> {
        let contents =
            serde_json::to_vec_pretty(profiles).context("Could not serialize profiles")?;

        let parent = self
            .file_path
            .parent()
            .context("Invalid profile database path")?;

        fs::create_dir_all(parent).context("Could not create profile database directory")?;

        // Write to a temporary file first.
        let temporary_path = self.file_path.with_extension("json.tmp");

        fs::write(&temporary_path, contents)
            .context("Could not write temporary profiles database")?;

        // Replace the previous database.
        fs::rename(&temporary_path, &self.file_path)
            .context("Could not replace profiles database")?;

        Ok(())
    }
}
