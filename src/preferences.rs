use crate::credentials::CredentialPolicy;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPreferences {
    pub reduce_motion: bool,
    pub close_to_tray: bool,
    pub show_notifications: bool,
    pub credential_policy: CredentialPolicy,
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            reduce_motion: false,
            close_to_tray: false,
            show_notifications: true,
            credential_policy: CredentialPolicy::AskEveryTime,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreferencesStore {
    path: PathBuf,
}

impl PreferencesStore {
    pub fn new() -> Result<Self> {
        let dirs = ProjectDirs::from("com", "OpenRusty", "OpenRusty")
            .context("Could not determine OpenRusty configuration directory")?;
        fs::create_dir_all(dirs.config_dir())
            .context("Could not create OpenRusty configuration directory")?;
        Ok(Self {
            path: dirs.config_dir().join("preferences.json"),
        })
    }

    pub fn load(&self) -> Result<UiPreferences> {
        if !self.path.exists() {
            return Ok(UiPreferences::default());
        }
        let bytes = fs::read(&self.path).context("Could not read UI preferences")?;
        Ok(serde_json::from_slice(&bytes).context("Could not parse UI preferences")?)
    }

    pub fn save(&self, preferences: &UiPreferences) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(preferences).context("Could not serialize UI preferences")?;
        let temp = self.path.with_extension("json.tmp");
        fs::write(&temp, bytes).context("Could not write temporary preferences")?;
        fs::rename(&temp, &self.path).context("Could not replace preferences file")?;
        Ok(())
    }
}
