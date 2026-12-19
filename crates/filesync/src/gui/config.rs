use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "bytehive-filesync";

/// One configured client share in the GUI (`[[shares]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiShareConfig {
    pub name: String,
    pub server_addr: String,
    pub local: PathBuf,
    #[serde(default)]
    pub share_id: String,
    #[serde(default)]
    pub adopt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GuiConfig {
    #[serde(default)]
    pub shares: Vec<GuiShareConfig>,

    #[serde(default)]
    pub exclude_patterns: Vec<String>,

    #[serde(default)]
    pub exclude_regex: Vec<String>,

    /// Minimum log level for the GUI client process.
    /// Accepted values: "error", "warn", "info", "debug", "trace".
    /// Falls back to "info" when absent.  Can be overridden at runtime
    /// by setting the RUST_LOG environment variable.
    #[serde(default)]
    pub log_level: Option<String>,
}

impl GuiConfig {
    pub fn config_dir() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(APP_NAME)
    }

    pub fn config_path_in(dir: &Path) -> PathBuf {
        dir.join("config.toml")
    }

    pub fn config_path() -> PathBuf {
        Self::config_path_in(&Self::config_dir())
    }

    pub fn load_from_dir(dir: &Path) -> Option<Self> {
        let content = fs::read_to_string(Self::config_path_in(dir)).ok()?;
        toml::from_str(&content).ok()
    }

    pub fn load() -> Option<Self> {
        Self::load_from_dir(&Self::config_dir())
    }

    pub fn save_to_dir(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let content = toml::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        fs::write(Self::config_path_in(dir), content)
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_to_dir(&Self::config_dir())
    }

    pub fn is_complete(&self) -> bool {
        !self.shares.is_empty()
            && self.shares.iter().all(|s| {
                !s.name.trim().is_empty()
                    && !s.server_addr.trim().is_empty()
                    && !s.local.as_os_str().is_empty()
            })
    }

    pub fn primary_local(&self) -> Option<&PathBuf> {
        self.shares.first().map(|s| &s.local)
    }
}

impl GuiShareConfig {
    pub fn to_app_config(&self) -> crate::app::ClientShareConfig {
        crate::app::ClientShareConfig {
            name: self.name.clone(),
            server_addr: self.server_addr.clone(),
            local: self.local.clone(),
            share_id: self.share_id.clone(),
            adopt: self.adopt,
        }
    }
}

impl From<&crate::app::ClientShareConfig> for GuiShareConfig {
    fn from(c: &crate::app::ClientShareConfig) -> Self {
        Self {
            name: c.name.clone(),
            server_addr: c.server_addr.clone(),
            local: c.local.clone(),
            share_id: c.share_id.clone(),
            adopt: c.adopt,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_config.rs"]
mod tests;
