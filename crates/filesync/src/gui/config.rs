use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "bytehive-filesync";

const VALID_LOG_LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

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

    /// Pretty-serialize this configuration as TOML.
    pub fn to_toml_string(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// Parse a `GuiConfig` from TOML text.
    pub fn from_toml_str(raw: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(raw)
    }

    /// Read the exact raw config file contents from `dir`, if present.
    pub fn load_raw_from_dir(dir: &Path) -> Option<String> {
        fs::read_to_string(Self::config_path_in(dir)).ok()
    }

    /// Read the exact raw config file contents from the default config dir.
    pub fn load_raw() -> Option<String> {
        Self::load_raw_from_dir(&Self::config_dir())
    }

    /// Write exactly `raw` to the config file in `dir`, creating `dir` if needed.
    pub fn save_raw_to_dir(dir: &Path, raw: &str) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(Self::config_path_in(dir), raw)
    }

    /// Write exactly `raw` to the default config file.
    pub fn save_raw(raw: &str) -> io::Result<()> {
        Self::save_raw_to_dir(&Self::config_dir(), raw)
    }

    /// Validate this configuration for the desktop settings UI.
    pub fn validate_for_settings(&self) -> Result<(), String> {
        if self.shares.is_empty() {
            return Err("At least one share must be configured.".to_string());
        }

        let mut seen_names = std::collections::HashSet::new();
        for (idx, share) in self.shares.iter().enumerate() {
            let position = idx + 1;
            let name = share.name.trim();
            if name.is_empty() {
                return Err(format!("Share {position} is missing a name."));
            }
            if share.server_addr.trim().is_empty() {
                return Err(format!(
                    "Share {position} (\"{name}\") is missing a server address."
                ));
            }
            if share.local.as_os_str().is_empty()
                || share.local.to_string_lossy().trim().is_empty()
            {
                return Err(format!(
                    "Share {position} (\"{name}\") is missing a local folder."
                ));
            }
            if !seen_names.insert(name) {
                return Err(format!("Duplicate share name \"{name}\"."));
            }
        }

        if let Some(level) = &self.log_level {
            if !VALID_LOG_LEVELS.contains(&level.as_str()) {
                return Err(format!(
                    "Invalid log level \"{level}\". Expected one of: {}.",
                    VALID_LOG_LEVELS.join(", ")
                ));
            }
        }

        Ok(())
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
