use bytehive_core::safefs::RelPath;
use serde::Deserialize;

/// Default folder (relative to the target share root) holding notes.
pub const DEFAULT_NOTES_FOLDER: &str = "Notes";
/// Default maximum note size in bytes (1,000,000).
pub const DEFAULT_MAX_NOTE_BYTES: u64 = 1_000_000;

/// `[apps.notes]` configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct NotesConfig {
    /// Target share id or name for share-backed mode. When unset or empty
    /// (after trimming), notes use the local JSON fallback at
    /// `<config_dir>/notes.json` next to `config.toml`.
    pub share_id: Option<String>,
    /// Folder relative to the share root (share-backed mode only; ignored in
    /// local JSON mode). Default `"Notes"`.
    pub folder: String,
    /// Optional note size cap in bytes. `None` = 1,000,000.
    pub max_note_bytes: Option<u64>,
}

impl Default for NotesConfig {
    fn default() -> Self {
        Self {
            share_id: None,
            folder: DEFAULT_NOTES_FOLDER.to_string(),
            max_note_bytes: None,
        }
    }
}

impl NotesConfig {
    pub fn target_share(&self) -> Option<String> {
        self.share_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_note_bytes.unwrap_or(DEFAULT_MAX_NOTE_BYTES)
    }

    /// Normalise the notes folder to a safe share-relative path.
    /// `Ok(None)` means the share root itself (empty folder).
    pub fn folder_rel(&self) -> Result<Option<RelPath>, String> {
        normalize_folder(&self.folder)
    }
}

/// Normalise a user-supplied notes folder. Rejects absolute paths, `..`,
/// `.bh_filesync`, NUL and control characters. Repeated/`.` components and
/// leading/trailing slashes are collapsed; an empty result means share root.
///
/// # Examples
///
/// ```
/// use bytehive_notes::config::normalize_folder;
///
/// let folder = normalize_folder(" Notes//sub/ ").unwrap().unwrap();
/// assert_eq!(folder.to_string(), "Notes/sub");
///
/// // An empty folder means the share root itself.
/// assert!(normalize_folder("").unwrap().is_none());
///
/// // Absolute paths, traversal and the internal metadata dir are rejected.
/// assert!(normalize_folder("/Notes").is_err());
/// assert!(normalize_folder("Notes/../secret").is_err());
/// assert!(normalize_folder(".bh_filesync").is_err());
/// ```
pub fn normalize_folder(raw: &str) -> Result<Option<RelPath>, String> {
    let raw = raw.trim();
    if raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err("notes folder must not contain control characters".into());
    }
    if raw.starts_with('/') {
        return Err("notes folder must be relative".into());
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("notes folder must not contain '..'".into());
        }
        if part == ".bh_filesync" {
            return Err("notes folder must not reference .bh_filesync".into());
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let joined = parts.join("/");
    let rp = RelPath::parse(&joined).map_err(|e| format!("invalid notes folder: {e}"))?;
    Ok(Some(rp))
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_config.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_config_properties.rs"]
mod property_tests;
