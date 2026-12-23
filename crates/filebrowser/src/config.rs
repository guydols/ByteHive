use serde::Deserialize;

/// `[apps.filebrowser]` configuration. Unknown legacy keys (such as the old
/// `root` and `[apps.filesync].root` fallbacks) are ignored by serde; shares
/// come exclusively from the framework `[[shares]]` / `ShareStore`.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct FileBrowserConfig {
    pub max_upload_mb: u64,
    pub allow_delete: bool,
}

impl Default for FileBrowserConfig {
    fn default() -> Self {
        Self {
            max_upload_mb: 200,
            allow_delete: true,
        }
    }
}
