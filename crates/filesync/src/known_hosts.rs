use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientStatus {
    Pending,
    Allowed,
    Rejected,
}

impl ClientStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Allowed => "allowed",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownClient {
    pub node_id: String,
    pub fingerprint: String,
    #[serde(default)]
    pub label: String,
    pub status: ClientStatus,
    #[serde(default)]
    pub addr: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// Optional user binding assigned at approval time (used for admission in
    /// a later phase; cleared when the user is deleted).
    #[serde(default)]
    pub bound_user: Option<String>,
}

/// Validate an optional `bound_user` value: trim, reject control/bidi chars,
/// cap at [`MAX_LABEL_CHARS`]. Empty becomes `None`.
pub fn validate_bound_user(raw: &str) -> Result<Option<String>, String> {
    let label = validate_label(raw)?;
    if label.is_empty() {
        Ok(None)
    } else {
        Ok(Some(label))
    }
}

/// Maximum label length, counted in Unicode scalar values (after trimming).
pub const MAX_LABEL_CHARS: usize = 64;

/// Validate and normalise a user-supplied client label.
///
/// * Leading/trailing whitespace is trimmed.
/// * An empty (or all-whitespace) input yields `Ok("")`, which clears the label.
/// * Control characters (including embedded newlines/tabs), Unicode line/paragraph
///   separators and bidi override/isolate characters are rejected, because labels
///   are echoed verbatim into log lines.
/// * More than [`MAX_LABEL_CHARS`] characters is rejected.
pub fn validate_label(raw: &str) -> Result<String, String> {
    let label = raw.trim();

    if label.chars().any(is_unsafe_label_char) {
        return Err("label must not contain control characters".into());
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "label must be at most {MAX_LABEL_CHARS} characters"
        ));
    }
    Ok(label.to_string())
}

fn is_unsafe_label_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Render a client for log output: `"Alice laptop" (node-id)` when labelled,
/// otherwise just the node id.
pub fn client_ref(node_id: &str, label: &str) -> String {
    if label.is_empty() {
        node_id.to_string()
    } else {
        format!("\"{label}\" ({node_id})")
    }
}

#[derive(serde::Deserialize, Default)]
struct KnownClientsRaw {
    #[serde(default)]
    filesync_known_clients: Vec<KnownClient>,
}

#[derive(serde::Serialize)]
struct FilesyncKnownClientsSection {
    filesync_known_clients: Vec<KnownClient>,
}

pub struct KnownClients {
    config_path: PathBuf,
    clients: Vec<KnownClient>,
    auto_approve: bool,
}

impl KnownClients {
    pub fn load_from_config(config_path: impl Into<PathBuf>) -> Self {
        Self::load_inner(config_path.into(), false)
    }

    pub fn load_from_config_permissive(config_path: impl Into<PathBuf>) -> Self {
        Self::load_inner(config_path.into(), true)
    }

    fn load_inner(config_path: PathBuf, auto_approve: bool) -> Self {
        let clients = if config_path.exists() {
            match std::fs::read_to_string(&config_path) {
                Ok(s) => toml::from_str::<KnownClientsRaw>(&s)
                    .map_err(|e| {
                        log::warn!(
                            "filesync: known_clients parse error ({config_path:?}): {e} — starting empty"
                        );
                    })
                    .map(|raw| raw.filesync_known_clients)
                    .unwrap_or_default(),
                Err(e) => {
                    log::warn!("filesync: cannot read {config_path:?}: {e} — starting empty");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        Self {
            config_path,
            clients,
            auto_approve,
        }
    }

    pub fn status(&self, fingerprint: &str) -> Option<ClientStatus> {
        self.clients
            .iter()
            .find(|c| c.fingerprint == fingerprint)
            .map(|c| c.status.clone())
    }

    pub fn list(&self) -> &[KnownClient] {
        &self.clients
    }

    pub fn get(&self, fingerprint: &str) -> Option<&KnownClient> {
        self.clients.iter().find(|c| c.fingerprint == fingerprint)
    }

    pub fn pending_count(&self) -> usize {
        self.clients
            .iter()
            .filter(|c| c.status == ClientStatus::Pending)
            .count()
    }

    pub fn upsert_pending(&mut self, node_id: &str, fingerprint: &str, addr: &str) -> bool {
        let now = now_ms();
        if let Some(c) = self
            .clients
            .iter_mut()
            .find(|c| c.fingerprint == fingerprint)
        {
            c.last_seen_ms = now;
            if c.node_id.is_empty() {
                c.node_id = node_id.to_string();
            }
            if !addr.is_empty() {
                c.addr = addr.to_string();
            }
            self.save();
            false
        } else {
            let status = if self.auto_approve {
                ClientStatus::Allowed
            } else {
                ClientStatus::Pending
            };
            // Permissive mode is a test/benchmark helper: auto-approved clients
            // are bound to `admin` so ShareBind has a usable identity.
            let bound_user = if self.auto_approve {
                Some("admin".to_string())
            } else {
                None
            };
            self.clients.push(KnownClient {
                node_id: node_id.to_string(),
                fingerprint: fingerprint.to_string(),
                label: String::new(),
                status,
                addr: addr.to_string(),
                first_seen_ms: now,
                last_seen_ms: now,
                bound_user,
            });
            self.save();
            true
        }
    }

    pub fn set_status(&mut self, fingerprint: &str, status: ClientStatus) -> bool {
        match self
            .clients
            .iter_mut()
            .find(|c| c.fingerprint == fingerprint)
        {
            Some(c) => {
                c.status = status;
                self.save();
                true
            }
            None => false,
        }
    }

    /// Store `label` verbatim. Callers must run [`validate_label`] first.
    pub fn set_label(&mut self, fingerprint: &str, label: &str) -> bool {
        match self
            .clients
            .iter_mut()
            .find(|c| c.fingerprint == fingerprint)
        {
            Some(c) => {
                c.label = label.to_string();
                self.save();
                true
            }
            None => false,
        }
    }

    /// Set or clear the optional `bound_user` for a known client.
    pub fn set_bound_user(&mut self, fingerprint: &str, bound_user: Option<String>) -> bool {
        let bound_user = bound_user
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        match self
            .clients
            .iter_mut()
            .find(|c| c.fingerprint == fingerprint)
        {
            Some(c) => {
                c.bound_user = bound_user;
                self.save();
                true
            }
            None => false,
        }
    }

    /// Clear `bound_user` on every client bound to `username` (user deletion
    /// cascade). Returns the number of clients changed.
    pub fn clear_bound_user(&mut self, username: &str) -> usize {
        let username = username.trim();
        let mut changed = 0usize;
        for c in self.clients.iter_mut() {
            if c.bound_user.as_deref() == Some(username) {
                c.bound_user = None;
                changed += 1;
            }
        }
        if changed > 0 {
            self.save();
        }
        changed
    }

    pub fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.clients.len();
        self.clients.retain(|c| c.fingerprint != fingerprint);
        let changed = self.clients.len() != before;
        if changed {
            self.save();
        }
        changed
    }

    fn save(&self) {
        // ConfigStore holds the process-wide config-file lock across the
        // read-splice-validate-atomic-write cycle, so a concurrent
        // UserStore::persist cannot interleave and drop either block.
        let store = bytehive_core::config_store::ConfigStore::new(self.config_path.clone());
        if let Err(e) = store.with_locked_mut(|original| {
            let new_content = splice_known_clients(original, &self.clients);
            Ok((new_content, ()))
        }) {
            log::error!(
                "filesync: failed to write known_clients to {:?}: {e}",
                self.config_path
            );
        }
    }
}

fn splice_known_clients(original: &str, clients: &[KnownClient]) -> String {
    let new_section = if clients.is_empty() {
        String::new()
    } else {
        match toml::to_string_pretty(&FilesyncKnownClientsSection {
            filesync_known_clients: clients.to_vec(),
        }) {
            Ok(s) => s,
            Err(e) => {
                log::error!("filesync: failed to serialize known_clients: {e}");
                return original.to_string();
            }
        }
    };

    bytehive_core::config_store::splice_sections(
        original,
        &["filesync_known_clients"],
        &new_section,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownServer {
    pub addr: String,
    pub fingerprint: String,
    pub first_seen_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KnownServersFile {
    #[serde(default)]
    servers: Vec<KnownServer>,
}

pub struct KnownServers {
    path: PathBuf,
    inner: KnownServersFile,
}

impl KnownServers {
    pub fn load_or_create(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let inner = if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(s) => toml::from_str(&s)
                    .map_err(|e| {
                        log::warn!(
                            "filesync: known_servers parse error ({path:?}): {e} — starting empty"
                        );
                    })
                    .unwrap_or_default(),
                Err(e) => {
                    log::warn!("filesync: cannot read {path:?}: {e} — starting empty");
                    KnownServersFile::default()
                }
            }
        } else {
            KnownServersFile::default()
        };

        Self { path, inner }
    }

    pub fn get_fingerprint(&self, addr: &str) -> Option<&str> {
        self.inner
            .servers
            .iter()
            .find(|s| s.addr == addr)
            .map(|s| s.fingerprint.as_str())
    }

    pub fn list(&self) -> &[KnownServer] {
        &self.inner.servers
    }

    pub fn pin(&mut self, addr: &str, fingerprint: &str) {
        if let Some(s) = self.inner.servers.iter_mut().find(|s| s.addr == addr) {
            s.fingerprint = fingerprint.to_string();
        } else {
            self.inner.servers.push(KnownServer {
                addr: addr.to_string(),
                fingerprint: fingerprint.to_string(),
                first_seen_ms: now_ms(),
            });
        }
        self.save();
    }

    pub fn remove(&mut self, addr: &str) -> bool {
        let before = self.inner.servers.len();
        self.inner.servers.retain(|s| s.addr != addr);
        let changed = self.inner.servers.len() != before;
        if changed {
            self.save();
        }
        changed
    }

    fn save(&self) {
        if let Some(parent) = self.path.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                log::error!(
                    "filesync: cannot create directory {:?} for known_servers: {e}",
                    parent
                );
                return;
            }
        }
        match toml::to_string_pretty(&self.inner) {
            Ok(s) => {
                if let Err(e) = std::fs::write(&self.path, &s) {
                    log::error!(
                        "filesync: failed to write known_servers {:?}: {e}",
                        self.path
                    );
                }
            }
            Err(e) => {
                log::error!("filesync: failed to serialize known_servers: {e}");
            }
        }
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;

    #[test]
    fn validate_trims_surrounding_whitespace() {
        assert_eq!(validate_label("  Alice laptop \t").unwrap(), "Alice laptop");
    }

    #[test]
    fn validate_empty_clears_label() {
        assert_eq!(validate_label("").unwrap(), "");
    }

    #[test]
    fn validate_whitespace_only_clears_label() {
        assert_eq!(validate_label("   ").unwrap(), "");
    }

    #[test]
    fn validate_accepts_exactly_max_length() {
        let s = "a".repeat(MAX_LABEL_CHARS);
        assert_eq!(validate_label(&s).unwrap(), s);
    }

    #[test]
    fn validate_rejects_one_over_max_length() {
        let s = "a".repeat(MAX_LABEL_CHARS + 1);
        assert!(validate_label(&s).is_err());
    }

    #[test]
    fn validate_counts_characters_not_bytes() {
        // 64 two-byte chars: 128 bytes, but within the 64-character limit.
        let s = "é".repeat(MAX_LABEL_CHARS);
        assert_eq!(validate_label(&s).unwrap(), s);
        let too_long = "é".repeat(MAX_LABEL_CHARS + 1);
        assert!(validate_label(&too_long).is_err());
    }

    #[test]
    fn validate_length_is_checked_after_trim() {
        let padded = format!("  {}  ", "a".repeat(MAX_LABEL_CHARS));
        assert_eq!(
            validate_label(&padded).unwrap(),
            "a".repeat(MAX_LABEL_CHARS)
        );
    }

    #[test]
    fn validate_rejects_embedded_newline() {
        assert!(validate_label("Alice\nFAKE LOG LINE").is_err());
    }

    #[test]
    fn validate_rejects_embedded_tab_and_nul() {
        assert!(validate_label("a\tb").is_err());
        assert!(validate_label("a\0b").is_err());
    }

    #[test]
    fn validate_rejects_del_and_c1_controls() {
        assert!(validate_label("a\u{7f}b").is_err());
        assert!(validate_label("a\u{9b}b").is_err());
    }

    #[test]
    fn validate_rejects_line_separators_and_bidi_overrides() {
        assert!(validate_label("a\u{2028}b").is_err());
        assert!(validate_label("a\u{2029}b").is_err());
        assert!(validate_label("evil\u{202E}txt.exe").is_err());
        assert!(validate_label("a\u{2066}b").is_err());
    }

    #[test]
    fn validate_accepts_ordinary_unicode_and_punctuation() {
        assert_eq!(
            validate_label("Søren's “MacBook” #2").unwrap(),
            "Søren's “MacBook” #2"
        );
    }

    #[test]
    fn client_ref_without_label_is_node_id() {
        assert_eq!(client_ref("gui-18dd", ""), "gui-18dd");
    }

    #[test]
    fn client_ref_with_label_shows_both() {
        assert_eq!(
            client_ref("gui-18dd", "Alice laptop"),
            "\"Alice laptop\" (gui-18dd)"
        );
    }
}
