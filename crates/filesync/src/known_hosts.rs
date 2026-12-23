use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// Optional user binding assigned at approval time (cleared when the user
    /// is deleted).
    #[serde(default)]
    pub bound_user: Option<String>,
    /// Optional user requested by the client when asking to be bound
    /// (set through the authenticated client-request endpoint).
    #[serde(default)]
    pub requested_user: Option<String>,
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

/// Validate a required non-empty username (`requested_user` / `bound_user`
/// from an HTTP caller): same rules as [`validate_bound_user`], but an empty
/// value is rejected instead of becoming `None`.
pub fn validate_requested_user(raw: &str) -> Result<String, String> {
    match validate_bound_user(raw)? {
        Some(user) => Ok(user),
        None => Err("username must not be empty".into()),
    }
}

/// Maximum node id length for client-request validation, counted in Unicode
/// scalar values after trimming.
pub const MAX_NODE_ID_CHARS: usize = 128;

/// Validate a client-supplied node id: trim, reject empty/control/bidi chars,
/// cap at [`MAX_NODE_ID_CHARS`] characters.
pub fn validate_node_id(raw: &str) -> Result<String, String> {
    let node_id = raw.trim();
    if node_id.is_empty() {
        return Err("node_id must not be empty".into());
    }
    if node_id.chars().any(is_unsafe_label_char) {
        return Err("node_id must not contain control characters".into());
    }
    if node_id.chars().count() > MAX_NODE_ID_CHARS {
        return Err(format!(
            "node_id must be at most {MAX_NODE_ID_CHARS} characters"
        ));
    }
    Ok(node_id.to_string())
}

/// Validate and normalise a client certificate fingerprint: trim and
/// lowercase, requiring exactly 64 ASCII hex characters (BLAKE3 output).
pub fn validate_fingerprint(raw: &str) -> Result<String, String> {
    let fp = raw.trim().to_ascii_lowercase();
    if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("fingerprint must be exactly 64 ASCII hex characters".into());
    }
    Ok(fp)
}

fn normalize_optional_user(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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
///
/// # Examples
///
/// ```
/// use bytehive_filesync::known_hosts::validate_label;
///
/// assert_eq!(validate_label("  Alice laptop  ").unwrap(), "Alice laptop");
/// assert_eq!(validate_label("   ").unwrap(), "");
/// assert!(validate_label("bad\nlabel").is_err());
/// assert!(validate_label(&"x".repeat(65)).is_err());
/// ```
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
///
/// # Examples
///
/// ```
/// use bytehive_filesync::known_hosts::client_ref;
///
/// assert_eq!(
///     client_ref("node-1", "Alice laptop"),
///     "\"Alice laptop\" (node-1)"
/// );
/// assert_eq!(client_ref("node-1", ""), "node-1");
/// ```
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
                requested_user: None,
            });
            self.save();
            true
        }
    }

    /// Set or clear the optional `requested_user` on an existing Pending
    /// client. Returns false if the client is absent or not pending.
    pub fn set_requested_user(
        &mut self,
        fingerprint: &str,
        requested_user: Option<String>,
    ) -> bool {
        let requested_user = normalize_optional_user(requested_user);
        match self.clients.iter_mut().find(|c| {
            c.fingerprint == fingerprint && c.status == ClientStatus::Pending
        }) {
            Some(c) => {
                c.requested_user = requested_user;
                self.save();
                true
            }
            None => false,
        }
    }

    /// Insert a Pending client record for a client request if no record with
    /// `fingerprint` exists. Returns true if a new record was inserted.
    pub fn insert_pending_request(
        &mut self,
        node_id: &str,
        fingerprint: &str,
        requested_user: Option<String>,
    ) -> bool {
        if self.clients.iter().any(|c| c.fingerprint == fingerprint) {
            return false;
        }
        let now = now_ms();
        self.clients.push(KnownClient {
            node_id: node_id.to_string(),
            fingerprint: fingerprint.to_string(),
            label: String::new(),
            status: ClientStatus::Pending,
            addr: String::new(),
            first_seen_ms: now,
            last_seen_ms: now,
            bound_user: None,
            requested_user: normalize_optional_user(requested_user),
        });
        self.save();
        true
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct KnownServersFile {
    #[serde(default)]
    servers: Vec<KnownServer>,
}

pub struct KnownServers {
    path: PathBuf,
    inner: KnownServersFile,
    /// Set when an existing file could not be read or parsed. A non-`None`
    /// value puts the store in a fail-closed state: callers must refuse to
    /// trust/pin servers instead of silently treating the store as empty.
    load_error: Option<(io::ErrorKind, String)>,
}

impl KnownServers {
    pub fn load_or_create(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut load_error = None;
        let inner = match fs::read_to_string(&path) {
            Ok(s) => match toml::from_str::<KnownServersFile>(&s) {
                Ok(inner) => inner,
                Err(e) => {
                    let msg = format!("known_servers parse error ({path:?}): {e}");
                    log::error!("filesync: {msg}");
                    load_error = Some((io::ErrorKind::InvalidData, msg));
                    KnownServersFile::default()
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => KnownServersFile::default(),
            Err(e) => {
                let msg = format!("cannot read {path:?}: {e}");
                log::error!("filesync: {msg}");
                load_error = Some((e.kind(), msg));
                KnownServersFile::default()
            }
        };

        Self {
            path,
            inner,
            load_error,
        }
    }

    /// Error message when an existing `known_servers.toml` could not be
    /// read/parsed; `None` for a healthy (or not-yet-created) store.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_ref().map(|(_, msg)| msg.as_str())
    }

    /// Error kind associated with [`Self::load_error`].
    pub fn load_error_kind(&self) -> Option<io::ErrorKind> {
        self.load_error.as_ref().map(|(kind, _)| *kind)
    }

    /// True when the store failed closed on an unreadable/corrupt file.
    pub fn is_corrupt(&self) -> bool {
        self.load_error.is_some()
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

    /// Pin a server fingerprint, returning an error if the store is in a
    /// fail-closed state or the new file cannot be persisted atomically.
    /// On write failure the in-memory state is left unchanged.
    pub fn try_pin(&mut self, addr: &str, fingerprint: &str) -> io::Result<()> {
        if let Some((kind, msg)) = &self.load_error {
            return Err(io::Error::new(
                *kind,
                format!("refusing to pin {addr}: known_servers store is unusable ({msg})"),
            ));
        }
        let previous = self.inner.clone();
        if let Some(s) = self.inner.servers.iter_mut().find(|s| s.addr == addr) {
            s.fingerprint = fingerprint.to_string();
        } else {
            self.inner.servers.push(KnownServer {
                addr: addr.to_string(),
                fingerprint: fingerprint.to_string(),
                first_seen_ms: now_ms(),
            });
        }
        if let Err(e) = self.save() {
            self.inner = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Best-effort pin: logs on failure. Prefer [`Self::try_pin`] where the
    /// caller can surface the error.
    pub fn pin(&mut self, addr: &str, fingerprint: &str) {
        if let Err(e) = self.try_pin(addr, fingerprint) {
            log::error!(
                "filesync: failed to pin known_servers {addr} at {:?}: {e}",
                self.path
            );
        }
    }

    pub fn remove(&mut self, addr: &str) -> bool {
        if self.load_error.is_some() {
            log::error!(
                "filesync: refusing to modify corrupt/unreadable known_servers {:?}",
                self.path
            );
            return false;
        }
        let previous = self.inner.clone();
        let before = self.inner.servers.len();
        self.inner.servers.retain(|s| s.addr != addr);
        let changed = self.inner.servers.len() != before;
        if changed {
            if let Err(e) = self.save() {
                self.inner = previous;
                log::error!(
                    "filesync: failed to write known_servers {:?}: {e}",
                    self.path
                );
                return false;
            }
        }
        changed
    }

    fn save(&self) -> io::Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot create directory {parent:?} for known_servers: {e}"),
            )
        })?;
        let content = toml::to_string_pretty(&self.inner)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        write_atomic_file(&self.path, content.as_bytes())
    }
}

fn tmp_sibling_path(target: &Path) -> PathBuf {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("known_servers.toml");
    target.with_file_name(format!(".{name}.{}.{}.tmp", std::process::id(), n))
}

fn sync_dir(dir: &Path) {
    if let Ok(f) = fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

/// Write `content` to `target` via a unique sibling temp file: write + fsync +
/// rename + best-effort directory fsync. On failure the temp file is removed
/// and `target` is left untouched.
fn write_atomic_file(target: &Path, content: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = tmp_sibling_path(target);
    let perms = fs::metadata(target).ok().map(|m| m.permissions());

    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        if let Some(p) = perms {
            let _ = fs::set_permissions(&tmp, p);
        }
        fs::rename(&tmp, target)?;
        sync_dir(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_known_hosts_label.rs"]
mod label_tests;
