use crate::safefs::{reject_bh_component, EntryKind, RelPath, SafeRoot};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

pub const TRASH_DIR: &str = ".bh_filesync/trash";
pub const TRASH_INDEX_FILE: &str = "index.json";

#[derive(Debug, Clone)]
pub enum TrashRestoreError {
    NotFound(String),
    UnsafePath(String),
    DestinationExists(PathBuf),
    Io(String),
}

impl std::fmt::Display for TrashRestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "{m}"),
            Self::UnsafePath(m) => write!(f, "{m}"),
            Self::DestinationExists(p) => {
                write!(f, "destination already exists: {:?}", p)
            }
            Self::Io(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for TrashRestoreError {}

fn validate_rel(rel: &Path) -> Result<(), &'static str> {
    if rel.as_os_str().is_empty() {
        return Err("empty path");
    }
    for component in rel.components() {
        match component {
            Component::ParentDir
            | Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir => {
                return Err("unsafe path in trash entry");
            }
            Component::Normal(part) => {
                if part == ".bh_filesync" {
                    return Err("reserved path component in trash entry");
                }
            }
        }
    }
    RelPath::new(rel).map_err(|_| "unsafe path in trash entry")?;
    Ok(())
}

fn validate_trash_rel(rel: &Path) -> Result<RelPath, &'static str> {
    let rp = RelPath::new(rel).map_err(|_| "unsafe trash path")?;
    reject_bh_component(&rp).map_err(|_| "unsafe trash path")?;
    Ok(rp)
}

fn trash_rel_for(id: &str, rel: &str) -> Result<RelPath, &'static str> {
    RelPath::parse(&format!("{TRASH_DIR}/{id}/{rel}")).map_err(|_| "unsafe trash path")
}

fn entry_dir_rel(id: &str) -> Result<RelPath, &'static str> {
    RelPath::parse(&format!("{TRASH_DIR}/{id}")).map_err(|_| "unsafe trash path")
}

fn index_rel() -> RelPath {
    RelPath::parse(&format!("{TRASH_DIR}/{TRASH_INDEX_FILE}")).expect("static index path")
}

/// Trash ids must be a single safe path component (no separators/dots).
fn validate_id(id: &str) -> Result<(), &'static str> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("unsafe trash id");
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub trash_rel_path: PathBuf,
    pub deleted_at_ms: u64,
    pub size: u64,
    pub is_dir: bool,
    pub deleted_by: String,
}

pub struct TrashManager {
    root: PathBuf,
    lock: Mutex<()>,
    pub expiry_days: Option<u64>,
}

impl TrashManager {
    pub fn new(root: PathBuf, expiry_days: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            root,
            lock: Mutex::new(()),
            expiry_days,
        })
    }

    fn safe_root(&self) -> io::Result<SafeRoot> {
        SafeRoot::open(&self.root)
    }

    fn load_index(&self) -> Vec<TrashEntry> {
        let Ok(safe) = self.safe_root() else {
            return Vec::new();
        };
        let Ok(data) = safe.read_to_string(&index_rel()) else {
            return Vec::new();
        };
        let mut entries = serde_json::from_str::<Vec<TrashEntry>>(&data).unwrap_or_else(|e| {
            log::warn!("trash: failed to parse index: {e}; treating as empty");
            Vec::new()
        });
        // Skip entries with forged/unsafe ids or trash paths; never touch
        // anything outside the trash directory.
        entries.retain(|e| {
            let ok = validate_id(&e.id).is_ok()
                && validate_trash_rel(&e.trash_rel_path).is_ok()
                && validate_rel(&e.original_path).is_ok()
                && e.trash_rel_path
                    .components()
                    .next()
                    .map(|c| c.as_os_str() == e.id.as_str())
                    .unwrap_or(false);
            if !ok {
                log::warn!("trash: skipping invalid index entry id={:?}", e.id);
            }
            ok
        });
        entries
    }

    fn save_index(&self, index: &[TrashEntry]) {
        let Ok(safe) = self.safe_root() else {
            log::warn!("trash: cannot open root for index write");
            return;
        };
        let trash_rel = RelPath::parse(TRASH_DIR).expect("static trash dir");
        if let Err(e) = safe.create_dir_all(&trash_rel) {
            log::warn!("trash: cannot create trash dir: {e}");
            return;
        }
        match serde_json::to_string_pretty(index) {
            Ok(json) => {
                if let Err(e) = safe.write_atomic(&index_rel(), json.as_bytes()) {
                    log::warn!("trash: atomic index write failed: {e}");
                }
            }
            Err(e) => log::warn!("trash: failed to serialize index: {e}"),
        }
    }

    pub fn move_to_trash(&self, full_path: &Path, rel: &Path, deleted_by: &str) {
        // Derive/share the root-relative path; never trust a path outside root.
        let rel = match full_path.strip_prefix(&self.root) {
            Ok(r) if !r.as_os_str().is_empty() => r.to_path_buf(),
            _ => rel.to_path_buf(),
        };
        self.move_to_trash_rel(&rel, deleted_by);
    }

    /// Move `rel` (root-relative) into the trash. Symlinks and `.bh_filesync`
    /// paths are never followed or moved.
    pub fn move_to_trash_rel(&self, rel: &Path, deleted_by: &str) {
        if validate_rel(rel).is_err() {
            log::warn!("trash: refusing unsafe path {rel:?}");
            return;
        }
        let Ok(rel_rp) = RelPath::new(rel) else {
            log::warn!("trash: refusing unsafe path {rel:?}");
            return;
        };
        let Ok(safe) = self.safe_root() else {
            log::warn!("trash: cannot open root for {rel:?}");
            return;
        };
        let meta = match safe.metadata(&rel_rp) {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(e) => {
                log::warn!("trash: stat failed for {rel:?}: {e}");
                return;
            }
        };
        if meta.is_symlink() {
            // Never follow or store symlinks; just remove the link itself.
            let _ = safe.remove_file(&rel_rp);
            return;
        }
        let id = trash_id();
        let Ok(dest_rel) = trash_rel_for(&id, &rel_rp.to_string_lossy()) else {
            log::warn!("trash: invalid destination for {rel:?}");
            return;
        };
        let Some(dest_parent) = dest_rel.parent() else {
            log::warn!("trash: missing destination parent for {rel:?}");
            return;
        };
        let Ok(entry_dir_rel) = entry_dir_rel(&id) else {
            return;
        };

        if let Err(e) = safe.create_dir_all(&dest_parent) {
            log::warn!("trash: cannot create entry dir for {rel:?}: {e}; hard-deleting");
            remove_path(&safe, &rel_rp, meta.kind);
            return;
        }

        let size = if meta.is_dir() { 0u64 } else { meta.size };
        let is_dir = meta.is_dir();

        let moved = if safe.rename(&rel_rp, &dest_rel).is_ok() {
            true
        } else if is_dir {
            copy_tree_safe(&safe, &rel_rp, &dest_rel, meta.kind).ok().is_some() && {
                let _ = safe.remove_dir_all(&rel_rp);
                true
            }
        } else {
            copy_file_safe(&safe, &rel_rp, &dest_rel).ok().is_some() && {
                let _ = safe.remove_file(&rel_rp);
                true
            }
        };

        if !moved {
            log::warn!("trash: move failed for {rel:?}; hard-deleting");
            remove_path(&safe, &rel_rp, meta.kind);
            let _ = safe.remove_dir_all(&entry_dir_rel);
            return;
        }

        let unix_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let trash_rel_path = PathBuf::from(&id).join(rel);
        let entry = TrashEntry {
            id,
            original_path: rel.to_path_buf(),
            trash_rel_path,
            deleted_at_ms: unix_ms,
            size,
            is_dir,
            deleted_by: deleted_by.to_string(),
        };

        let _guard = self.lock.lock();
        let mut index = self.load_index();
        index.push(entry);
        self.save_index(&index);
    }

    pub fn list_trash(&self) -> Vec<TrashEntry> {
        let _guard = self.lock.lock();
        self.load_index()
    }

    pub fn restore_entry(&self, id: &str) -> Result<(), String> {
        self.restore_entry_with_dest(id, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Restore a trash entry, optionally to a different destination.
    ///
    /// - `dest_override`: when `Some`, restore to this root-relative path
    ///   instead of the original location. Must be a safe relative path
    ///   (no `..`, no absolute, no prefix); parent dirs are created.
    /// - When the destination already exists the restore is refused with
    ///   [`TrashRestoreError::DestinationExists`] (callers map to 409) and
    ///   nothing is overwritten.
    /// - Returns the final root-relative destination path on success.
    pub fn restore_entry_with_dest(
        &self,
        id: &str,
        dest_override: Option<&Path>,
    ) -> Result<PathBuf, TrashRestoreError> {
        let _guard = self.lock.lock();
        validate_id(id).map_err(|m| TrashRestoreError::UnsafePath(m.to_string()))?;
        let mut index = self.load_index();

        let pos = index
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| TrashRestoreError::NotFound(format!("no trash entry with id {id:?}")))?;

        let entry = index[pos].clone();

        let dest_rel: PathBuf = match dest_override {
            Some(o) => {
                if o.as_os_str().is_empty() {
                    return Err(TrashRestoreError::UnsafePath(
                        "empty dest override".into(),
                    ));
                }
                validate_rel(o).map_err(|m| TrashRestoreError::UnsafePath(m.to_string()))?;
                o.to_path_buf()
            }
            None => {
                validate_rel(&entry.original_path)
                    .map_err(|m| TrashRestoreError::UnsafePath(m.to_string()))?;
                entry.original_path.clone()
            }
        };

        let safe = self
            .safe_root()
            .map_err(|e| TrashRestoreError::Io(format!("open root: {e}")))?;
        let dest_rp = RelPath::new(&dest_rel)
            .map_err(|e| TrashRestoreError::UnsafePath(e.to_string()))?;

        let _ = validate_trash_rel(&entry.trash_rel_path)
            .map_err(|m| TrashRestoreError::UnsafePath(m.to_string()))?;
        if entry.trash_rel_path.components().next().map(|c| c.as_os_str())
            != Some(std::ffi::OsStr::new(entry.id.as_str()))
        {
            return Err(TrashRestoreError::UnsafePath(
                "trash path outside its id".into(),
            ));
        }
        let trash_full_rel = RelPath::parse(&format!(
            "{TRASH_DIR}/{}",
            entry.trash_rel_path.to_string_lossy()
        ))
        .map_err(|e| TrashRestoreError::UnsafePath(e.to_string()))?;

        let trash_meta = match safe
            .metadata(&trash_full_rel)
            .map_err(|e| TrashRestoreError::Io(format!("stat trash entry: {e}")))?
        {
            Some(m) if !m.is_symlink() => m,
            Some(_) => {
                return Err(TrashRestoreError::UnsafePath(
                    "trash entry is a symlink".into(),
                ))
            }
            None => {
                return Err(TrashRestoreError::NotFound(format!(
                    "trash data missing for id {id:?}"
                )))
            }
        };

        match safe
            .kind(&dest_rp)
            .map_err(|e| TrashRestoreError::Io(format!("stat destination: {e}")))?
        {
            Some(EntryKind::Symlink) => {
                return Err(TrashRestoreError::UnsafePath(
                    "destination is a symlink".into(),
                ))
            }
            Some(_) => return Err(TrashRestoreError::DestinationExists(dest_rel)),
            None => {}
        }

        if let Some(parent) = dest_rp.parent() {
            safe.create_dir_all(&parent)
                .map_err(|e| TrashRestoreError::Io(format!("create parent dirs: {e}")))?;
            match safe
                .kind(&parent)
                .map_err(|e| TrashRestoreError::Io(format!("stat destination parent: {e}")))?
            {
                Some(EntryKind::Dir) => {}
                _ => {
                    return Err(TrashRestoreError::UnsafePath(
                        "destination parent is not a directory".into(),
                    ))
                }
            }
        }

        if safe.rename(&trash_full_rel, &dest_rp).is_err() {
            // Cross-device fallback: copy then remove source.
            let copied = copy_tree_safe(&safe, &trash_full_rel, &dest_rp, trash_meta.kind).is_ok();
            if !copied {
                return Err(TrashRestoreError::Io("restore failed".into()));
            }
            remove_path(&safe, &trash_full_rel, trash_meta.kind);
        }

        if let Ok(entry_dir_rel) = entry_dir_rel(&entry.id) {
            let _ = safe.remove_dir_all(&entry_dir_rel);
        }

        index.remove(pos);
        self.save_index(&index);
        Ok(dest_rel)
    }

    pub fn purge_entry(&self, id: &str) -> Result<(), String> {
        let _guard = self.lock.lock();
        let mut index = self.load_index();

        validate_id(id)?;
        let pos = index
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| format!("no trash entry with id {id:?}"))?;
        validate_trash_rel(&index[pos].trash_rel_path)?;

        let id = index[pos].id.clone();
        let safe = self.safe_root().map_err(|e| format!("open root: {e}"))?;
        let entry_dir = entry_dir_rel(&id)?;
        if let Err(e) = safe.remove_dir_all(&entry_dir) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(format!("delete failed: {e}"));
            }
        }

        index.remove(pos);
        self.save_index(&index);
        Ok(())
    }

    pub fn purge_expired(&self) -> usize {
        let expiry_days = match self.expiry_days {
            Some(d) if d > 0 => d,
            _ => return 0,
        };

        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let cutoff_ms = now_ms.saturating_sub(expiry_days * 24 * 3600 * 1000);

        let _guard = self.lock.lock();
        let mut index = self.load_index();
        let Ok(safe) = self.safe_root() else {
            return 0;
        };
        let mut count = 0usize;

        index.retain(|e| {
            if e.deleted_at_ms < cutoff_ms {
                if validate_id(&e.id).is_ok() {
                    if let Ok(rel) = entry_dir_rel(&e.id) {
                        if let Err(err) = safe.remove_dir_all(&rel) {
                            if err.kind() != io::ErrorKind::NotFound {
                                log::warn!("trash: failed to purge {:?}: {err}", e.id);
                            }
                        }
                    }
                }
                count += 1;
                false
            } else {
                true
            }
        });

        if count > 0 {
            self.save_index(&index);
            log::info!("trash: purged {count} expired entry/entries");
        }
        count
    }

    pub fn empty(&self) -> usize {
        let _guard = self.lock.lock();
        let mut index = self.load_index();
        let Ok(safe) = self.safe_root() else {
            return 0;
        };
        let count = index.len();
        for e in &index {
            if validate_id(&e.id).is_ok() {
                if let Ok(rel) = entry_dir_rel(&e.id) {
                    if let Err(err) = safe.remove_dir_all(&rel) {
                        if err.kind() != io::ErrorKind::NotFound {
                            log::warn!("trash: failed to remove {:?}: {err}", e.id);
                        }
                    }
                }
            }
        }
        index.clear();
        self.save_index(&index);
        count
    }
}

fn trash_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let ns = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{ns:020}_{seq:06}")
}

fn child_rel(parent: &RelPath, name: &std::ffi::OsStr) -> io::Result<RelPath> {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for c in parent.as_path().components() {
        if let Component::Normal(p) = c {
            parts.push(p.to_os_string());
        }
    }
    parts.push(name.to_os_string());
    RelPath::from_os(parts)
}

fn copy_file_safe(safe: &SafeRoot, from: &RelPath, to: &RelPath) -> io::Result<()> {
    if let Some(parent) = to.parent() {
        safe.create_dir_all(&parent)?;
    }
    let bytes = safe.read(from)?;
    safe.write_atomic(to, &bytes)
}

fn copy_tree_safe(
    safe: &SafeRoot,
    from: &RelPath,
    to: &RelPath,
    kind: EntryKind,
) -> io::Result<()> {
    match kind {
        EntryKind::File | EntryKind::Other => copy_file_safe(safe, from, to),
        EntryKind::Symlink => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to copy symlink",
        )),
        EntryKind::Dir => {
            safe.create_dir_all(to)?;
            for entry in safe.read_dir(from)? {
                let child_from = child_rel(from, &entry.name)?;
                let child_to = child_rel(to, &entry.name)?;
                copy_tree_safe(safe, &child_from, &child_to, entry.kind)?;
            }
            Ok(())
        }
    }
}

fn remove_path(safe: &SafeRoot, rel: &RelPath, kind: EntryKind) {
    match kind {
        EntryKind::Dir => {
            let _ = safe.remove_dir_all(rel);
        }
        _ => {
            let _ = safe.remove_file(rel);
        }
    }
}

/// Path of the filesync deletion ledger for a given sync root.
pub fn ledger_file_path(root: &Path) -> PathBuf {
    root.join(".bh_filesync").join("deletion-ledger.json")
}

/// Remove tombstones covering any of `prefixes` (exact match or
/// component-wise child via `strip_prefix`) from
/// `<root>/.bh_filesync/deletion-ledger.json`.
///
/// Generic JSON manipulation so crates without a dependency on
/// `bytehive-filesync` (e.g. filebrowser) can keep the ledger consistent
/// on trash restore/purge. Handles both the canonical
/// `{"entries": {path: tombstone}}` shape and a bare `{path: tombstone}`
/// map. Missing file => 0. Corrupt JSON => 0 (no panic, no backup —
/// `DeletionLedger::load` owns the backup path). Persists atomically only
/// when at least one entry was removed. Returns the number removed.
pub fn clear_ledger_covering(root: &Path, prefixes: &[PathBuf]) -> usize {
    if prefixes.is_empty() {
        return 0;
    }
    let Ok(safe) = SafeRoot::open(root) else {
        return 0;
    };
    let ledger_rel = RelPath::parse(".bh_filesync/deletion-ledger.json").expect("static path");
    let raw = match safe.read_to_string(&ledger_rel) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return 0,
        Err(_) => return 0,
    };
    let mut value: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return 0,
    };

    // Resolve the mutable entries map for either shape.
    let entries_obj: Option<&mut serde_json::Map<String, serde_json::Value>> =
        if value
            .get("entries")
            .is_some_and(|v| v.is_object())
        {
            value
                .get_mut("entries")
                .and_then(|v| v.as_object_mut())
        } else if value.is_object() {
            value.as_object_mut()
        } else {
            None
        };
    let Some(entries) = entries_obj else {
        return 0;
    };

    let doomed: Vec<String> = entries
        .keys()
        .filter(|k| {
            let kp = PathBuf::from(*k);
            prefixes
                .iter()
                .any(|p| kp == *p || kp.strip_prefix(p).is_ok())
        })
        .cloned()
        .collect();
    if doomed.is_empty() {
        return 0;
    }
    for k in &doomed {
        entries.remove(k);
    }
    let count = doomed.len();

    let json = match serde_json::to_string_pretty(&value) {
        Ok(j) => j,
        Err(_) => return 0,
    };
    if safe.write_atomic(&ledger_rel, json.as_bytes()).is_err() {
        return 0;
    }
    log::info!("trash: cleared {count} covering tombstone(s)");
    count
}
