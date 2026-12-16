//! Persistent deletion ledger (tombstones) for filesync.
//!
//! Foundation for resurrection-safe deletes (TODO 1):
//! - Tombstones persist in `<root>/.bh_filesync/deletion-ledger.json`
//! - Last-writer-wins per path on `deleted_at_ms`
//! - Live-action records (`alive`): the newest user action that created or
//!   modified a path. A tombstone at or before that stamp is superseded, so
//!   a live copy is never vetoed by an older delete.
//! - 90-day TTL via [`DeletionLedger::prune`]
//! - Never panics on corrupt / missing files: corrupt JSON is backed up
//!   to `deletion-ledger.corrupt-<ts>.json` and an empty ledger is returned.

use bytehive_core::safefs::{RelPath, SafeRoot};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Directory (under the sync root) holding filesync state.
pub const LEDGER_DIR_NAME: &str = ".bh_filesync";
/// File name of the persistent deletion ledger.
pub const LEDGER_FILE_NAME: &str = "deletion-ledger.json";
/// Default time-to-live for tombstones: 90 days in milliseconds.
pub const DELETION_LEDGER_TTL_MS: u64 = 90 * 24 * 60 * 60 * 1000;

/// How a tombstone was recorded (persisted, wire-compatible via default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TombstoneOrigin {
    /// Legacy/unspecified delete (normal propagation).
    #[default]
    Other,
    /// Full rescan detected the deletion.
    Rescan,
    /// Live watcher detected the deletion (excluded from tripwire counts).
    LiveWatcher,
    /// Held by a client/server tripwire until admin resolution.
    Held,
}

/// A single deletion tombstone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub path: PathBuf,
    pub deleted_at_ms: u64,
    pub deleter_node: String,
    pub prev_hash: Option<String>,
    pub prev_mtime_ms: Option<u64>,
    /// Record-time origin tag; excluded from serde output when default so
    /// existing ledger files keep loading unchanged.
    #[serde(default, skip_serializing_if = "is_default_origin")]
    pub origin: TombstoneOrigin,
}

fn is_default_origin(o: &TombstoneOrigin) -> bool {
    matches!(o, TombstoneOrigin::Other)
}

impl Tombstone {
    pub fn new(
        path: PathBuf,
        deleted_at_ms: u64,
        deleter_node: String,
        prev_hash: Option<String>,
        prev_mtime_ms: Option<u64>,
    ) -> Self {
        Self {
            path,
            deleted_at_ms,
            deleter_node,
            prev_hash,
            prev_mtime_ms,
            origin: TombstoneOrigin::Other,
        }
    }

    pub fn with_origin(mut self, origin: TombstoneOrigin) -> Self {
        self.origin = origin;
        self
    }
}

/// Persistent set of deletion tombstones, keyed by relative path, plus the
/// live-action record `A(P)` per path.
///
/// Invariant: a stored tombstone at `P` has `deleted_at_ms > A(P)`
/// (`A(P)` = `alive[P]`, or 0 when absent).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeletionLedger {
    #[serde(default)]
    pub entries: HashMap<PathBuf, Tombstone>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub alive: HashMap<PathBuf, u64>,
}

fn ledger_rel() -> RelPath {
    RelPath::parse(&format!("{LEDGER_DIR_NAME}/{LEDGER_FILE_NAME}")).expect("static ledger path")
}

fn bh_dir_rel() -> RelPath {
    RelPath::parse(LEDGER_DIR_NAME).expect("static bh dir")
}

/// Wall-clock milliseconds since the Unix epoch. Never panics: on clock
/// error (time before epoch) returns 0.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl DeletionLedger {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            alive: HashMap::new(),
        }
    }

    /// Load the ledger from `<root>/.bh_filesync/deletion-ledger.json`.
    /// Missing file => empty ledger. Corrupt JSON => back the file up to
    /// `deletion-ledger.corrupt-<ts>.json` (best effort) and return empty.
    /// Never panics.
    pub fn load(root: &Path) -> Self {
        let Ok(safe) = SafeRoot::open(root) else {
            return Self::new();
        };
        let raw = match safe.read_to_string(&ledger_rel()) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Self::new(),
            Err(_) => return Self::new(),
        };
        // Primary format: {"entries": {...}}. Fall back to a bare map for
        // forward-compat, then give up (backup + empty).
        if let Ok(ledger) = serde_json::from_str::<DeletionLedger>(&raw) {
            return ledger;
        }
        if let Ok(map) = serde_json::from_str::<HashMap<PathBuf, Tombstone>>(&raw) {
            return Self {
                entries: map,
                alive: HashMap::new(),
            };
        }
        // Corrupt: back up best-effort, then start empty.
        let backup_name = format!("deletion-ledger.corrupt-{}.json", now_ms());
        if let Ok(backup_rel) = RelPath::parse(&format!("{LEDGER_DIR_NAME}/{backup_name}")) {
            let _ = safe.write_atomic(&backup_rel, raw.as_bytes());
        }
        Self::new()
    }

    /// Persist atomically: write `<file>.tmp` then rename. Creates
    /// `<root>/.bh_filesync` if needed.
    pub fn save_atomic(&self, root: &Path) -> io::Result<()> {
        let safe = SafeRoot::open(root)?;
        safe.create_dir_all(&bh_dir_rel())?;
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        safe.write_atomic(&ledger_rel(), raw.as_bytes())
    }

    /// Last live-action stamp for `path` (0 when none recorded).
    pub fn alive_since(&self, path: &Path) -> u64 {
        self.alive.get(path).copied().unwrap_or(0)
    }

    /// True when a live action at `path` is at least as new as a tombstone
    /// stamped `deleted_at_ms` (the tombstone is superseded).
    fn is_superseded(&self, path: &Path, deleted_at_ms: u64) -> bool {
        matches!(self.alive.get(path), Some(&a) if deleted_at_ms <= a)
    }

    /// True when [`DeletionLedger::record_alive`] with `action_ms` would
    /// change state (new newest action, or a tombstone it would lift).
    pub fn alive_record_needed(&self, path: &Path, action_ms: u64) -> bool {
        action_ms > 0
            && (action_ms > self.alive_since(path)
                || matches!(self.entries.get(path), Some(t) if t.deleted_at_ms <= action_ms))
    }

    /// Record a live action at `path` stamped `action_ms`: raises `A(P)` and
    /// lifts any tombstone at `P` it supersedes (`deleted_at_ms <= action_ms`).
    /// Returns true when state changed (caller decides when to persist).
    pub fn record_alive(&mut self, path: &Path, action_ms: u64) -> bool {
        if action_ms == 0 {
            return false;
        }
        let mut changed = false;
        if action_ms > self.alive_since(path) {
            self.alive.insert(path.to_path_buf(), action_ms);
            changed = true;
        }
        if matches!(self.entries.get(path), Some(t) if t.deleted_at_ms <= action_ms) {
            self.entries.remove(path);
            changed = true;
        }
        changed
    }

    /// Borrow every live-action record as `(path, action_ms)`.
    pub fn alive_iter(&self) -> impl Iterator<Item = (&PathBuf, &u64)> {
        self.alive.iter()
    }

    /// Record a tombstone. Last-writer-wins: keeps whichever entry has the
    /// newest `deleted_at_ms`. A tombstone not newer than the live-action
    /// record for `path` is ignored.
    pub fn record(
        &mut self,
        path: PathBuf,
        deleted_at_ms: u64,
        deleter_node: String,
        prev_hash: Option<String>,
        prev_mtime_ms: Option<u64>,
    ) {
        self.record_with_origin(
            path,
            deleted_at_ms,
            deleter_node,
            prev_hash,
            prev_mtime_ms,
            TombstoneOrigin::Other,
        );
    }

    /// Like [`Self::record`] with a record-time origin tag.
    pub fn record_with_origin(
        &mut self,
        path: PathBuf,
        deleted_at_ms: u64,
        deleter_node: String,
        prev_hash: Option<String>,
        prev_mtime_ms: Option<u64>,
        origin: TombstoneOrigin,
    ) {
        if self.is_superseded(&path, deleted_at_ms) {
            return;
        }
        let entry = Tombstone::new(
            path.clone(),
            deleted_at_ms,
            deleter_node,
            prev_hash,
            prev_mtime_ms,
        )
        .with_origin(origin);
        match self.entries.get(&path) {
            Some(existing) if existing.deleted_at_ms >= deleted_at_ms => {}
            _ => {
                self.entries.insert(path, entry);
            }
        }
    }

    /// Returns true if a tombstone for `path` exists and is strictly newer
    /// than `mtime_ms` (i.e. the delete wins over that file version).
    pub fn has_newer_than(&self, path: &Path, mtime_ms: u64) -> bool {
        match self.entries.get(path) {
            Some(t) => t.deleted_at_ms > mtime_ms,
            None => false,
        }
    }

    /// Nearest tombstone at `path` or any ancestor (prefix) directory that
    /// still applies to `path`.
    ///
    /// Walks `path` and its ancestors nearest-first (exact match wins,
    /// then parent, grandparent, ...). A tombstone not newer than the
    /// live-action record of `path` is skipped and the search continues.
    /// Used so a directory delete (which tombstones only the top path)
    /// still covers resurrected children.
    pub fn covering_tombstone(&self, path: &Path) -> Option<&Tombstone> {
        let floor = self.alive.get(path).copied();
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            if let Some(t) = self.entries.get(ancestor) {
                if matches!(floor, Some(a) if t.deleted_at_ms <= a) {
                    continue;
                }
                return Some(t);
            }
        }
        None
    }

    /// Prefix-aware variant of [`DeletionLedger::has_newer_than`]: true
    /// when the exact or any covering ancestor tombstone is strictly newer
    /// than `mtime_ms`.
    pub fn has_newer_than_prefix(&self, path: &Path, mtime_ms: u64) -> bool {
        match self.covering_tombstone(path) {
            Some(t) => t.deleted_at_ms > mtime_ms,
            None => false,
        }
    }

    /// Merge remote tombstones, keeping the newest per path (LWW). Tombstones
    /// superseded by a live-action record are dropped.
    pub fn merge_remote(&mut self, remote: HashMap<PathBuf, Tombstone>) {
        for (path, tomb) in remote {
            if self.is_superseded(&path, tomb.deleted_at_ms) {
                continue;
            }
            match self.entries.get(&path) {
                Some(existing) if existing.deleted_at_ms >= tomb.deleted_at_ms => {}
                _ => {
                    self.entries.insert(path, tomb);
                }
            }
        }
    }

    /// Drop tombstones and live-action records older than `ttl_ms` relative
    /// to `now_ms`. Entries from the future (`stamp > now_ms`) are kept.
    /// Returns the number of entries removed (tombstones + live records).
    pub fn prune(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, t| {
            if t.deleted_at_ms > now_ms {
                return true;
            }
            now_ms.saturating_sub(t.deleted_at_ms) <= ttl_ms
        });
        let before_alive = self.alive.len();
        self.alive.retain(|_, a| {
            if *a > now_ms {
                return true;
            }
            now_ms.saturating_sub(*a) <= ttl_ms
        });
        (before - self.entries.len()) + (before_alive - self.alive.len())
    }

    /// Drop tombstones older than the default 90-day TTL. Returns the
    /// number of entries removed.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        self.prune(now_ms, DELETION_LEDGER_TTL_MS)
    }

    /// Remove the tombstone for `path` (e.g. on recreate / upload win).
    /// Returns the removed tombstone, if any.
    pub fn remove(&mut self, path: &Path) -> Option<Tombstone> {
        self.entries.remove(path)
    }

    /// Drop tombstones and live-action records at or under `prefix` without
    /// creating new tombstones (narrowing / tripwire discard).
    pub fn forget_under(&mut self, prefix: &Path) -> usize {
        let before = self.entries.len() + self.alive.len();
        self.entries
            .retain(|p, _| !(p == prefix || p.starts_with(prefix)));
        self.alive
            .retain(|p, _| !(p == prefix || p.starts_with(prefix)));
        before - (self.entries.len() + self.alive.len())
    }

    /// Drop tombstones/live records for exact paths or prefixes in `paths`.
    pub fn forget_paths(&mut self, paths: &[PathBuf]) -> usize {
        let mut removed = 0usize;
        for p in paths {
            removed += self.forget_under(p);
        }
        removed
    }

    /// Tombstone paths recorded with a given origin.
    pub fn paths_with_origin(&self, origin: TombstoneOrigin) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self
            .entries
            .values()
            .filter(|t| t.origin == origin)
            .map(|t| t.path.clone())
            .collect();
        out.sort();
        out
    }

    /// Change the origin tag on all tombstones at/under `paths`.
    pub fn set_origin(&mut self, paths: &[PathBuf], origin: TombstoneOrigin) -> usize {
        let mut changed = 0usize;
        for t in self.entries.values_mut() {
            if paths
                .iter()
                .any(|p| t.path == *p || t.path.starts_with(p))
                && t.origin != origin
            {
                t.origin = origin;
                changed += 1;
            }
        }
        changed
    }

    /// Borrow the tombstone for `path`, if any.
    pub fn get(&self, path: &Path) -> Option<&Tombstone> {
        self.entries.get(path)
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.entries.contains_key(path)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&PathBuf, &Tombstone)> {
        self.entries.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tomb(path: &str, at: u64) -> (PathBuf, u64, String, Option<String>, Option<u64>) {
        (
            PathBuf::from(path),
            at,
            "peer".to_string(),
            None,
            None,
        )
    }

    #[test]
    fn covering_tombstone_finds_parent_prefix() {
        let mut l = DeletionLedger::new();
        let (p, at, node, ph, pm) = tomb("docs", 100);
        l.record(p, at, node, ph, pm);
        let cover = l
            .covering_tombstone(Path::new("docs/a.txt"))
            .expect("child must be covered by parent tombstone");
        assert_eq!(cover.path, PathBuf::from("docs"));
        assert!(l.has_newer_than_prefix(Path::new("docs/a.txt"), 50));
        assert!(!l.has_newer_than_prefix(Path::new("docs/a.txt"), 150));
    }

    #[test]
    fn covering_tombstone_prefers_nearest_ancestor() {
        let mut l = DeletionLedger::new();
        let (p, at, node, ph, pm) = tomb("docs", 100);
        l.record(p, at, node, ph, pm);
        let (p2, at2, node2, ph2, pm2) = tomb("docs/sub", 200);
        l.record(p2, at2, node2, ph2, pm2);
        let cover = l
            .covering_tombstone(Path::new("docs/sub/a.txt"))
            .expect("must find nearest cover");
        assert_eq!(cover.path, PathBuf::from("docs/sub"));
        assert_eq!(cover.deleted_at_ms, 200);
    }

    #[test]
    fn covering_tombstone_exact_wins_and_miss_returns_none() {
        let mut l = DeletionLedger::new();
        let (p, at, node, ph, pm) = tomb("docs/a.txt", 100);
        l.record(p, at, node, ph, pm);
        let exact = l
            .covering_tombstone(Path::new("docs/a.txt"))
            .expect("exact match must be returned");
        assert_eq!(exact.path, PathBuf::from("docs/a.txt"));
        assert!(l.covering_tombstone(Path::new("other/b.txt")).is_none());
        assert!(!l.has_newer_than_prefix(Path::new("other/b.txt"), 0));
    }
}
