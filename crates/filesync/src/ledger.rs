//! Persistent deletion ledger (tombstones) for filesync.
//!
//! Foundation for resurrection-safe deletes (TODO 1):
//! - Tombstones persist in `<root>/.bh_filesync/deletion-ledger.json`
//! - Last-writer-wins per path on `deleted_at_ms`
//! - Live-action records (`alive`): the newest user action that created or
//!   modified a path. A tombstone at or before that stamp is superseded, so
//!   a live copy is never vetoed by an older delete.
//! - 90-day TTL via [`DeletionLedger::prune`]
//! - Held tombstones (`origin = Held`) are hidden from all default read /
//!   acting accessors; explicit `*_including_held` accessors (or origin
//!   queries) expose them for hold/admin bookkeeping.
//! - Load returns `Err(LedgerLoadError)` for unreadable/corrupt files and
//!   never overwrites the primary file; a best-effort forensic copy is
//!   written to `deletion-ledger.corrupt-<ts>.json`.
//! - Far-future loaded timestamps are clamped to `now` (see
//!   [`DeletionLedger::clamp_future_stamps`]).

use crate::common::MAX_FUTURE_SKEW_MS;
use bytehive_core::safefs::{RelPath, SafeRoot};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Directory (under the sync root) holding filesync state.
pub const LEDGER_DIR_NAME: &str = ".bh_filesync";
/// File name of the persistent deletion ledger.
pub const LEDGER_FILE_NAME: &str = "deletion-ledger.json";
/// Default time-to-live for tombstones: 90 days in milliseconds.
pub const DELETION_LEDGER_TTL_MS: u64 = 90 * 24 * 60 * 60 * 1000;

/// Why [`DeletionLedger::load`] failed. The primary ledger file is left
/// untouched; callers must suspend sync instead of starting with an empty
/// writable ledger.
#[derive(Debug)]
pub enum LedgerLoadError {
    Io(io::Error),
    Parse(String),
}

impl fmt::Display for LedgerLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerLoadError::Io(e) => write!(f, "ledger read error: {e}"),
            LedgerLoadError::Parse(e) => write!(f, "ledger parse error: {e}"),
        }
    }
}

impl std::error::Error for LedgerLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LedgerLoadError::Io(e) => Some(e),
            LedgerLoadError::Parse(_) => None,
        }
    }
}

impl From<io::Error> for LedgerLoadError {
    fn from(e: io::Error) -> Self {
        LedgerLoadError::Io(e)
    }
}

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

    pub fn is_held(&self) -> bool {
        self.origin == TombstoneOrigin::Held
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
    entries: HashMap<PathBuf, Tombstone>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    alive: HashMap<PathBuf, u64>,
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
    ///
    /// * Missing file under an existing root => `Ok(empty)`. A missing or
    ///   unreadable share root => `Err` (sync suspends until the root/ledger
    ///   can be read, so a temporarily absent mount cannot overwrite the real
    ///   ledger with an empty one).
    /// * Any other read error (permissions, invalid UTF-8, IO) or parse
    ///   failure (primary format + legacy bare-map fallback) => `Err`, with a
    ///   best-effort forensic copy `.bh_filesync/deletion-ledger.corrupt-<ts>.json`;
    ///   the primary file is left untouched and is never auto-overwritten.
    /// * Successful load clamps far-future stamps to `now` (item 28) and logs
    ///   the count; persistence happens lazily on the next normal save.
    pub fn load(root: &Path) -> Result<Self, LedgerLoadError> {
        let safe = SafeRoot::open(root).map_err(LedgerLoadError::Io)?;
        let raw = match safe.read_to_string(&ledger_rel()) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(LedgerLoadError::Io(e)),
        };
        // Primary format: {"entries": {...}}. Fall back to a bare map for
        // legacy/forward compatibility.
        let mut ledger = if let Ok(ledger) = serde_json::from_str::<DeletionLedger>(&raw) {
            ledger
        } else if let Ok(map) = serde_json::from_str::<HashMap<PathBuf, Tombstone>>(&raw) {
            DeletionLedger {
                entries: map,
                alive: HashMap::new(),
            }
        } else {
            let backup_name = format!("deletion-ledger.corrupt-{}.json", now_ms());
            if let Ok(backup_rel) =
                RelPath::parse(&format!("{LEDGER_DIR_NAME}/{backup_name}"))
            {
                let _ = safe.write_atomic(&backup_rel, raw.as_bytes());
            }
            let msg = match serde_json::from_str::<DeletionLedger>(&raw) {
                Err(e) => e.to_string(),
                Ok(_) => "ledger JSON did not match either supported schema".to_string(),
            };
            return Err(LedgerLoadError::Parse(msg));
        };
        let now = now_ms();
        let clamped = ledger.clamp_future_stamps(now);
        if clamped > 0 {
            log::warn!(
                "ledger: clamped {clamped} far-future timestamp(s) to now while loading"
            );
        }
        Ok(ledger)
    }

    /// Clamp tombstone `deleted_at_ms` and live-action stamps beyond
    /// `now + MAX_FUTURE_SKEW_MS` to `now`. Returns the number clamped.
    pub fn clamp_future_stamps(&mut self, now: u64) -> usize {
        let limit = now.saturating_add(MAX_FUTURE_SKEW_MS);
        let mut clamped = 0usize;
        for t in self.entries.values_mut() {
            if t.deleted_at_ms > limit {
                t.deleted_at_ms = now;
                clamped += 1;
            }
        }
        for at in self.alive.values_mut() {
            if *at > limit {
                *at = now;
                clamped += 1;
            }
        }
        clamped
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
                || matches!(self.get(path), Some(t) if t.deleted_at_ms <= action_ms))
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
        if matches!(
            self.entries.get(path),
            Some(t) if !t.is_held() && t.deleted_at_ms <= action_ms
        ) {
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
        if let Some(existing) = self.entries.get(&path) {
            if existing.is_held() && origin != TombstoneOrigin::Held {
                log::debug!(
                    "ledger: keeping held tombstone for {:?}; ignoring non-held delete @{}",
                    path,
                    deleted_at_ms
                );
                return;
            }
            if existing.deleted_at_ms >= deleted_at_ms {
                return;
            }
        }
        let entry = Tombstone::new(
            path.clone(),
            deleted_at_ms,
            deleter_node,
            prev_hash,
            prev_mtime_ms,
        )
        .with_origin(origin);
        self.entries.insert(path, entry);
    }

    /// Returns true if a tombstone for `path` exists and is strictly newer
    /// than `mtime_ms` (i.e. the delete wins over that file version).
    pub fn has_newer_than(&self, path: &Path, mtime_ms: u64) -> bool {
        match self.get(path) {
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
                if t.is_held() {
                    continue;
                }
                if matches!(floor, Some(a) if t.deleted_at_ms <= a) {
                    continue;
                }
                return Some(t);
            }
        }
        None
    }

    /// [`Self::covering_tombstone`] including Held tombstones (admin/hold
    /// bookkeeping only).
    pub fn covering_tombstone_including_held(&self, path: &Path) -> Option<&Tombstone> {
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
            if let Some(existing) = self.entries.get(&path) {
                if existing.is_held() && !tomb.is_held() {
                    log::debug!(
                        "ledger: keeping held tombstone for {:?}; absorbing remote non-held delete @{}",
                        path,
                        tomb.deleted_at_ms
                    );
                    continue;
                }
                if existing.deleted_at_ms >= tomb.deleted_at_ms {
                    continue;
                }
            }
            self.entries.insert(path, tomb);
        }
    }

    /// Drop tombstones and live-action records older than `ttl_ms` relative
    /// to `now_ms`. Held tombstones are never pruned until resolved. Future
    /// stamps are evaluated with saturating subtraction (they age out once
    /// `now` passes `stamp + ttl_ms`; loaded far-future values are clamped).
    /// Returns the number of entries removed (tombstones + live records).
    pub fn prune(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, t| {
            t.is_held() || now_ms.saturating_sub(t.deleted_at_ms) <= ttl_ms
        });
        let before_alive = self.alive.len();
        self.alive
            .retain(|_, a| now_ms.saturating_sub(*a) <= ttl_ms);
        (before - self.entries.len()) + (before_alive - self.alive.len())
    }

    /// Drop tombstones older than the default 90-day TTL. Returns the
    /// number of entries removed.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        self.prune(now_ms, DELETION_LEDGER_TTL_MS)
    }

    /// Remove the active (non-Held) tombstone for `path` (e.g. on recreate /
    /// upload win). Held tombstones are preserved; use
    /// [`Self::remove_including_held`] for admin/hold release paths.
    pub fn remove(&mut self, path: &Path) -> Option<Tombstone> {
        if self.entries.get(path).is_some_and(|t| t.is_held()) {
            return None;
        }
        self.entries.remove(path)
    }

    /// Remove a tombstone including a Held one.
    pub fn remove_including_held(&mut self, path: &Path) -> Option<Tombstone> {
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

    /// Borrow the tombstone for `path`, if any (Held hidden).
    pub fn get(&self, path: &Path) -> Option<&Tombstone> {
        self.entries.get(path).filter(|t| !t.is_held())
    }

    /// Borrow the tombstone for `path` including a Held tombstone.
    pub fn get_including_held(&self, path: &Path) -> Option<&Tombstone> {
        self.entries.get(path)
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.get(path).is_some()
    }

    pub fn contains_including_held(&self, path: &Path) -> bool {
        self.entries.contains_key(path)
    }

    /// Number of active (non-Held) tombstones.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Number of tombstones including Held entries (admin/hold accounting).
    pub fn len_including_held(&self) -> usize {
        self.entries.len()
    }

    /// True when an exact Held tombstone exists for `path`.
    pub fn is_held(&self, path: &Path) -> bool {
        self.entries.get(path).is_some_and(|t| t.is_held())
    }

    /// Iterate active (non-Held) tombstones.
    pub fn iter(&self) -> impl Iterator<Item = (&PathBuf, &Tombstone)> {
        self.entries.iter().filter(|(_, t)| !t.is_held())
    }

    /// Iterate every tombstone including Held entries.
    pub fn iter_including_held(&self) -> impl Iterator<Item = (&PathBuf, &Tombstone)> {
        self.entries.iter()
    }

}

#[cfg(test)]
#[path = "../tests/unit/unit_test_ledger.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_ledger_properties.rs"]
mod property_tests;
