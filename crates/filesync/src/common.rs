use crate::ledger::TombstoneOrigin;
use crate::protocol::*;
use crate::sync_engine::{ChunkResult, ConflictInfo, FinishResult, ScanTripwireReport, SyncEngine};
use crate::transport::Connection;
use crate::watcher::FsEvent;

use bytehive_core::MessageBus;
use log::{error, info, warn};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

pub fn available_disk_space(path: &Path) -> io::Result<u64> {
    fs2::available_space(path)
}

pub fn check_disk_space(path: &Path, required_bytes: u64) -> io::Result<u64> {
    let available = available_disk_space(path)?;
    if available < required_bytes {
        Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!(
                "insufficient disk space: {} B available, {} B required",
                available, required_bytes
            ),
        ))
    } else {
        Ok(available)
    }
}

const MAX_BATCH_MS: u64 = 2_000;

/// Maximum tolerated peer-clock skew for incoming action/delete stamps, in
/// milliseconds (5 minutes). A peer-supplied `action_ms` / `deleted_at_ms`
/// beyond `now + skew` is clamped to local `now` (see
/// [`clamp_future_stamp`]) so a malicious far-future stamp (e.g.
/// `u64::MAX`) cannot beat every tombstone under last-writer-wins. The
/// allowance covers ordinary clock skew and NTP drift; legitimate stamps are
/// never in the future by more than this.
pub const MAX_FUTURE_SKEW_MS: u64 = 5 * 60 * 1000;

/// Clamp a peer-supplied wall-clock stamp to local `now` when it lies beyond
/// the skew allowance. Returns the stamp unchanged in the common case; logs
/// at `warn` when clamping. Call at every peer-stamp ingress point
/// (bundle `action_ms`, large-file `action_ms`, `deleted_at_ms`, rename
/// `action_ms`) before admission and before relaying, so neither the local
/// ledger nor other peers ever observe the fabricated stamp.
pub fn clamp_future_stamp(raw_ms: u64, peer: &str, what: &str, log_prefix: &str) -> u64 {
    let now = crate::ledger::now_ms();
    if raw_ms > now.saturating_add(MAX_FUTURE_SKEW_MS) {
        warn!(
            "{log_prefix}: {what} stamp {raw_ms} from {peer} exceeds now {now} + skew {MAX_FUTURE_SKEW_MS}ms — clamping to {now}"
        );
        now
    } else {
        raw_ms
    }
}

/// Clamp every ledger DTO's `deleted_at_ms` (tombstones and alive records)
/// with [`clamp_future_stamp`] before threshold/known comparisons or merge.
pub fn clamp_ledger_entries(
    entries: &mut [TombstoneDto],
    peer: &str,
    log_prefix: &str,
) -> usize {
    let mut clamped = 0usize;
    for e in entries.iter_mut() {
        let old = e.deleted_at_ms;
        let what = if e.alive { "ledger alive" } else { "ledger tombstone" };
        let new = clamp_future_stamp(old, peer, what, log_prefix);
        if new != old {
            e.deleted_at_ms = new;
            clamped += 1;
        }
    }
    clamped
}

/// [`clamp_future_stamp`] for optional stamps (`None` passes through).
pub fn clamp_future_stamp_opt(
    raw_ms: Option<u64>,
    peer: &str,
    what: &str,
    log_prefix: &str,
) -> Option<u64> {
    raw_ms.map(|ms| clamp_future_stamp(ms, peer, what, log_prefix))
}

/// Clamp every file's `action_ms` in a received bundle in place. Warns once
/// per bundle (not per file) when any stamp is clamped.
pub fn clamp_bundle(bundle: &mut FileBundle, peer: &str, log_prefix: &str) {
    let now = crate::ledger::now_ms();
    let limit = now.saturating_add(MAX_FUTURE_SKEW_MS);
    let mut clamped = 0usize;
    for fd in &mut bundle.files {
        if let Some(ms) = fd.action_ms {
            if ms > limit {
                fd.action_ms = Some(now);
                clamped += 1;
            }
        }
    }
    if clamped > 0 {
        warn!(
            "{log_prefix}: {clamped} bundle action_ms stamp(s) from {peer} exceeded now {now} + skew {MAX_FUTURE_SKEW_MS}ms — clamped to {now}"
        );
    }
}

pub struct PendingChanges {
    pub changes: HashSet<PathBuf>,
    pub ready: HashSet<PathBuf>,
    pub deletes: HashSet<PathBuf>,
    /// Record-time origin per pending delete (watcher vs rescan).
    pub delete_origins: std::collections::HashMap<PathBuf, TombstoneOrigin>,
    pub renames: Vec<(PathBuf, PathBuf)>,
    /// Live user actions `(path, action_ms)` seen since the last flush;
    /// recorded as live-action records before their relay is stamped.
    pub live: Vec<(PathBuf, u64)>,
    pub last_event: Instant,
    pub last_full_scan: Instant,
    /// Report from the most recent `periodic_rescan` scan, if any.
    pub last_scan_report: Option<ScanTripwireReport>,
    /// Watcher requested an immediate rescan (overflow/watch failure).
    rescan_required: bool,
    /// Last time a forced rescan ran (debounces repeated storms).
    last_forced_rescan: Option<Instant>,
}

impl PendingChanges {
    pub fn new() -> Self {
        Self {
            changes: HashSet::new(),
            ready: HashSet::new(),
            deletes: HashSet::new(),
            delete_origins: std::collections::HashMap::new(),
            renames: Vec::new(),
            live: Vec::new(),
            last_event: Instant::now(),
            last_full_scan: Instant::now(),
            last_scan_report: None,
            rescan_required: false,
            last_forced_rescan: None,
        }
    }

    pub fn collect_event(&mut self, engine: &SyncEngine, event: FsEvent) {
        match event {
            FsEvent::Changed(p) => {
                if !engine.is_suppressed(&p)
                    && !engine.is_excluded(&p)
                    && engine.can_write(&p)
                {
                    self.live.push((p.clone(), crate::ledger::now_ms()));
                    self.deletes.remove(&p);
                    self.delete_origins.remove(&p);
                    if !self.ready.contains(&p) {
                        self.changes.insert(p);
                    }
                    self.last_event = Instant::now();
                }
            }
            FsEvent::WriteComplete(p) => {
                if !engine.is_suppressed(&p) && !engine.is_excluded(&p) {
                    if engine.can_write(&p) {
                        self.live.push((p.clone(), crate::ledger::now_ms()));
                        self.deletes.remove(&p);
                        self.delete_origins.remove(&p);
                        self.changes.remove(&p);
                        self.ready.insert(p);
                        self.last_event = Instant::now();
                    }
                }
            }
            FsEvent::Deleted(p) => {
                if !engine.is_delete_suppressed(&p) && !engine.is_excluded(&p) {
                    // Tag at record time: live-watcher deletes are excluded
                    // from rescan tripwire counts.
                    engine.tag_live_delete(&p);
                    if !engine.can_write(&p) {
                        return;
                    }
                    self.changes.remove(&p);
                    self.ready.remove(&p);
                    self.deletes.insert(p.clone());
                    self.delete_origins
                        .insert(p, TombstoneOrigin::LiveWatcher);
                    self.last_event = Instant::now();
                }
            }
            FsEvent::RescanRequired => {
                self.rescan_required = true;
                self.last_event = Instant::now();
            }
            FsEvent::Renamed(from, to) => {
                if !engine.is_suppressed(&from)
                    && !engine.is_suppressed(&to)
                    && !engine.is_excluded(&from)
                    && !engine.is_excluded(&to)
                    && engine.can_write(&from)
                    && engine.can_write(&to)
                {
                    self.changes.remove(&from);
                    self.ready.remove(&from);
                    self.deletes.remove(&from);
                    self.delete_origins.remove(&from);
                    self.changes.remove(&to);
                    self.ready.remove(&to);
                    self.renames.push((from, to));
                    self.last_event = Instant::now();
                }
            }
        }
    }

    pub fn periodic_rescan(&mut self, engine: &SyncEngine, label: &str) {
        let flagged = self.rescan_required || engine.take_rescan_requested();
        if !flagged
            && self.last_full_scan.elapsed().as_secs() < engine.full_scan_interval_secs()
        {
            return;
        }
        if flagged
            && self
                .last_forced_rescan
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(250))
        {
            // Debounce storms from repeated overflow/watch failures.
            self.rescan_required = true;
            return;
        }
        if flagged {
            self.last_forced_rescan = Some(Instant::now());
        }
        self.rescan_required = false;
        // Drop pending work for paths that are now excluded so a stale
        // pre-toggle action cannot be flushed.
        self.changes.retain(|p| !engine.is_excluded(p));
        self.ready.retain(|p| !engine.is_excluded(p));
        self.deletes.retain(|p| !engine.is_excluded(p));
        self.delete_origins.retain(|p, _| !engine.is_excluded(p));
        self.renames
            .retain(|(from, to)| !engine.is_excluded(from) && !engine.is_excluded(to));
        self.live.retain(|(p, _)| !engine.is_excluded(p));
        info!("{label}: periodic full re-scan starting …");
        let old = engine.get_manifest();
        match engine.scan() {
            Ok(new) => {
                self.last_scan_report = engine.take_scan_report();
                let (changed, deleted) = crate::manifest::diff_manifests(&old, &new);
                let changed: Vec<PathBuf> = changed
                    .into_iter()
                    .filter(|p| !engine.is_excluded(p))
                    .collect();
                let deleted: Vec<PathBuf> = deleted
                    .into_iter()
                    .filter(|p| !engine.is_excluded(p))
                    .collect();
                if !changed.is_empty() {
                    info!(
                        "{label}: periodic scan found {} new/changed path(s)",
                        changed.len()
                    );
                    for p in changed {
                        self.deletes.remove(&p);
                        self.delete_origins.remove(&p);
                        self.changes.remove(&p);
                        if engine.can_write(&p) {
                            self.ready.insert(p);
                        }
                    }
                    self.last_event = Instant::now();
                }
                if !deleted.is_empty() {
                    info!(
                        "{label}: periodic scan found {} deleted path(s)",
                        deleted.len()
                    );
                    for p in deleted {
                        self.changes.remove(&p);
                        self.ready.remove(&p);
                        if engine.can_write(&p) {
                            self.deletes.insert(p.clone());
                            self.delete_origins
                                .insert(p, TombstoneOrigin::Rescan);
                        }
                    }
                    self.last_event = Instant::now();
                }
            }
            Err(e) => error!("{label}: periodic scan error: {e}"),
        }
        self.last_full_scan = Instant::now();
    }

    /// Take the scan report captured by the last `periodic_rescan`.
    pub fn take_scan_report(&mut self) -> Option<ScanTripwireReport> {
        self.last_scan_report.take()
    }

    /// Remove pending deletes whose path is in `held` (tripwire hold only
    /// deletes; everything else still flushes).
    pub fn drop_held_deletes(&mut self, held: &[PathBuf]) -> Vec<PathBuf> {
        let mut dropped = Vec::new();
        for p in self.deletes.clone() {
            if held.iter().any(|h| p == *h || p.starts_with(h)) {
                self.deletes.remove(&p);
                self.delete_origins.remove(&p);
                dropped.push(p);
            }
        }
        dropped.sort();
        dropped
    }

    pub fn should_flush(&self) -> bool {
        let elapsed = self.last_event.elapsed().as_millis() as u64;
        elapsed >= DEBOUNCE_MS || elapsed >= MAX_BATCH_MS
    }

    pub fn reset_timer(&mut self) {
        self.last_event = Instant::now();
    }

    pub fn take_renames(&mut self) -> Vec<(PathBuf, PathBuf)> {
        std::mem::take(&mut self.renames)
    }

    pub fn take_live(&mut self) -> Vec<(PathBuf, u64)> {
        std::mem::take(&mut self.live)
    }

    pub fn take_ready(&mut self) -> Vec<PathBuf> {
        self.ready.drain().collect()
    }

    pub fn take_stable_changes(&mut self, engine: &SyncEngine) -> Vec<PathBuf> {
        let paths: Vec<PathBuf> = self.changes.drain().collect();
        let mut stable = Vec::with_capacity(paths.len());
        for path in paths {
            if engine.is_excluded(&path) {
                continue;
            }
            if engine.is_file_stable(&path) {
                stable.push(path.clone());
                // Clear change history for this file since we're processing it
                engine.clear_change_history(&path);
            } else {
                self.changes.insert(path);
            }
        }
        stable
    }

    pub fn take_deletes(&mut self, root: &Path) -> (Vec<PathBuf>, usize) {
        let original_count = self.deletes.len();
        let mut paths: Vec<PathBuf> = self.deletes.drain().collect();
        expand_deleted_ancestors(root, &mut paths);
        (paths, original_count)
    }

    /// Drain pending deletes and record a local tombstone for each path
    /// BEFORE it is sent, so a later remote copy cannot resurrect it.
    /// Tombstones use a SINGLE wall-clock [`crate::ledger::now_ms`] stamp
    /// for the whole batch (returned for reuse as the `deleted_at_ms` on
    /// the wire — callers must NOT re-stamp with a second `now_ms()`).
    /// Fabricated ancestor extras from [`expand_deleted_ancestors`] are
    /// constrained: an extra parent is kept only when it is absent from
    /// the local manifest (still-listed parents are not deletes) and not
    /// currently rename-suppressed (rename in-flight race).
    /// (Next lane: switch client/server flush paths to this method.)
    pub fn take_deletes_with_engine(
        &mut self,
        engine: &SyncEngine,
    ) -> (Vec<PathBuf>, usize, u64) {
        // Exclusion and held deletes take precedence: a now-excluded or
        // tripwire-held delete must neither be sent nor record a tombstone.
        self.deletes
            .retain(|p| !engine.is_excluded(p) && !engine.is_path_held(p));
        self.delete_origins
            .retain(|p, _| !engine.is_excluded(p) && !engine.is_path_held(p));
        let (mut paths, original_count) = self.take_deletes(engine.root());
        if original_count < paths.len() {
            // Extras are appended by expand_deleted_ancestors; prune any
            // that are still live in the manifest or rename-suppressed.
            let manifest = engine.get_manifest();
            let mut kept: Vec<PathBuf> = paths.drain(..original_count).collect();
            // Extras are at most the appended ancestor paths.
            kept.reserve(paths.len());
            for extra in paths {
                if manifest.files.contains_key(&extra) {
                    continue;
                }
                if engine.is_suppressed(&extra) || engine.is_excluded(&extra) {
                    continue;
                }
                kept.push(extra);
            }
            paths = kept;
        }
        let now = crate::ledger::now_ms();
        if !paths.is_empty() {
            let node = engine.node_id().to_string();
            let manifest = engine.get_manifest();
            for p in &paths {
                let (prev_hash, prev_mtime_ms) = manifest
                    .files
                    .get(p)
                    .map(|m| (Some(crate::hex(&m.hash)), Some(m.modified_ms)))
                    .unwrap_or((None, None));
                let origin = self
                    .delete_origins
                    .get(p)
                    .copied()
                    .unwrap_or(TombstoneOrigin::Other);
                engine.record_delete_with_origin(
                    p.clone(),
                    now,
                    &node,
                    prev_hash,
                    prev_mtime_ms,
                    origin,
                );
            }
            for p in &paths {
                self.delete_origins.remove(p);
            }
        }
        (paths, original_count, now)
    }
}

pub fn expand_deleted_ancestors(root: &Path, paths: &mut Vec<PathBuf>) {
    use bytehive_core::safefs::{RelPath, SafeRoot};
    // Each path contributes at most its ancestor depth (typically < 8).
    let safe = SafeRoot::open(root).ok();
    let exists = |parent: &Path| -> bool {
        let Some(rp) = RelPath::new(parent).ok() else {
            return true; // treat unsafe parent as existing (never expand into it)
        };
        match &safe {
            Some(s) => matches!(
                s.kind(&rp),
                Ok(Some(bytehive_core::safefs::EntryKind::Dir))
                    | Ok(Some(bytehive_core::safefs::EntryKind::File))
            ),
            // Root unavailable: conservatively keep ancestors (don't invent deletes)
            None => true,
        }
    };
    let mut extra = HashSet::with_capacity(paths.len() * 4);
    for p in paths.iter() {
        let mut cur: &Path = p.as_ref();
        while let Some(parent) = cur.parent() {
            if parent.as_os_str().is_empty() {
                break;
            }
            if !extra.contains(parent) && !exists(parent) {
                extra.insert(parent.to_path_buf());
            }
            cur = parent;
        }
    }
    paths.extend(extra);
}

pub fn count_manifest(manifest: &Manifest) -> (usize, usize, u64) {
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut bytes: u64 = 0;
    for meta in manifest.files.values() {
        if meta.is_dir {
            dirs += 1;
        } else {
            files += 1;
            bytes += meta.size;
        }
    }
    (files, dirs, bytes)
}

pub fn publish_changed(bus: &Option<Arc<MessageBus>>, bundle: &FileBundle, node: &str) {
    if let Some(ref bus) = bus {
        for fd in &bundle.files {
            bus.publish(
                "filesync",
                "filesync.file_changed",
                serde_json::json!({ "path": fd.metadata.rel_path, "node": node }),
            );
        }
    }
}

pub struct BundleApplied {
    pub applied: usize,
    pub files_count: usize,
    pub dirs_count: usize,
    pub bytes: u64,
    pub conflicts: Vec<ConflictInfo>,
}

pub enum ChunkOutcome {
    Pending,
    Committed,
}

pub enum LargeFileEndOutcome {
    Committed,
    CommittedWithConflict(ConflictInfo),
    MissingChunks(Vec<u32>),
}

pub fn handle_recv_bundle(
    engine: &SyncEngine,
    bundle: &FileBundle,
    peer: &str,
    bus: &Option<Arc<MessageBus>>,
    log_prefix: &str,
) -> io::Result<BundleApplied> {
    // Ingress clamp (defensive: the server also clamps before relaying, so
    // peers never see the fabricated stamp; the client recv-loop relies on
    // this copy). Clone only when a stamp actually needs clamping.
    let now = crate::ledger::now_ms();
    let limit = now.saturating_add(MAX_FUTURE_SKEW_MS);
    let needs_clamp = bundle
        .files
        .iter()
        .any(|fd| fd.action_ms.is_some_and(|ms| ms > limit));
    let mut clamped;
    let effective = if needs_clamp {
        clamped = bundle.clone();
        clamp_bundle(&mut clamped, peer, log_prefix);
        &clamped
    } else {
        bundle
    };
    let apply_result = engine.apply_bundle(effective)?;

    let files_count = effective
        .files
        .iter()
        .filter(|f| !f.metadata.is_dir && !engine.is_excluded(&f.metadata.rel_path))
        .count();
    let dirs_count = effective
        .files
        .iter()
        .filter(|f| f.metadata.is_dir && !engine.is_excluded(&f.metadata.rel_path))
        .count();
    let bytes: u64 = effective
        .files
        .iter()
        .filter(|f| !engine.is_excluded(&f.metadata.rel_path))
        .map(|f| f.metadata.size)
        .sum();

    let applied = apply_result.written;

    info!("{log_prefix}: +{applied} file(s) from {peer}");
    publish_changed(bus, bundle, peer);

    for ci in &apply_result.conflicts {
        warn!(
            "{log_prefix}: conflict copy from {peer}: {:?} → {:?}",
            ci.original_path, ci.conflict_copy_path
        );
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.conflict_copy",
                serde_json::json!({
                    "original":      ci.original_path,
                    "conflict_copy": ci.conflict_copy_path,
                    "peer":          peer,
                    "node":          engine.node_id(),
                }),
            );
        }
    }

    if files_count > 0 {
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.incremental_stats",
                serde_json::json!({
                    "node":           engine.node_id(),
                    "peer":           peer,
                    "files_changed":  files_count,
                    "bytes_received": bytes,
                    "dirs_changed":   dirs_count,
                }),
            );
        }
    }

    Ok(BundleApplied {
        applied,
        files_count,
        dirs_count,
        bytes,
        conflicts: apply_result.conflicts,
    })
}

pub fn handle_recv_large_file_start(
    engine: &SyncEngine,
    metadata: FileMetadata,
    total_chunks: u32,
    action_ms: Option<u64>,
    base_hash: Option<[u8; 32]>,
    peer: &str,
    log_prefix: &str,
) -> io::Result<()> {
    if engine.is_excluded(&metadata.rel_path) {
        info!("{log_prefix}: skipping excluded large-file start {:?} from {peer}", metadata.rel_path);
        return Ok(());
    }
    let action_ms = clamp_future_stamp_opt(action_ms, peer, "large-file-start", log_prefix);
    engine
        .begin_large_file_with_action_and_base(metadata, total_chunks, action_ms, base_hash)
        .map_err(|e| {
            error!("{log_prefix}: large_file_start from {peer}: {e}");
            e
        })
}

pub fn handle_recv_large_file_chunk(
    engine: &SyncEngine,
    path: &PathBuf,
    chunk_index: u32,
    data: &[u8],
    peer: &str,
    log_prefix: &str,
) -> io::Result<ChunkOutcome> {
    if engine.is_excluded(path) {
        log::debug!("{log_prefix}: skipping excluded large-file chunk {path:?} from {peer}");
        return Ok(ChunkOutcome::Pending);
    }
    match engine.receive_large_file_chunk(path, chunk_index, data)? {
        ChunkResult::ReadyToCommit(hash) => {
            match engine.commit_large_file(path, hash).map_err(|e| {
                error!("{log_prefix}: large file commit after retransmit from {peer}: {e}");
                e
            })? {
                FinishResult::Committed => {}
                FinishResult::CommittedWithConflict(ci) => {
                    warn!(
                        "{log_prefix}: conflict copy during retransmit commit: {:?} → {:?}",
                        ci.original_path, ci.conflict_copy_path
                    );
                }
                FinishResult::MissingChunks(_) => {}
            }
            info!("{log_prefix}: large file committed {path:?} from {peer} (after retransmit)");
            Ok(ChunkOutcome::Committed)
        }
        ChunkResult::Pending => Ok(ChunkOutcome::Pending),
    }
}

pub fn handle_recv_large_file_end(
    engine: &SyncEngine,
    path: &PathBuf,
    final_hash: [u8; 32],
    peer: &str,
    bus: &Option<Arc<MessageBus>>,
    log_prefix: &str,
) -> io::Result<LargeFileEndOutcome> {
    if engine.is_excluded(path) {
        info!("{log_prefix}: skipping excluded large-file end {path:?} from {peer}");
        engine.abort_large_file(path);
        // Preserve the existing outcome enum (no wire failure): the path is
        // intentionally outside sync scope, so nothing is written or counted.
        return Ok(LargeFileEndOutcome::Committed);
    }
    match engine.finish_large_file(path, final_hash)? {
        FinishResult::Committed => {
            info!("{log_prefix}: large file committed {path:?} from {peer}");
            if let Some(ref bus) = bus {
                bus.publish(
                    "filesync",
                    "filesync.file_changed",
                    serde_json::json!({ "path": path, "node": peer }),
                );
                bus.publish(
                    "filesync",
                    "filesync.incremental_stats",
                    serde_json::json!({
                        "node":          engine.node_id(),
                        "peer":          peer,
                        "files_changed": 1,
                    }),
                );
            }
            Ok(LargeFileEndOutcome::Committed)
        }
        FinishResult::CommittedWithConflict(ci) => {
            info!(
                "{log_prefix}: large file committed {path:?} from {peer} \
                 (conflict copy: {:?})",
                ci.conflict_copy_path
            );
            if let Some(ref bus) = bus {
                bus.publish(
                    "filesync",
                    "filesync.conflict_copy",
                    serde_json::json!({
                        "original":      ci.original_path,
                        "conflict_copy": ci.conflict_copy_path,
                        "peer":          peer,
                        "node":          engine.node_id(),
                    }),
                );
                bus.publish(
                    "filesync",
                    "filesync.file_changed",
                    serde_json::json!({ "path": path, "node": peer }),
                );
                bus.publish(
                    "filesync",
                    "filesync.incremental_stats",
                    serde_json::json!({
                        "node":          engine.node_id(),
                        "peer":          peer,
                        "files_changed": 1,
                    }),
                );
            }
            Ok(LargeFileEndOutcome::CommittedWithConflict(ci))
        }
        FinishResult::MissingChunks(indices) => {
            warn!(
                "{log_prefix}: {path:?} from {peer} missing {} chunk(s), requesting retransmit",
                indices.len()
            );
            Ok(LargeFileEndOutcome::MissingChunks(indices))
        }
    }
}

/// Apply a remote delete, preserving the SENDER's timestamp/deleter for
/// last-writer-wins (never re-stamp locally).
pub fn handle_recv_delete_with_meta(
    engine: &SyncEngine,
    paths: &[PathBuf],
    deleted_at_ms: u64,
    deleter: &str,
    peer: &str,
    bus: &Option<Arc<MessageBus>>,
    log_prefix: &str,
    share_id: Option<&str>,
) -> io::Result<usize> {
    let deleted_at_ms = clamp_future_stamp(deleted_at_ms, peer, "delete", log_prefix);
    let paths: Vec<PathBuf> = paths
        .iter()
        .filter(|p| !engine.is_excluded(p))
        .cloned()
        .collect();
    if paths.is_empty() {
        return Ok(0);
    }
    let n = engine.apply_deletes(&paths, deleted_at_ms, deleter)?;
    info!("{log_prefix}: deleted {n} path(s) from {peer}");
    if let Some(ref bus) = bus {
        let mut payload = serde_json::json!({
            "paths": paths,
            "node": peer,
            "deleted_at_ms": deleted_at_ms,
            "deleter": deleter,
        });
        if let Some(sid) = share_id {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "share_id".to_string(),
                    serde_json::Value::String(sid.to_string()),
                );
            }
        }
        bus.publish(
            "filesync",
            "filesync.file_deleted",
            payload,
        );
        bus.publish(
            "filesync",
            "filesync.incremental_stats",
            serde_json::json!({
                "node":          engine.node_id(),
                "peer":          peer,
                "files_deleted": n,
            }),
        );
    }
    Ok(n)
}

/// Legacy 5-arg entry point kept so the current client/server recv loops
/// compile untouched in this lane. Stamps with local wall-clock time;
/// prefer [`handle_recv_delete_with_meta`] (next lane switches callers to
/// it so sender timestamps survive for LWW).
pub fn handle_recv_delete(
    engine: &SyncEngine,
    paths: &[PathBuf],
    peer: &str,
    bus: &Option<Arc<MessageBus>>,
    log_prefix: &str,
) -> io::Result<usize> {
    handle_recv_delete_with_meta(
        engine,
        paths,
        crate::ledger::now_ms(),
        peer,
        peer,
        bus,
        log_prefix,
        None,
    )
}

pub fn handle_recv_rename(
    engine: &SyncEngine,
    from: &PathBuf,
    to: &PathBuf,
    action_ms: u64,
    peer: &str,
    bus: &Option<Arc<MessageBus>>,
    log_prefix: &str,
    share_id: Option<&str>,
) -> io::Result<()> {
    if engine.is_excluded(from) || engine.is_excluded(to) {
        info!("{log_prefix}: skipping excluded rename {from:?} → {to:?} from {peer}");
        return Ok(());
    }
    let action_ms = clamp_future_stamp(action_ms, peer, "rename", log_prefix);
    engine.apply_rename_at(from, to, action_ms, peer)?;
    info!("{log_prefix}: renamed {from:?} → {to:?} from {peer}");
    if let Some(ref bus) = bus {
        let mut payload = serde_json::json!({
            "from": from,
            "to":   to,
            "node": peer,
        });
        if let Some(sid) = share_id {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "share_id".to_string(),
                    serde_json::Value::String(sid.to_string()),
                );
            }
        }
        bus.publish(
            "filesync",
            "filesync.file_renamed",
            payload,
        );
    }
    Ok(())
}

pub fn request_retransmit(conn: &Connection, path: &PathBuf, indices: Vec<u32>, log_prefix: &str) {
    if let Err(e) = conn.send(&Message::RequestChunks {
        path: path.clone(),
        chunk_indices: indices,
    }) {
        error!("{log_prefix}: send RequestChunks for {path:?}: {e}");
    }
}
