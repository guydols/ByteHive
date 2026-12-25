use crate::action_journal::ActionJournal;
use crate::bundler;
use crate::exclusions::Exclusions;
use crate::ledger::{now_ms, DeletionLedger, Tombstone, TombstoneOrigin, DELETION_LEDGER_TTL_MS};
use crate::manifest;
use crate::manifest_cache::ManifestCache;
use crate::policy::PathPolicy;
use crate::protocol::FILE_STABILITY_MS;
use crate::protocol::*;
use crate::transport::Connection;
use crate::watcher::FsEvent;
use bytehive_core::safefs::{read_marker, EntryKind, MarkerState, RelPath, SafeRoot, ShareMarker};
use bytehive_core::TrashManager;
use crossbeam_channel::bounded;
use log::warn;
use parking_lot::{Condvar, Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const PIPELINE_DEPTH: usize = 128;

/// Upper bound on an incoming large file (`metadata.size`), 1 TiB. Declared
/// sizes above this are rejected before any staging file is created.
pub const MAX_LARGE_FILE_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
/// File name of the persistent per-path synced/base hash map.
pub const SYNCED_HASHES_FILE_NAME: &str = "synced-hashes.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct SyncedHashesFile {
    #[serde(default)]
    hashes: HashMap<PathBuf, String>,
}

fn synced_hashes_rel() -> RelPath {
    RelPath::parse(&format!("{BH_DIR}/{SYNCED_HASHES_FILE_NAME}")).expect("static synced hashes path")
}

fn bh_dir_rel() -> RelPath {
    RelPath::parse(BH_DIR).expect("static bh dir")
}

fn manifest_cache_hashes(root: &Path) -> HashMap<PathBuf, [u8; 32]> {
    let cache = ManifestCache::load(root);
    cache
        .entries
        .into_iter()
        .filter_map(|(p, e)| crate::parse_hex_hash(&e.hash).map(|h| (p, h)))
        .collect()
}

/// Load the persistent synced/base hash map. If the file is missing (or
/// unreadable/corrupt), fall back to the manifest cache's hashes so the first
/// edit after an upgrade still has a base.
fn load_synced_hashes(root: &Path) -> HashMap<PathBuf, [u8; 32]> {
    let Ok(safe) = SafeRoot::open(root) else {
        return HashMap::new();
    };
    match safe.read_to_string(&synced_hashes_rel()) {
        Ok(raw) => match serde_json::from_str::<SyncedHashesFile>(&raw) {
            Ok(f) => f
                .hashes
                .into_iter()
                .filter_map(|(p, h)| crate::parse_hex_hash(&h).map(|b| (p, b)))
                .collect(),
            Err(e) => {
                warn!("synced-hashes: parse error ({e}); falling back to manifest cache hashes");
                manifest_cache_hashes(root)
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => manifest_cache_hashes(root),
        Err(e) => {
            warn!("synced-hashes: read error ({e}); falling back to manifest cache hashes");
            manifest_cache_hashes(root)
        }
    }
}

/// Global cap on concurrent full scans across all share engines (§3.4/§3.7).
const MAX_CONCURRENT_SCANS: usize = 2;
static SCAN_ACTIVE: Mutex<usize> = Mutex::new(0);
static SCAN_COND: Condvar = Condvar::new();

struct ScanPermit;

fn acquire_scan_permit() -> ScanPermit {
    let mut active = SCAN_ACTIVE.lock();
    while *active >= MAX_CONCURRENT_SCANS {
        SCAN_COND.wait(&mut active);
    }
    *active += 1;
    ScanPermit
}

impl Drop for ScanPermit {
    fn drop(&mut self) {
        let mut active = SCAN_ACTIVE.lock();
        *active = active.saturating_sub(1);
        SCAN_COND.notify_one();
    }
}

#[derive(Debug, Clone)]
struct FileChangeHistory {
    last_change_time: Instant,
    change_count: u32,
    last_sequence_number: u64,
}

impl FileChangeHistory {
    fn new(sequence_number: u64) -> Self {
        Self {
            last_change_time: Instant::now(),
            change_count: 1,
            last_sequence_number: sequence_number,
        }
    }

    fn record_change(&mut self, sequence_number: u64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_change_time).as_millis() as u64;

        self.last_change_time = now;
        self.change_count += 1;
        self.last_sequence_number = sequence_number;

        elapsed < FILE_CHANGE_COALESCE_MS
    }

    fn should_coalesce(&self) -> bool {
        self.change_count > 1
    }
}

pub fn safe_relative(p: &Path) -> bool {
    p.components().all(|c| matches!(c, Component::Normal(_)))
}

pub enum ChunkResult {
    Pending,

    ReadyToCommit([u8; 32]),
}

#[derive(Debug)]
pub enum FinishResult {
    Committed,
    CommittedWithConflict(ConflictInfo),
    MissingChunks(Vec<u32>),
}

#[derive(Debug, Clone)]
pub struct ConflictInfo {
    pub original_path: PathBuf,
    pub conflict_copy_path: PathBuf,
}

#[derive(Debug, Default)]
pub struct ApplyResult {
    pub written: usize,
    pub conflicts: Vec<ConflictInfo>,
}

struct LargeFileAssembly {
    tmp_path: RelPath,
    total_chunks: u32,

    received: HashSet<u32>,
    expected_hash: [u8; 32],
    dst: RelPath,
    file_size: u64,
    modified_ms: u64,
    action_ms: Option<u64>,
    base_hash: Option<[u8; 32]>,

    final_hash_pending: Option<[u8; 32]>,
}

#[derive(Debug, Default, Clone)]
pub struct SyncEngineConfig {
    pub trash_expiry_days: Option<u64>,
    pub full_scan_interval_secs: Option<u64>,
}

/// Result of comparing the pre-scan manifest with a finished scan, used by
/// the tripwire (callers `take_scan_report()` after a scan).
#[derive(Debug, Clone, Default)]
pub struct ScanTripwireReport {
    /// Number of entries in the pre-scan manifest (threshold denominator).
    pub pre_manifest_entries: u64,
    /// Paths removed by the scan, excluding paths already tagged by the live
    /// watcher at record time.
    pub deleted_paths: Vec<PathBuf>,
    /// Pre-scan metadata for the removed paths (used to avoid resurrecting
    /// held deletes on the wire).
    pub removed_entries: Vec<(PathBuf, FileMetadata)>,
}

pub struct SyncEngine {
    root: PathBuf,
    node_id: String,
    manifest: RwLock<Manifest>,
    ledger: RwLock<DeletionLedger>,
    suppressed: Arc<RwLock<HashSet<PathBuf>>>,
    suppressed_deletes: Arc<RwLock<HashSet<PathBuf>>>,
    in_progress: RwLock<HashMap<PathBuf, LargeFileAssembly>>,
    exclusions: RwLock<Arc<Exclusions>>,
    trash_manager: Arc<TrashManager>,
    full_scan_interval_secs: u64,
    change_sequences: RwLock<HashMap<PathBuf, FileChangeHistory>>,
    last_sequence_number: RwLock<u64>,
    journal: Arc<ActionJournal>,
    ledger_dirty: AtomicBool,
    live_capture: Mutex<bool>,
    expected_share_id: RwLock<Option<String>>,
    scan_incomplete: AtomicBool,
    policy: RwLock<PathPolicy>,
    live_delete_tags: RwLock<HashSet<PathBuf>>,
    scan_report: Mutex<Option<ScanTripwireReport>>,
    synced_hashes: RwLock<HashMap<PathBuf, [u8; 32]>>,
    /// Serializes baseline-map snapshot + `synced-hashes.json` writes in
    /// mutation order so concurrent updates cannot persist a stale snapshot.
    synced_persist_lock: Mutex<()>,
    rescan_requested: AtomicBool,
    /// Non-None when the persisted deletion ledger could not be loaded
    /// (unreadable/corrupt). While set, sync is suspended and regular ledger
    /// mutations/flushes are no-ops.
    ledger_error: RwLock<Option<String>>,
}

/// Validate a share-relative path for engine use: normal components only,
/// no `.bh_filesync` metadata access.
fn engine_rel(p: &Path) -> Option<RelPath> {
    let rp = RelPath::new(p).ok()?;
    if rp.as_path().components().any(
        |c| matches!(c, Component::Normal(part) if part == ".bh_filesync"),
    ) {
        return None;
    }
    Some(rp)
}

fn offline_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("share offline: {}", msg.into()),
    )
}

fn mtime_from_ms(ms: u64) -> (i64, u32) {
    (
        (ms / 1000) as i64,
        ((ms % 1000) * 1_000_000) as u32,
    )
}

/// True when the leaf or any ancestor component is a symlink (never followed).
/// Fast path: one kind() check for ordinary paths; only failures (e.g. a
/// symlinked ancestor makes strict open fail) walk the prefix components.
fn is_symlink_path(safe: &SafeRoot, rel: &RelPath) -> io::Result<bool> {
    match safe.kind(rel) {
        Ok(Some(EntryKind::Symlink)) => return Ok(true),
        Ok(_) => return Ok(false),
        Err(e) => {
            let mut prefix = PathBuf::new();
            for comp in rel.as_path().components() {
                let Component::Normal(part) = comp else {
                    continue;
                };
                prefix.push(part);
                let Ok(prefix_rp) = RelPath::new(&prefix) else {
                    return Err(e);
                };
                match safe.kind(&prefix_rp) {
                    Ok(Some(EntryKind::Symlink)) => return Ok(true),
                    Ok(_) => {}
                    Err(_) => return Err(e),
                }
            }
            Err(e)
        }
    }
}

fn map_create_err(e: io::Error, what: &str) -> io::Error {
    match e.kind() {
        io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory => {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{what}: symlink/non-directory in path: {e}"),
            )
        }
        _ => e,
    }
}

fn hash_safe_reader(mut file: std::fs::File) -> io::Result<[u8; 32]> {
    use std::io::Read;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn conflict_copy_name(rel_path: &Path, node_id: &str, unix_secs: u64) -> PathBuf {
    let stem = rel_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = rel_path.extension().and_then(|s| s.to_str());
    let conflict_filename = match ext {
        Some(e) => format!("{stem} (conflict {unix_secs} {node_id}).{e}"),
        None => format!("{stem} (conflict {unix_secs} {node_id})"),
    };
    match rel_path.parent().filter(|p| *p != Path::new("")) {
        Some(parent) => parent.join(conflict_filename),
        None => PathBuf::from(conflict_filename),
    }
}

fn hash_file_safe(root: &SafeRoot, rel: &RelPath) -> Option<[u8; 32]> {
    crate::manifest::hash_file_safe(root, rel)
        .ok()
        .map(|(_, hash)| hash)
}

/// Local staging file for an in-flight large-file transfer of `rel`.
///
/// Flat layout: `<root>/.bh_filesync/transfers/<blake3(rel)>.part`.
///
/// * Unique per relative path. The name is derived from the *whole* path
///   (components joined with `/`), never from `with_extension`, so
///   `pack-X.pack`, `pack-X.idx`, `pack-X.rev`, `pack-X.bitmap`, `x` and
///   `x.tmp` all get distinct staging files, and so do same-named files in
///   different directories.
/// * Local state only: the staging name never crosses the wire. Chunks and
///   Start/End messages are keyed by the relative path.
/// * Flat, so no staging directory is ever created or removed per transfer
///   (see [`SyncEngine::commit_large_file`] for why that matters).
pub fn staging_path(root: &Path, rel: &Path) -> PathBuf {
    let mut hasher = blake3::Hasher::new();
    for c in rel.components() {
        if let Component::Normal(s) = c {
            hasher.update(s.as_encoded_bytes());
            hasher.update(b"/");
        }
    }
    let digest = hasher.finalize();
    let mut p = root.to_path_buf();
    for comp in Path::new(crate::protocol::TMP_DIR).components() {
        if let Component::Normal(s) = comp {
            p.push(s);
        }
    }
    p.push(format!("{}.part", digest.to_hex()));
    p
}

fn staging_rel(rel: &RelPath) -> Option<RelPath> {
    let mut hasher = blake3::Hasher::new();
    for c in rel.as_path().components() {
        if let Component::Normal(s) = c {
            hasher.update(s.as_encoded_bytes());
            hasher.update(b"/");
        }
    }
    let digest = hasher.finalize();
    RelPath::parse(&format!(
        "{}/{}.part",
        crate::protocol::TMP_DIR,
        digest.to_hex()
    ))
    .ok()
}

/// Decide whether an incoming write is a conflict copy candidate.
///
/// * same content as the manifest: clean no-op;
/// * stale base (`base != manifest && base != incoming`): concurrent edit
///   -> conflict immediately;
/// * `base == manifest`, `base == incoming` or `None`: run the on-disk
///   divergence check, so an unsynced local edit still triggers a conflict.
fn conflict_needed(
    manifest_hash: [u8; 32],
    incoming_hash: [u8; 32],
    base_hash: Option<[u8; 32]>,
    on_disk_hash: Option<[u8; 32]>,
) -> bool {
    if incoming_hash == manifest_hash {
        return false;
    }
    if let Some(base) = base_hash {
        if base != manifest_hash && base != incoming_hash {
            return true;
        }
    }
    match on_disk_hash {
        Some(disk) => disk != manifest_hash && disk != incoming_hash,
        None => false,
    }
}

impl SyncEngine {
    pub fn new(root: PathBuf, node_id: String, exclusions: Arc<Exclusions>) -> Self {
        Self::new_configured(root, node_id, exclusions, SyncEngineConfig::default())
    }

    pub fn new_configured(
        root: PathBuf,
        node_id: String,
        exclusions: Arc<Exclusions>,
        config: SyncEngineConfig,
    ) -> Self {
        log::debug!(
            "SyncEngine: {} active exclusion rule(s)",
            exclusions.rule_count()
        );
        let full_scan_interval_secs = config
            .full_scan_interval_secs
            .filter(|&v| v > 0)
            .unwrap_or(FULL_SCAN_INTERVAL_SECS);
        log::info!(
            "SyncEngine: full_scan_interval_secs = {}s ({})",
            full_scan_interval_secs,
            if config
                .full_scan_interval_secs
                .map(|v| v > 0)
                .unwrap_or(false)
            {
                "from config"
            } else {
                "default"
            }
        );
        let trash_manager = TrashManager::new(root.clone(), config.trash_expiry_days);
        let (ledger, ledger_error) = match DeletionLedger::load(&root) {
            Ok(l) => (l, None),
            Err(e) => {
                let msg = e.to_string();
                log::error!(
                    "filesync: deletion ledger load failed for {:?}: {msg} — sync suspended until the ledger is repaired",
                    root
                );
                (DeletionLedger::new(), Some(msg))
            }
        };
        let journal = Arc::new(ActionJournal::open(&root));
        let synced_hashes = load_synced_hashes(&root);
        let engine = Self {
            manifest: RwLock::new(Manifest {
                files: HashMap::new(),
                node_id: node_id.clone(),
            }),
            ledger: RwLock::new(ledger),
            root,
            node_id,
            suppressed: Arc::new(RwLock::new(HashSet::new())),
            suppressed_deletes: Arc::new(RwLock::new(HashSet::new())),
            in_progress: RwLock::new(HashMap::new()),
            exclusions: RwLock::new(exclusions),
            trash_manager,
            full_scan_interval_secs,
            change_sequences: RwLock::new(HashMap::new()),
            last_sequence_number: RwLock::new(0),
            journal,
            ledger_dirty: AtomicBool::new(false),
            live_capture: Mutex::new(false),
            expected_share_id: RwLock::new(None),
            scan_incomplete: AtomicBool::new(false),
            policy: RwLock::new(PathPolicy::default()),
            live_delete_tags: RwLock::new(HashSet::new()),
            scan_report: Mutex::new(None),
            synced_hashes: RwLock::new(synced_hashes),
            synced_persist_lock: Mutex::new(()),
            rescan_requested: AtomicBool::new(false),
            ledger_error: RwLock::new(ledger_error),
        };
        // Fresh engine => no live in-progress transfers. Any `.part` staging
        // file left in `transfers/` is debris from a previous process that
        // crashed (or was killed) before commit/abort; reclaim it so stale
        // staging data never accumulates. Active transfers in this live
        // engine are protected by `cleanup_stale_staging`.
        let reclaimed = engine.cleanup_stale_staging();
        if reclaimed > 0 {
            log::info!("filesync: reclaimed {reclaimed} stale large-file staging file(s) on startup");
        }
        engine
    }

    /// Remove `.part` staging files under `<root>/.bh_filesync/transfers`
    /// that are not owned by an active in-progress assembly of this engine.
    /// Returns the number removed.
    fn cleanup_stale_staging(&self) -> usize {
        let Ok(safe) = SafeRoot::open(&self.root) else {
            return 0;
        };
        let Ok(transfers_rel) = RelPath::parse(crate::protocol::TMP_DIR) else {
            return 0;
        };
        let entries = match safe.read_dir(&transfers_rel) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return 0,
            Err(e) => {
                warn!("filesync: cannot read transfers dir for stale cleanup: {e}");
                return 0;
            }
        };
        let active: HashSet<PathBuf> = self
            .in_progress
            .read()
            .values()
            .map(|a| a.tmp_path.as_path().to_path_buf())
            .collect();
        let mut removed = 0usize;
        for entry in entries {
            if entry.kind != EntryKind::File {
                continue;
            }
            let name = entry.name.to_string_lossy();
            if !name.ends_with(".part") {
                continue;
            }
            let Ok(rel) = RelPath::parse(&format!("{}/{}", crate::protocol::TMP_DIR, name)) else {
                continue;
            };
            if active.contains(rel.as_path()) {
                continue;
            }
            match safe.remove_file(&rel) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => warn!("filesync: failed to remove stale staging {:?}: {e}", rel),
            }
        }
        removed
    }

    /// Configure the share id this engine expects in `<root>/.bh_filesync/share-id`.
    /// When set, a missing/binding/mismatched marker makes scans fail offline.
    pub fn set_expected_share_id(&self, share_id: impl Into<String>) {
        *self.expected_share_id.write() = Some(share_id.into());
    }

    /// Install the per-share path policy (from `ShareBound`/`AccessChanged`).
    pub fn set_policy(&self, policy: PathPolicy) {
        *self.policy.write() = policy;
    }

    pub fn policy(&self) -> PathPolicy {
        self.policy.read().clone()
    }

    pub fn can_write(&self, path: &Path) -> bool {
        self.policy.read().can_write(path)
    }

    /// Tag a path as deleted by the live watcher at record time (excluded
    /// from rescan tripwire counts).
    pub fn tag_live_delete(&self, path: &Path) {
        self.live_delete_tags.write().insert(path.to_path_buf());
    }

    pub fn live_delete_tags(&self) -> HashSet<PathBuf> {
        self.live_delete_tags.read().clone()
    }

    /// Clear live-watcher delete tags (manual admin rescan asks for a fresh
    /// full picture rather than excluding watcher-observed deletes).
    pub fn clear_live_delete_tags(&self) {
        self.live_delete_tags.write().clear();
    }

    /// Take the report produced by the most recent scan, if any.
    pub fn take_scan_report(&self) -> Option<ScanTripwireReport> {
        self.scan_report.lock().take()
    }

    /// True when the last scan saw unreadable subdirectories (carried over).
    pub fn scan_incomplete(&self) -> bool {
        self.scan_incomplete.load(Ordering::Relaxed)
    }

    /// Current ledger load/suspension error, if the persisted deletion
    /// ledger could not be loaded. Sync stays suspended until a scan retry (or
    /// explicit [`SyncEngine::retry_ledger_load`]) succeeds.
    pub fn ledger_error(&self) -> Option<String> {
        self.ledger_error.read().clone()
    }

    /// True when the engine is suspended because the ledger is unreadable or
    /// corrupt.
    pub fn ledger_suspended(&self) -> bool {
        self.ledger_error.read().is_some()
    }

    fn suspended_io_error(&self) -> Option<io::Error> {
        self.ledger_error.read().as_ref().map(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sync_suspended: ledger unreadable or corrupt: {err}"),
            )
        })
    }

    /// Retry loading a previously unreadable/corrupt ledger once. On success
    /// replaces the in-memory ledger and clears the suspension error; on
    /// failure keeps the suspension and returns an error mentioning
    /// `sync_suspended`.
    pub fn retry_ledger_load(&self) -> io::Result<()> {
        if self.ledger_error.read().is_none() {
            return Ok(());
        }
        match DeletionLedger::load(&self.root) {
            Ok(loaded) => {
                *self.ledger.write() = loaded;
                *self.ledger_error.write() = None;
                self.ledger_dirty.store(false, Ordering::SeqCst);
                log::info!("ledger: recovered from load failure for {:?}", self.root);
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                let changed = {
                    let mut err = self.ledger_error.write();
                    if err.as_deref() != Some(msg.as_str()) {
                        *err = Some(msg.clone());
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    log::warn!("ledger: load retry failed for {:?}: {msg}", self.root);
                }
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("sync_suspended: ledger unreadable or corrupt: {msg}"),
                ))
            }
        }
    }

    /// Request an immediate rescan (watcher overflow or watch failure).
    pub fn request_rescan(&self) {
        self.rescan_requested.store(true, Ordering::SeqCst);
    }

    /// Take (clear) a pending rescan request.
    pub fn take_rescan_requested(&self) -> bool {
        self.rescan_requested.swap(false, Ordering::SeqCst)
    }

    /// Strict marker check: missing, `binding`, corrupt or mismatched (when an
    /// expected share id is configured) all return an offline error. The
    /// engine never creates the marker.
    pub fn check_marker(&self) -> io::Result<ShareMarker> {
        let marker = read_marker(&self.root)
            .map_err(|e| offline_err(format!("share marker unreadable: {e}")))?
            .ok_or_else(|| offline_err("share marker missing"))?;
        if marker.state != MarkerState::Bound {
            return Err(offline_err("share marker is binding"));
        }
        if let Some(expected) = self.expected_share_id.read().clone() {
            if marker.share_id != expected {
                return Err(offline_err("share marker id mismatch"));
            }
        }
        Ok(marker)
    }

    /// Scan-time marker policy: an existing marker must be `bound` and match
    /// the configured share id; a missing marker is offline only when an
    /// expected share id is configured (legacy single-root engines keep
    /// scanning; 4a configures the id).
    fn verify_marker_for_scan(&self) -> io::Result<()> {
        let expected = self.expected_share_id.read().clone();
        match read_marker(&self.root) {
            Ok(Some(marker)) => {
                if marker.state != MarkerState::Bound {
                    return Err(offline_err("share marker is binding"));
                }
                if let Some(expected) = expected {
                    if marker.share_id != expected {
                        return Err(offline_err("share marker id mismatch"));
                    }
                }
                Ok(())
            }
            Ok(None) => {
                if expected.is_some() {
                    Err(offline_err("share marker missing"))
                } else {
                    log::debug!(
                        "filesync: scan without share marker (no expected share_id configured)"
                    );
                    Ok(())
                }
            }
            Err(e) => Err(offline_err(format!("share marker unreadable: {e}"))),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    fn exclusions_snapshot(&self) -> Arc<Exclusions> {
        self.exclusions.read().clone()
    }

    /// Replace the active exclusion rules. Takes effect immediately for all
    /// subsequent scans, watcher capture, inbound applies and outbound sends.
    pub fn set_exclusions(&self, exclusions: Arc<Exclusions>) {
        log::debug!(
            "SyncEngine: exclusions updated — {} active rule(s)",
            exclusions.rule_count()
        );
        *self.exclusions.write() = exclusions;
    }

    pub fn is_excluded(&self, rel: &Path) -> bool {
        self.exclusions.read().is_excluded(rel)
    }

    pub fn is_suppressed(&self, p: &Path) -> bool {
        self.suppressed.read().contains(p)
    }

    pub fn is_delete_suppressed(&self, p: &Path) -> bool {
        self.suppressed_deletes.read().contains(p)
    }

    pub fn is_file_stable(&self, rel: &Path) -> bool {
        let Some(rp) = engine_rel(rel) else {
            return false;
        };
        let Ok(safe) = SafeRoot::open(&self.root) else {
            return false;
        };
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            _ => return false,
        };

        if meta.is_dir() {
            return true;
        }
        if !meta.is_file() {
            return false;
        }

        let modified_ms = meta.modified_ms;
        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let age_ms = now_ms.saturating_sub(modified_ms);

        if age_ms >= FILE_STABILITY_MS {
            return true;
        }
        self.has_recent_rapid_changes(rel, modified_ms)
    }

    /// Root-relative existence check (regular file or directory, never a symlink).
    pub fn path_exists(&self, rel: &Path) -> bool {
        let Some(rp) = engine_rel(rel) else {
            return false;
        };
        let Ok(safe) = SafeRoot::open(&self.root) else {
            return false;
        };
        matches!(
            safe.kind(&rp),
            Ok(Some(EntryKind::File)) | Ok(Some(EntryKind::Dir))
        )
    }

    /// File size for a root-relative regular file (None for missing/symlink/dir).
    pub fn file_size(&self, rel: &Path) -> Option<u64> {
        let rp = engine_rel(rel)?;
        let safe = SafeRoot::open(&self.root).ok()?;
        let meta = safe.metadata(&rp).ok()??;
        if meta.is_file() {
            Some(meta.size)
        } else {
            None
        }
    }

    pub fn full_scan_interval_secs(&self) -> u64 {
        self.full_scan_interval_secs
    }

    pub fn has_recent_rapid_changes(&self, rel: &Path, _current_modified_ms: u64) -> bool {
        let history = self.change_sequences.read();
        if let Some(file_history) = history.get(rel) {
            file_history.should_coalesce()
        } else {
            false
        }
    }

    pub fn record_file_change(&self, rel: &Path) -> u64 {
        let mut seq_lock = self.last_sequence_number.write();
        *seq_lock += 1;
        let sequence_number = *seq_lock;

        let mut histories = self.change_sequences.write();
        let entry = histories
            .entry(rel.to_path_buf())
            .or_insert_with(|| FileChangeHistory::new(sequence_number));

        entry.record_change(sequence_number);
        sequence_number
    }

    pub fn get_current_sequence_number(&self) -> u64 {
        *self.last_sequence_number.read()
    }

    pub fn clear_change_history(&self, rel: &Path) {
        let mut histories = self.change_sequences.write();
        histories.remove(rel);
    }

    pub fn clone_with_fresh_state(&self) -> Self {
        Self {
            root: self.root.clone(),
            node_id: self.node_id.clone(),
            manifest: RwLock::new(self.manifest.read().clone()),
            ledger: RwLock::new(self.ledger.read().clone()),
            suppressed: self.suppressed.clone(),
            suppressed_deletes: self.suppressed_deletes.clone(),
            in_progress: RwLock::new(HashMap::new()),
            exclusions: RwLock::new(self.exclusions_snapshot()),
            trash_manager: self.trash_manager.clone(),
            full_scan_interval_secs: self.full_scan_interval_secs,
            change_sequences: RwLock::new(HashMap::new()),
            last_sequence_number: RwLock::new(0),
            journal: self.journal.clone(),
            ledger_dirty: AtomicBool::new(false),
            live_capture: Mutex::new(false),
            expected_share_id: RwLock::new(self.expected_share_id.read().clone()),
            scan_incomplete: AtomicBool::new(self.scan_incomplete.load(Ordering::Relaxed)),
            policy: RwLock::new(self.policy.read().clone()),
            live_delete_tags: RwLock::new(self.live_delete_tags.read().clone()),
            scan_report: Mutex::new(None),
            synced_hashes: RwLock::new(self.synced_hashes.read().clone()),
            synced_persist_lock: Mutex::new(()),
            rescan_requested: AtomicBool::new(self.rescan_requested.load(Ordering::Relaxed)),
            ledger_error: RwLock::new(self.ledger_error.read().clone()),
        }
    }

    pub fn trash_manager(&self) -> &Arc<TrashManager> {
        &self.trash_manager
    }

    pub fn list_trash(&self) -> Vec<bytehive_core::TrashEntry> {
        self.trash_manager.list_trash()
    }

    pub fn restore_trash_entry(&self, id: &str) -> Result<(), String> {
        self.restore_trash_entry_with_dest(id, None)
            .map(|_| ())
    }

    /// Restore a trash entry, optionally to a different root-relative
    /// destination. Refuses with an `already exists` error (callers map to
    /// 409) when the destination exists. On success clears the tombstones
    /// covering the entry's *original* prefix (exact + children) and
    /// returns the final destination path.
    pub fn restore_trash_entry_with_dest(
        &self,
        id: &str,
        dest: Option<&Path>,
    ) -> Result<PathBuf, String> {
        // Capture the original path first so a successful restore can lift
        // the tombstones covering that prefix (otherwise the next send
        // would veto the restored file as a resurrection).
        let original: Option<PathBuf> = self
            .trash_manager
            .list_trash()
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.original_path.clone());
        let dest_rel = self
            .trash_manager
            .restore_entry_with_dest(id, dest)
            .map_err(|e| e.to_string())?;
        if let Some(prefix) = original {
            self.clear_ledger_prefix(&prefix);
        }
        Ok(dest_rel)
    }

    /// Remove ledger tombstones covered by `prefix` (exact + component-wise
    /// children) and persist. Shared by restore and all purge paths.
    fn clear_ledger_prefix(&self, prefix: &Path) {
        // Drop stale manifest-cache entries under the prefix too: once the
        // covering tombstone is lifted, a leftover cache entry would seed the
        // restart rescan baseline and report the missing path as a fresh
        // deletion.
        self.invalidate_manifest_cache_prefixes(&[prefix.to_path_buf()]);
        let to_clear: Vec<PathBuf> = self
            .ledger
            .read()
            .iter()
            .filter(|(k, _)| *k == &prefix || k.strip_prefix(prefix).is_ok())
            .map(|(k, _)| k.clone())
            .collect();
        self.clear_tombstones(&to_clear);
    }

    /// Remove manifest-cache entries at/under each prefix and persist once if
    /// anything changed. Load failures yield an empty cache (ignored); save
    /// failures are logged so callers are not disrupted.
    fn invalidate_manifest_cache_prefixes(&self, prefixes: &[PathBuf]) {
        if prefixes.is_empty() {
            return;
        }
        let mut cache = ManifestCache::load(&self.root);
        let mut removed = 0usize;
        for prefix in prefixes {
            removed += cache.remove_under(prefix);
        }
        if removed > 0 {
            if let Err(e) = cache.save_atomic(&self.root) {
                warn!("filesync: manifest cache invalidation save failed: {e}");
            }
        }
    }

    pub fn purge_trash_entry(&self, id: &str) -> Result<(), String> {
        let prefix: Option<PathBuf> = self
            .trash_manager
            .list_trash()
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.original_path.clone());
        let result = self.trash_manager.purge_entry(id);
        if result.is_ok() {
            if let Some(p) = prefix {
                self.clear_ledger_prefix(&p);
            }
        }
        result
    }

    pub fn purge_expired_trash(&self) -> usize {
        // Snapshot the prefixes that are about to expire so only their
        // tombstones are lifted (not live entries' tombstones).
        let prefixes: Vec<PathBuf> = {
            let entries = self.trash_manager.list_trash();
            // Mirror TrashManager::purge_expired cutoff without duplicating
            // removal: collect candidates by the same rule.
            entries
                .into_iter()
                .filter(|e| {
                    // TrashManager returns 0 unless expiry is Some(>0); when
                    // disabled there is nothing to clear either.
                    match self.trash_manager.expiry_days {
                        Some(d) if d > 0 => {
                            let now = crate::ledger::now_ms();
                            let cutoff = now.saturating_sub(d * 24 * 3600 * 1000);
                            e.deleted_at_ms < cutoff
                        }
                        _ => false,
                    }
                })
                .map(|e| e.original_path)
                .collect()
        };
        let count = self.trash_manager.purge_expired();
        if count > 0 {
            for p in &prefixes {
                self.clear_ledger_prefix(p);
            }
        }
        count
    }

    pub fn empty_trash(&self) -> usize {
        let prefixes: Vec<PathBuf> = self
            .trash_manager
            .list_trash()
            .into_iter()
            .map(|e| e.original_path)
            .collect();
        let count = self.trash_manager.empty();
        if count > 0 {
            for p in &prefixes {
                self.clear_ledger_prefix(p);
            }
        }
        count
    }

    pub fn scan(&self) -> std::io::Result<Manifest> {
        self.scan_with_dirty(&HashSet::new())
    }

    /// Full scan with a dirty-path set that bypasses the manifest hash cache
    /// (e.g. watcher-pending paths). Drains nothing; defaults to empty via
    /// [`SyncEngine::scan`].
    pub fn scan_with_dirty(&self, dirty: &HashSet<PathBuf>) -> std::io::Result<Manifest> {
        self.scan_with_dirty_opts(dirty, false)
    }

    /// Manual/admin full scan that ignores live-watcher delete tags, so every
    /// missing manifest entry counts toward the rescan tripwire report.
    pub fn scan_ignoring_live_delete_tags(&self) -> std::io::Result<Manifest> {
        self.scan_with_dirty_opts(&HashSet::new(), true)
    }

    fn scan_with_dirty_opts(
        &self,
        dirty: &HashSet<PathBuf>,
        ignore_live_delete_tags: bool,
    ) -> std::io::Result<Manifest> {
        let _scan_permit = acquire_scan_permit();
        let total = std::time::Instant::now();
        // Offline guard: marker must be valid (binding/mismatch/corrupt, and
        // missing when a share id is expected => Offline, keep manifest).
        self.verify_marker_for_scan()?;
        let old_manifest = self.manifest.read().clone();
        // Offline guard: if the share root disappeared, was unmounted, is a
        // symlink or is unreadable, fail the scan and keep the previous
        // manifest. Never let an empty result diff into mass deletions.
        let safe = SafeRoot::open(&self.root)?;
        safe.read_dir_root()?;
        // A suspended ledger retries loading once per scan; failure returns
        // before touching manifests or the manifest cache.
        self.retry_ledger_load()?;
        // Reclaim crash leftovers in `transfers/` without touching staging
        // files owned by in-progress transfers of this live engine.
        let _ = self.cleanup_stale_staging();
        let cache = ManifestCache::load(&self.root);
        let prior_cache_for_tripwire = cache.clone();
        let exclusions = self.exclusions_snapshot();
        let (mut m, mut updated, stats) = manifest::build_manifest(
            &self.root,
            &self.node_id,
            &exclusions,
            Some(&cache),
            dirty,
        )?;
        // Unreadable subdirectories: carry over previous manifest entries at
        // or under those paths; never treat them as deleted. Never-seen paths
        // stay absent.
        let mut carried = 0usize;
        if !stats.unreadable.is_empty() {
            let prev = self.manifest.read().clone();
            for (p, meta) in prev.files.iter() {
                if m.files.contains_key(p) {
                    continue;
                }
                if stats
                    .unreadable
                    .iter()
                    .any(|u| p == u || p.starts_with(u))
                {
                    m.files.insert(p.clone(), meta.clone());
                    carried += 1;
                }
            }
            self.scan_incomplete.store(true, Ordering::Relaxed);
            log::warn!(
                "filesync: scan incomplete — {} unreadable dir(s), carried over {} prior manifest entr(ies)",
                stats.unreadable.len(),
                carried
            );
        } else {
            self.scan_incomplete.store(false, Ordering::Relaxed);
        }
        if let Err(e) = updated.save_atomic(&self.root) {
            log::warn!("filesync: manifest cache save failed: {e}");
        }
        log::info!(
            "filesync: scan complete — {} file(s), {} dir(s), {} byte(s) in {}ms \
             (walk {}ms, hash {}ms cpu, {:.1} MB/s, cache {} hit/{} miss)",
            stats.files,
            stats.dirs,
            stats.bytes,
            total.elapsed().as_millis(),
            stats.walk_ms,
            stats.hash_ms,
            stats.hash_mb_s,
            stats.cache_hits,
            stats.cache_misses,
        );
        // Tripwire scan report: deletes only (paths in the pre-scan manifest
        // that disappeared), excluding paths the live watcher already tagged
        // at record time. On a fresh engine (restart) the persisted
        // manifest cache supplies the pre-scan baseline so deletes that
        // happened while down are still re-detected.
        let mut baseline = old_manifest.clone();
        if baseline.files.is_empty() && !prior_cache_for_tripwire.entries.is_empty() {
            let ledger = self.ledger.read();
            for (p, e) in prior_cache_for_tripwire.entries.iter() {
                if exclusions.is_excluded(p) {
                    continue;
                }
                let mtime_ms = (e.mtime_s.max(0) as u64) * 1000
                    + (e.mtime_ns / 1_000_000) as u64;
                // A cache entry already covered by a ledger tombstone is a
                // previously applied delete (apply_deletes does not rewrite
                // the cache). Skip it so it is not re-reported as a fresh
                // rescan deletion after restart.
                if let Some(t) = ledger.covering_tombstone_including_held(p) {
                    if t.deleted_at_ms >= mtime_ms {
                        continue;
                    }
                }
                let mut hash = [0u8; 32];
                if e.hash.len() == 64 {
                    for i in 0..32 {
                        if let Ok(b) = u8::from_str_radix(&e.hash[i * 2..i * 2 + 2], 16) {
                            hash[i] = b;
                        }
                    }
                }
                baseline.files.insert(
                    p.clone(),
                    FileMetadata {
                        rel_path: p.clone(),
                        size: e.size,
                        hash,
                        modified_ms: mtime_ms,
                        change_sequence: 0,
                        is_dir: false,
                    },
                );
            }
        }
        let live_tags = if ignore_live_delete_tags {
            HashSet::new()
        } else {
            self.live_delete_tags.read().clone()
        };
        let mut deleted_paths: Vec<PathBuf> = Vec::new();
        let mut removed_entries: Vec<(PathBuf, FileMetadata)> = Vec::new();
        for (p, meta) in baseline.files.iter() {
            if m.files.contains_key(p) {
                continue;
            }
            // A path that was manifested before it became excluded is not a
            // deletion: exclusion removes it from sync scope without telling
            // the peer to remove its copy.
            if exclusions.is_excluded(p) {
                continue;
            }
            let tagged = live_tags
                .iter()
                .any(|t| p == t || p.starts_with(t));
            if !tagged {
                deleted_paths.push(p.clone());
                removed_entries.push((p.clone(), meta.clone()));
            }
        }
        deleted_paths.sort();
        removed_entries.sort_by(|a, b| a.0.cmp(&b.0));
        *self.scan_report.lock() = Some(ScanTripwireReport {
            pre_manifest_entries: baseline.files.len() as u64,
            deleted_paths,
            removed_entries,
        });
        // Drop live-delete tags for paths that reappeared or are currently
        // excluded, so re-including a path resumes normal delete detection.
        {
            let mut tags = self.live_delete_tags.write();
            tags.retain(|t| !m.files.contains_key(t) && !exclusions.is_excluded(t));
        }
        *self.manifest.write() = m.clone();
        // Cheap upkeep (persisted only when entries actually expire).
        self.prune_ledger();
        Ok(m)
    }

    pub fn get_manifest(&self) -> Manifest {
        self.manifest.read().clone()
    }

    // ---- Deletion ledger (tombstones + live-action records) ----

    /// Mutate the deletion ledger. Marks it dirty when `f` reports a change;
    /// persist with [`SyncEngine::flush_ledger`] at the end of a batch.
    /// While the ledger is suspended (load error) mutations are skipped.
    fn ledger_mut(&self, f: impl FnOnce(&mut DeletionLedger) -> bool) -> bool {
        if self.ledger_error.read().is_some() {
            log::warn!("ledger: mutation skipped — sync suspended by ledger load error");
            return false;
        }
        if f(&mut self.ledger.write()) {
            self.ledger_dirty.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    /// Persist the deletion ledger when it changed since the last save.
    /// Never writes while suspended (the corrupt/unreadable primary file must
    /// stay untouched for repair).
    pub fn flush_ledger(&self) {
        if self.ledger_error.read().is_some() {
            self.ledger_dirty.store(false, Ordering::SeqCst);
            log::warn!("ledger: save skipped — sync suspended by ledger load error");
            return;
        }
        if !self.ledger_dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        if let Err(e) = self.ledger.read().save_atomic(&self.root) {
            self.ledger_dirty.store(true, Ordering::SeqCst);
            log::warn!("ledger: save failed: {e}");
        }
    }

    /// Copy of the current deletion ledger (tombstones and live records).
    pub fn ledger_snapshot(&self) -> DeletionLedger {
        self.ledger.read().clone()
    }

    /// Action journal of this sync root (client-side captured user actions).
    pub fn journal(&self) -> &Arc<ActionJournal> {
        &self.journal
    }

    /// Baseline (last synced) content hash for `path`, used as `base_hash` on
    /// outgoing edits and captured into the action journal.
    pub fn synced_hash(&self, path: &Path) -> Option<[u8; 32]> {
        self.synced_hashes.read().get(path).copied()
    }

    /// Base hash for a new local edit: the synced baseline, falling back to
    /// the current manifest hash when no baseline exists yet.
    pub fn current_base_hash(&self, path: &Path) -> Option<[u8; 32]> {
        self.synced_hash(path)
            .or_else(|| self.manifest.read().files.get(path).map(|m| m.hash))
    }

    fn save_synced_hashes(&self, map: &HashMap<PathBuf, [u8; 32]>) {
        let result = (|| -> io::Result<()> {
            let safe = SafeRoot::open(&self.root)?;
            safe.create_dir_all(&bh_dir_rel())?;
            let file = SyncedHashesFile {
                hashes: map
                    .iter()
                    .map(|(p, h)| (p.clone(), crate::hex(h)))
                    .collect(),
            };
            let raw = serde_json::to_string_pretty(&file)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            safe.write_atomic(&synced_hashes_rel(), raw.as_bytes())
        })();
        if let Err(e) = result {
            warn!("synced-hashes: save failed: {e}");
        }
    }

    /// Record `hash` as the synced baseline for `path` (after applying a
    /// remote write or successfully sending the content to a peer).
    pub fn note_synced(&self, path: &Path, hash: [u8; 32]) {
        self.note_synced_batch(vec![(path.to_path_buf(), hash)]);
    }

    /// Alias for [`SyncEngine::note_synced`] for outgoing sends/broadcasts.
    pub fn note_sent(&self, path: &Path, hash: [u8; 32]) {
        self.note_synced(path, hash);
    }

    /// Alias for [`SyncEngine::note_synced`] for applied incoming writes.
    pub fn note_received(&self, path: &Path, hash: [u8; 32]) {
        self.note_synced(path, hash);
    }

    /// Batch form of [`SyncEngine::note_synced`]: one atomic persist.
    pub fn note_synced_batch(&self, updates: Vec<(PathBuf, [u8; 32])>) {
        if updates.is_empty() {
            return;
        }
        let _persist_guard = self.synced_persist_lock.lock();
        let snapshot = {
            let mut map = self.synced_hashes.write();
            let mut changed = false;
            for (path, hash) in updates {
                if map.get(&path) != Some(&hash) {
                    map.insert(path, hash);
                    changed = true;
                }
            }
            if !changed {
                return;
            }
            map.clone()
        };
        self.save_synced_hashes(&snapshot);
    }

    pub fn clear_synced_hash(&self, path: &Path) {
        self.clear_synced_prefixes(&[path.to_path_buf()]);
    }

    pub fn clear_synced_prefix(&self, prefix: &Path) {
        self.clear_synced_prefixes(&[prefix.to_path_buf()]);
    }

    /// Remove baselines at or under each prefix (delete/rename/forget) and
    /// persist once.
    pub fn clear_synced_prefixes(&self, prefixes: &[PathBuf]) {
        if prefixes.is_empty() {
            return;
        }
        let _persist_guard = self.synced_persist_lock.lock();
        let snapshot = {
            let mut map = self.synced_hashes.write();
            let before = map.len();
            map.retain(|p, _| {
                !prefixes
                    .iter()
                    .any(|prefix| p == prefix || p.starts_with(prefix))
            });
            if map.len() == before {
                return;
            }
            map.clone()
        };
        self.save_synced_hashes(&snapshot);
    }

    fn clear_all_synced_hashes(&self) {
        let _persist_guard = self.synced_persist_lock.lock();
        let snapshot = {
            let mut map = self.synced_hashes.write();
            if map.is_empty() {
                return;
            }
            map.clear();
            map.clone()
        };
        self.save_synced_hashes(&snapshot);
    }

    /// Stamp for an outgoing file: the newest of the local live-action record
    /// and the mtime, or `None` when no live action is recorded (catch-up
    /// semantics, judged by mtime on the receiver).
    pub fn wire_action_stamp(&self, rel: &Path, modified_ms: u64) -> Option<u64> {
        let alive = self.ledger.read().alive_since(rel);
        if alive > 0 {
            Some(alive.max(modified_ms))
        } else {
            None
        }
    }

    /// Start capturing this root's user actions into the journal. Idempotent
    /// per engine: the watcher lives for the engine's lifetime, so actions are
    /// journalled while no peer is connected.
    pub fn start_live_capture(self: &Arc<Self>) -> io::Result<()> {
        let mut started = self.live_capture.lock();
        if *started {
            return Ok(());
        }
        let (tx, rx) = bounded::<FsEvent>(4096);
        crate::watcher::start_watcher(self.root.clone(), tx)?;
        let engine = Arc::clone(self);
        thread::Builder::new()
            .name("action-capture".into())
            .spawn(move || {
                for event in rx {
                    engine.capture_fs_event(event);
                }
            })?;
        *started = true;
        Ok(())
    }

    /// Journal one watcher event as a user action, stamped with receipt time.
    pub fn capture_fs_event(&self, event: FsEvent) {
        let now = now_ms();
        let policy = self.policy.read().clone();
        let result = match event {
            FsEvent::Changed(p) | FsEvent::WriteComplete(p) => {
                if self.is_suppressed(&p) || self.is_excluded(&p) || !policy.can_write(&p) {
                    return;
                }
                let base = self.current_base_hash(&p);
                self.journal.upsert(p, now, base)
            }
            FsEvent::Deleted(p) => {
                if self.is_delete_suppressed(&p) || self.is_excluded(&p) {
                    return;
                }
                // Defense in depth against delayed watcher echoes of a
                // remotely-applied delete: if the ledger already covers this
                // path, do not journal it as a fresh user delete.
                if self
                    .ledger
                    .read()
                    .covering_tombstone_including_held(&p)
                    .is_some()
                {
                    return;
                }
                self.tag_live_delete(&p);
                if !policy.can_write(&p) {
                    return;
                }
                self.clear_synced_prefix(&p);
                self.journal.delete(p, now)
            }
            FsEvent::RescanRequired => {
                self.request_rescan();
                return;
            }
            FsEvent::Renamed(from, to) => {
                if self.is_suppressed(&from)
                    || self.is_suppressed(&to)
                    || self.is_excluded(&from)
                    || self.is_excluded(&to)
                    || !policy.can_write(&from)
                    || !policy.can_write(&to)
                {
                    return;
                }
                self.clear_synced_prefixes(&[from.clone(), to.clone()]);
                self.journal.rename(from, to, now)
            }
        };
        if let Err(e) = result {
            log::error!("action journal: append failed: {e}");
        }
    }

    /// Record server-side live user actions (`(path, action_ms)`) so relays of
    /// those paths carry a live stamp instead of the possibly old mtime.
    pub fn record_live_actions(&self, actions: &[(PathBuf, u64)]) {
        if actions.is_empty() {
            return;
        }
        self.ledger_mut(|l| {
            let mut changed = false;
            for (path, at) in actions {
                changed |= l.record_alive(path, *at);
            }
            changed
        });
        self.flush_ledger();
    }

    /// Record a deletion tombstone and persist the ledger (best effort:
    /// save errors are logged, not propagated).
    pub fn record_delete(
        &self,
        path: PathBuf,
        deleted_at_ms: u64,
        deleter: &str,
        prev_hash: Option<String>,
        prev_mtime_ms: Option<u64>,
    ) {
        self.record_delete_with_origin(
            path,
            deleted_at_ms,
            deleter,
            prev_hash,
            prev_mtime_ms,
            TombstoneOrigin::Other,
        );
    }

    pub fn record_delete_with_origin(
        &self,
        path: PathBuf,
        deleted_at_ms: u64,
        deleter: &str,
        prev_hash: Option<String>,
        prev_mtime_ms: Option<u64>,
        origin: TombstoneOrigin,
    ) {
        self.clear_synced_prefix(&path);
        self.ledger_mut(|l| {
            l.record_with_origin(
                path,
                deleted_at_ms,
                deleter.to_string(),
                prev_hash,
                prev_mtime_ms,
                origin,
            );
            true
        });
        self.flush_ledger();
    }

    /// Record a batch of held tombstones (one flush) with `origin`.
    pub fn record_deletes_batch(
        &self,
        entries: &[(PathBuf, Option<String>, Option<u64>)],
        deleted_at_ms: u64,
        deleter: &str,
        origin: TombstoneOrigin,
    ) {
        if entries.is_empty() {
            return;
        }
        self.ledger_mut(|l| {
            for (path, prev_hash, prev_mtime_ms) in entries {
                l.record_with_origin(
                    path.clone(),
                    deleted_at_ms,
                    deleter.to_string(),
                    prev_hash.clone(),
                    *prev_mtime_ms,
                    origin,
                );
            }
            true
        });
        self.flush_ledger();
    }

    /// All ledger tombstones recorded with `origin` (sorted).
    pub fn tombstone_paths_with_origin(&self, origin: TombstoneOrigin) -> Vec<PathBuf> {
        self.ledger.read().paths_with_origin(origin)
    }

    /// Held tombstone infos `(path, prev_hash, prev_mtime_ms)`.
    pub fn held_tombstone_infos(&self) -> Vec<(PathBuf, Option<String>, Option<u64>)> {
        let l = self.ledger.read();
        let mut out: Vec<(PathBuf, Option<String>, Option<u64>)> = l
            .iter_including_held()
            .filter(|(_, t)| t.origin == TombstoneOrigin::Held)
            .map(|(p, t)| (p.clone(), t.prev_hash.clone(), t.prev_mtime_ms))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// True when `path` is covered by a held tripwire tombstone.
    pub fn is_path_held(&self, path: &Path) -> bool {
        let l = self.ledger.read();
        let held = l.iter_including_held().any(|(p, t)| {
            t.origin == TombstoneOrigin::Held
                && (path == p.as_path()
                    || path.starts_with(p)
                    || p.starts_with(path))
        });
        held
    }

    /// Ledger DTOs excluding tombstones held by a tripwire (`origin=Held`).
    pub fn ledger_entries_unheld(&self) -> Vec<TombstoneDto> {
        let held: HashSet<PathBuf> = self
            .ledger
            .read()
            .paths_with_origin(TombstoneOrigin::Held)
            .into_iter()
            .collect();
        self.ledger_entries()
            .into_iter()
            .filter(|e| e.alive || !held.contains(&e.path))
            .collect()
    }

    /// Change origin of held tombstones to `origin` (release on confirm).
    pub fn set_tombstone_origin(&self, paths: &[PathBuf], origin: TombstoneOrigin) -> usize {
        if self.ledger_error.read().is_some() {
            log::warn!("ledger: origin change skipped — sync suspended by ledger load error");
            return 0;
        }
        let n = self.ledger.write().set_origin(paths, origin);
        if n > 0 {
            self.ledger_dirty.store(true, Ordering::SeqCst);
            self.flush_ledger();
        }
        n
    }

    /// Remove tombstones/live records at/under `paths` with no tombstones.
    pub fn forget_ledger_paths(&self, paths: &[PathBuf]) -> usize {
        if self.ledger_error.read().is_some() {
            log::warn!("ledger: forget skipped — sync suspended by ledger load error");
            return 0;
        }
        let n = self.ledger.write().forget_paths(paths);
        if n > 0 {
            self.ledger_dirty.store(true, Ordering::SeqCst);
            self.flush_ledger();
        }
        n
    }

    /// Drop non-tombstone metadata at/under `prefix` (manifest, manifest
    /// cache, ledger, action journal) without deleting local files and
    /// without recording any tombstones (AccessChanged narrowing / Discard).
    pub fn forget_prefix(&self, prefix: &Path) -> usize {
        self.clear_synced_prefix(prefix);
        let mut removed = 0usize;
        {
            let mut m = self.manifest.write();
            let before = m.files.len();
            m.files
                .retain(|p, _| !(p == prefix || p.starts_with(prefix)));
            removed += before - m.files.len();
        }
        let mut cache = ManifestCache::load(&self.root);
        removed += cache.remove_under(prefix);
        let _ = cache.save_atomic(&self.root);
        removed += self.forget_ledger_paths(&[prefix.to_path_buf()]);
        if let Ok(n) = self.journal.forget_prefix(prefix) {
            removed += n;
        }
        if removed > 0 {
            self.ledger_dirty.store(false, Ordering::SeqCst);
        }
        removed
    }

    pub fn forget_paths(&self, paths: &[PathBuf]) -> usize {
        let mut total = 0usize;
        for p in paths {
            total += self.forget_prefix(p);
        }
        total
    }

    /// Drop in-memory metadata and journal entries after a local quarantine
    /// (marker adoption). The on-disk files were moved by `quarantine`.
    pub fn reset_local_state(&self) {
        *self.manifest.write() = Manifest {
            files: HashMap::new(),
            node_id: self.node_id.clone(),
        };
        *self.ledger.write() = DeletionLedger::new();
        *self.ledger_error.write() = None;
        self.ledger_dirty.store(false, Ordering::SeqCst);
        let _ = self.journal.clear_all();
        self.suppressed.write().clear();
        self.suppressed_deletes.write().clear();
        self.live_delete_tags.write().clear();
        *self.scan_report.lock() = None;
        self.clear_all_synced_hashes();
        self.rescan_requested.store(false, Ordering::SeqCst);
    }

    /// Merge remote ledger entries and persist. Live records (`alive`) are
    /// applied before tombstones, so a stale tombstone is never kept over a
    /// newer live action. Returns the number of DTOs received.
    pub fn merge_ledger(&self, dtos: Vec<TombstoneDto>) -> usize {
        if self.ledger_error.read().is_some() {
            log::warn!("ledger: merge skipped — sync suspended by ledger load error");
            return 0;
        }
        let n = dtos.len();
        if n == 0 {
            return 0;
        }
        let mut alive: Vec<(PathBuf, u64)> = Vec::with_capacity(n);
        let mut remote: HashMap<PathBuf, Tombstone> = HashMap::with_capacity(n);
        for d in dtos {
            // Incoming ledger stamps get the same future-skew clamp as live
            // actions so a far-future tombstone cannot outlive/bury real edits.
            let stamp = crate::common::clamp_future_stamp(
                d.deleted_at_ms,
                "peer",
                if d.alive { "ledger alive" } else { "ledger tombstone" },
                "filesync ledger",
            );
            if d.alive {
                alive.push((d.path, stamp));
            } else {
                remote.insert(
                    d.path.clone(),
                    Tombstone::new(
                        d.path,
                        stamp,
                        d.deleter_node,
                        d.prev_hash,
                        d.prev_mtime_ms,
                    ),
                );
            }
        }
        self.ledger_mut(|l| {
            for (path, at) in &alive {
                l.record_alive(path, *at);
            }
            l.merge_remote(remote);
            true
        });
        self.flush_ledger();
        n
    }

    /// Snapshot the ledger as DTOs for a LedgerExchange: tombstones, then
    /// live-action records (`alive: true`, `deleted_at_ms` = action time).
    pub fn ledger_entries(&self) -> Vec<TombstoneDto> {
        let l = self.ledger.read();
        let mut out: Vec<TombstoneDto> = l
            .iter()
            .map(|(_, t)| TombstoneDto {
                path: t.path.clone(),
                deleted_at_ms: t.deleted_at_ms,
                deleter_node: t.deleter_node.clone(),
                prev_hash: t.prev_hash.clone(),
                prev_mtime_ms: t.prev_mtime_ms,
                alive: false,
            })
            .collect();
        out.extend(l.alive_iter().map(|(path, at)| TombstoneDto {
            path: path.clone(),
            deleted_at_ms: *at,
            deleter_node: String::new(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: true,
        }));
        out
    }

    /// Returns true if a tombstone for `path` exists and is strictly newer
    /// than `mtime_ms`.
    pub fn has_tombstone_newer_than(&self, path: &Path, mtime_ms: u64) -> bool {
        self.ledger.read().has_newer_than(path, mtime_ms)
    }

    /// Covering-tombstone veto for a catch-up write judged by `incoming_mtime_ms`.
    /// Returns the tombstoned path when it vetoes `path`.
    pub fn covering_tombstone_veto(
        &self,
        path: &Path,
        incoming_mtime_ms: u64,
    ) -> Option<PathBuf> {
        self.veto_for(path, None, incoming_mtime_ms)
    }

    /// Admission check for an incoming write of `rel`. The write is vetoed
    /// when a covering tombstone is strictly newer than its comparand: the
    /// live action stamp, or the mtime for catch-up (`action_ms == None`).
    /// Equal stamps are accepted. Returns the tombstoned path on veto.
    fn veto_for(&self, rel: &Path, action_ms: Option<u64>, modified_ms: u64) -> Option<PathBuf> {
        let cmp = action_ms.unwrap_or(modified_ms);
        let ledger = self.ledger.read();
        ledger
            .covering_tombstone(rel)
            .filter(|t| t.deleted_at_ms > cmp)
            .map(|t| t.path.clone())
    }

    /// Record an admitted write. A live action raises the live-action record
    /// for `rel`, lifting any tombstone it supersedes. A catch-up write lifts
    /// an exact tombstone strictly older than its mtime. Persist via
    /// [`SyncEngine::flush_ledger`].
    fn admit_record(&self, rel: &Path, action_ms: Option<u64>, modified_ms: u64) {
        match action_ms {
            Some(at) => {
                if self.ledger.read().alive_record_needed(rel, at) {
                    self.ledger_mut(|l| l.record_alive(rel, at));
                }
            }
            None => {
                let lift = matches!(
                    self.ledger.read().get(rel),
                    Some(t) if modified_ms > t.deleted_at_ms
                );
                if lift {
                    self.ledger_mut(|l| l.record_alive(rel, modified_ms));
                }
            }
        }
    }

    /// Drop tombstones and live records older than the 90-day TTL. Persists
    /// only when at least one entry was pruned. Returns the number removed.
    pub fn prune_ledger(&self) -> usize {
        if self.ledger_error.read().is_some() {
            log::warn!("ledger: prune skipped — sync suspended by ledger load error");
            return 0;
        }
        let pruned = self.ledger.write().prune(now_ms(), DELETION_LEDGER_TTL_MS);
        if pruned > 0 {
            self.ledger_dirty.store(true, Ordering::SeqCst);
            self.flush_ledger();
            log::info!("ledger: pruned {pruned} expired entr(ies)");
        }
        pruned
    }

    /// Clear tombstones for legitimately recreated paths (recreate win)
    /// and persist once. Used with [`crate::manifest::filter_resurrected`].
    pub fn clear_tombstones(&self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        self.ledger_mut(|l| {
            let mut removed_any = false;
            for p in paths {
                if l.remove(p).is_some() {
                    removed_any = true;
                }
            }
            removed_any
        });
        self.flush_ledger();
    }

    /// Covering tombstone that beats a live action stamped `action_ms`
    /// (strictly newer), or `None` when the action may be admitted.
    pub fn tombstone_beating(&self, path: &Path, action_ms: u64) -> Option<Tombstone> {
        self.ledger
            .read()
            .covering_tombstone(path)
            .filter(|t| t.deleted_at_ms > action_ms)
            .cloned()
    }

    /// True when the ledger already has a covering tombstone stamped at or
    /// after `stamp` (an echo/retry of an already-applied delete).
    pub fn has_tombstone_at_least(&self, path: &Path, stamp: u64) -> bool {
        self.ledger
            .read()
            .covering_tombstone(path)
            .map(|t| t.deleted_at_ms >= stamp)
            .unwrap_or(false)
    }

    /// Stage a tombstone for a user delete captured in the journal. The
    /// manifest supplies the previous content info. Persist with
    /// [`SyncEngine::flush_ledger`].
    pub fn stage_delete(&self, path: PathBuf, deleted_at_ms: u64) {
        let (prev_hash, prev_mtime_ms) = self
            .manifest
            .read()
            .files
            .get(&path)
            .map(|m| (Some(crate::hex(&m.hash)), Some(m.modified_ms)))
            .unwrap_or((None, None));
        let node = self.node_id.clone();
        self.ledger_mut(|l| {
            l.record(path, deleted_at_ms, node, prev_hash, prev_mtime_ms);
            true
        });
    }

    /// Stage a live-action record for a journalled create/modify/rename
    /// target. Persist with [`SyncEngine::flush_ledger`].
    pub fn stage_live_action(&self, path: &Path, action_ms: u64) {
        if self.ledger_error.read().is_some() {
            return;
        }
        if self.ledger.read().alive_record_needed(path, action_ms) {
            self.ledger_mut(|l| l.record_alive(path, action_ms));
        }
    }

    pub fn send_paths(&self, paths: &[PathBuf], conn: &Arc<Connection>) -> std::io::Result<()> {
        let policy = self.policy.read().clone();
        let exclusions = self.exclusions_snapshot();
        let paths: Vec<PathBuf> = paths
            .iter()
            .filter(|p| policy.can_write(p) && !exclusions.is_excluded(p))
            .cloned()
            .collect();
        if paths.is_empty() {
            return Ok(());
        }

        let chunk_size = (paths.len() + READ_THREADS - 1) / READ_THREADS;
        let (msg_tx, msg_rx) = bounded::<Message>(PIPELINE_DEPTH);

        let result = thread::scope(|s| -> std::io::Result<Vec<(PathBuf, [u8; 32])>> {
            for slice in paths.chunks(chunk_size) {
                let tx = msg_tx.clone();
                s.spawn(move || {
                    let stamp = |rel: &Path, mtime: u64| self.wire_action_stamp(rel, mtime);
                    let base = |rel: &Path| self.synced_hash(rel);
                    bundler::stream_messages(&self.root, slice, &tx, None, &stamp, &base);
                });
            }
            drop(msg_tx);

            // Bulk send stays heartbeat-alive: `send_with_heartbeat` polls
            // the bounded queue and pumps `heartbeat_maintenance` under
            // backpressure, and the periodic check below surfaces a truly
            // dead peer (suppressed while send progress is recent).
            let mut synced: Vec<(PathBuf, [u8; 32])> = Vec::new();
            let mut n = 0usize;
            for msg in msg_rx {
                conn.send_with_heartbeat(&msg)?;
                match &msg {
                    Message::Bundle(b) => {
                        for fd in &b.files {
                            if !fd.metadata.is_dir {
                                synced.push((fd.metadata.rel_path.clone(), fd.metadata.hash));
                            }
                        }
                    }
                    Message::LargeFileStart { metadata, .. } => {
                        synced.push((metadata.rel_path.clone(), metadata.hash));
                    }
                    _ => {}
                }
                n += 1;
                if n % 100 == 0 {
                    conn.heartbeat_maintenance()?;
                }
            }
            Ok(synced)
        });
        if let Ok(ref synced) = result {
            self.note_synced_batch(synced.clone());
        }
        result.map(|_| ())
    }

    pub fn create_bundles(&self, paths: &[PathBuf]) -> Vec<FileBundle> {
        let (tx, rx) = bounded::<Message>(PIPELINE_DEPTH);
        let root = self.root.clone();
        let exclusions = self.exclusions_snapshot();
        let paths: Vec<PathBuf> = paths
            .iter()
            .filter(|p| !exclusions.is_excluded(p))
            .cloned()
            .collect();
        let engine = Arc::new(self.clone_with_fresh_state());
        thread::spawn(move || {
            let stamp_engine = engine.clone();
            let stamp = move |rel: &Path, mtime: u64| stamp_engine.wire_action_stamp(rel, mtime);
            let base_engine = engine.clone();
            let base = move |rel: &Path| base_engine.synced_hash(rel);
            bundler::stream_messages(&root, &paths, &tx, Some(engine), &stamp, &base)
        });
        rx.into_iter()
            .filter_map(|m| {
                if let Message::Bundle(b) = m {
                    Some(b)
                } else {
                    None
                }
            })
            .collect()
    }

    fn detect_conflict(
        &self,
        safe: &SafeRoot,
        rel_path: &Path,
        rp: &RelPath,
        incoming_hash: &[u8; 32],
        base_hash: Option<[u8; 32]>,
    ) -> Option<[u8; 32]> {
        let manifest_hash = self.manifest.read().files.get(rel_path).map(|m| m.hash)?;
        if incoming_hash == &manifest_hash {
            return None;
        }
        let base_is_stale = matches!(
            base_hash,
            Some(base) if base != manifest_hash && base != *incoming_hash
        );
        let on_disk_hash = if base_is_stale {
            None
        } else {
            hash_file_safe(safe, rp)
        };
        if conflict_needed(manifest_hash, *incoming_hash, base_hash, on_disk_hash) {
            Some(manifest_hash)
        } else {
            None
        }
    }

    pub fn apply_bundle(&self, bundle: &FileBundle) -> std::io::Result<ApplyResult> {
        if let Some(e) = self.suspended_io_error() {
            return Err(e);
        }
        let safe = SafeRoot::open(&self.root)?;
        let mut written = Vec::new();
        let mut result = ApplyResult::default();
        let mut dir_mtimes: Vec<(RelPath, u64)> = Vec::new();
        let exclusions = self.exclusions_snapshot();
        let mut synced_updates: Vec<(PathBuf, [u8; 32])> = Vec::new();

        let outcome = self.apply_bundle_files(
            &safe,
            bundle,
            &mut written,
            &mut result,
            &mut dir_mtimes,
            &exclusions,
            &mut synced_updates,
        );
        self.note_synced_batch(synced_updates);

        // Even on a partial failure: persist admitted ledger records, stamp
        // the directories of entries that already landed, and schedule the
        // suppression lift for every path we touched. Otherwise a later watch
        // event for a successfully written file would be ignored forever and
        // the in-memory ledger change would be lost.
        self.flush_ledger();

        dir_mtimes.sort_by(|a, b| {
            b.0.as_path()
                .components()
                .count()
                .cmp(&a.0.as_path().components().count())
        });
        for (rp, modified_ms) in dir_mtimes {
            let (sec, nsec) = mtime_from_ms(modified_ms);
            if let Err(e) = safe.set_mtime(&rp, sec, nsec) {
                warn!("failed to set mtime on dir {:?}: {e}", rp);
            }
        }

        self.schedule_unsuppress(written);
        outcome.map(|()| result)
    }

    fn apply_bundle_files(
        &self,
        safe: &SafeRoot,
        bundle: &FileBundle,
        written: &mut Vec<PathBuf>,
        result: &mut ApplyResult,
        dir_mtimes: &mut Vec<(RelPath, u64)>,
        exclusions: &Exclusions,
        synced_updates: &mut Vec<(PathBuf, [u8; 32])>,
    ) -> std::io::Result<()> {
        for fd in &bundle.files {
            let Some(rp) = engine_rel(&fd.metadata.rel_path) else {
                warn!("rejected unsafe path: {:?}", fd.metadata.rel_path);
                continue;
            };
            if exclusions.is_excluded(&fd.metadata.rel_path) {
                log::debug!(
                    "apply_bundle: skipping excluded path {:?}",
                    fd.metadata.rel_path
                );
                continue;
            }

            // Resurrection guard: a covering tombstone strictly newer than
            // the comparand (live action stamp, or mtime for catch-up) vetoes
            // the write. Admitted writes update the live-action record.
            if let Some(tomb_path) =
                self.veto_for(&fd.metadata.rel_path, fd.action_ms, fd.metadata.modified_ms)
            {
                log::warn!(
                    "apply_bundle: vetoing {:?} (covering tombstone {:?} beats {} {})",
                    fd.metadata.rel_path,
                    tomb_path,
                    if fd.action_ms.is_some() { "live action" } else { "incoming mtime" },
                    fd.action_ms.unwrap_or(fd.metadata.modified_ms),
                );
                continue;
            }

            // Never write onto a symlink; skip that entry and keep syncing
            // the rest of the bundle. Also covers paths below a symlinked
            // parent directory.
            if is_symlink_path(safe, &rp)
                .map_err(|e| map_create_err(e, "check target"))?
            {
                warn!(
                    "apply_bundle: ignoring {:?}: path contains a symlink",
                    fd.metadata.rel_path
                );
                continue;
            }

            self.admit_record(
                &fd.metadata.rel_path,
                fd.action_ms,
                fd.metadata.modified_ms,
            );

            let read_only = !self.policy.read().can_write(&fd.metadata.rel_path);
            if !fd.metadata.is_dir && read_only {
                // Server-wins for paths below Editor: a differing local file is
                // moved to `<root>/.bh_filesync/trash` before the server copy
                // is written. Local-only files are never touched (not in the
                // incoming bundle). Local deletes simply re-download.
                if matches!(safe.kind(&rp)?, Some(EntryKind::File)) {
                    let local_hash = hash_file_safe(safe, &rp);
                    if local_hash != Some(fd.metadata.hash) {
                        self.trash_manager
                            .move_to_trash_rel(&fd.metadata.rel_path, &self.node_id)
                            .map_err(io::Error::other)?;
                        log::info!(
                            "policy: read-only {:?} diverged — local copy moved to trash, server wins",
                            fd.metadata.rel_path
                        );
                    }
                }
            }
            if !fd.metadata.is_dir && !read_only {
                if let Some(_ancestor_hash) = self.detect_conflict(
                    safe,
                    &fd.metadata.rel_path,
                    &rp,
                    &fd.metadata.hash,
                    fd.base_hash,
                ) {
                    let unix_secs = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let conflict_rel =
                        conflict_copy_name(&fd.metadata.rel_path, &self.node_id, unix_secs);
                    match engine_rel(&conflict_rel) {
                        Some(conflict_rp) => {
                            if let Some(p) = conflict_rp.parent() {
                                safe.create_dir_all(&p).map_err(|e| {
                                    map_create_err(e, "conflict copy parent")
                                })?;
                            }
                            match safe
                                .read(&rp)
                                .and_then(|bytes| safe.write_atomic(&conflict_rp, &bytes))
                            {
                                Ok(_) => {
                                    log::info!(
                                        "conflict: {:?} diverged; local copy saved as {:?}",
                                        fd.metadata.rel_path,
                                        conflict_rel
                                    );
                                    result.conflicts.push(ConflictInfo {
                                        original_path: fd.metadata.rel_path.clone(),
                                        conflict_copy_path: conflict_rel,
                                    });
                                }
                                Err(e) => {
                                    warn!(
                                        "conflict copy failed for {:?}: {e}",
                                        fd.metadata.rel_path
                                    );
                                }
                            }
                        }
                        None => {
                            warn!(
                                "conflict copy path rejected for {:?}",
                                fd.metadata.rel_path
                            );
                        }
                    }
                }
            }

            self.suppressed.write().insert(fd.metadata.rel_path.clone());
            written.push(fd.metadata.rel_path.clone());

            if fd.metadata.is_dir {
                safe.create_dir_all(&rp).map_err(|e| map_create_err(e, "create dir"))?;
                dir_mtimes.push((rp, fd.metadata.modified_ms));
            } else {
                if let Some(parent) = rp.parent() {
                    safe.create_dir_all(&parent)
                        .map_err(|e| map_create_err(e, "create parent"))?;
                }
                safe.write_atomic(&rp, &fd.content)?;
                let (sec, nsec) = mtime_from_ms(fd.metadata.modified_ms);
                if let Err(e) = safe.set_mtime(&rp, sec, nsec) {
                    warn!("failed to set mtime on {:?}: {e}", fd.metadata.rel_path);
                }
            }

            self.manifest
                .write()
                .files
                .insert(fd.metadata.rel_path.clone(), fd.metadata.clone());
            if !fd.metadata.is_dir {
                synced_updates.push((fd.metadata.rel_path.clone(), fd.metadata.hash));
            }
            result.written += 1;
        }
        Ok(())
    }

    /// Catch-up form of [`SyncEngine::begin_large_file_with_action`].
    pub fn begin_large_file(
        &self,
        metadata: FileMetadata,
        total_chunks: u32,
    ) -> std::io::Result<()> {
        self.begin_large_file_with_action(metadata, total_chunks, None)
    }

    pub fn begin_large_file_with_action(
        &self,
        metadata: FileMetadata,
        total_chunks: u32,
        action_ms: Option<u64>,
    ) -> std::io::Result<()> {
        self.begin_large_file_with_action_and_base(metadata, total_chunks, action_ms, None)
    }

    /// Large-file begin carrying the sender's `base_hash` (PROTOCOL_VERSION 12).
    pub fn begin_large_file_with_action_and_base(
        &self,
        metadata: FileMetadata,
        total_chunks: u32,
        action_ms: Option<u64>,
        base_hash: Option<[u8; 32]>,
    ) -> std::io::Result<()> {
        if let Some(e) = self.suspended_io_error() {
            return Err(e);
        }
        let Some(rp) = engine_rel(&metadata.rel_path) else {
            warn!("rejected unsafe large-file path: {:?}", metadata.rel_path);
            return Ok(());
        };
        if self.is_excluded(&metadata.rel_path) {
            log::debug!(
                "begin_large_file: skipping excluded path {:?}",
                metadata.rel_path
            );
            return Ok(());
        }
        // Validate untrusted transfer geometry BEFORE touching the disk or
        // allocating per-chunk bookkeeping.
        if metadata.size > MAX_LARGE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "large file {:?} size {} B exceeds MAX_LARGE_FILE_BYTES {} B",
                    metadata.rel_path, metadata.size, MAX_LARGE_FILE_BYTES
                ),
            ));
        }
        let expected_chunks = metadata
            .size
            .div_ceil(FILE_CHUNK_SIZE as u64);
        if total_chunks as u64 != expected_chunks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "large file {:?} total_chunks {} does not match size {} B (expected {})",
                    metadata.rel_path, total_chunks, metadata.size, expected_chunks
                ),
            ));
        }
        let available = crate::common::available_disk_space(&self.root).map_err(|e| {
            io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "large file {:?}: cannot determine free disk space: {e}",
                    metadata.rel_path
                ),
            )
        })?;
        if available < metadata.size {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "insufficient disk space for large file {:?}: {} B available, {} B required",
                    metadata.rel_path, available, metadata.size
                ),
            ));
        }
        let safe = SafeRoot::open(&self.root)?;

        // Resurrection guard (same policy as apply_bundle): veto the stream
        // setup when a covering tombstone beats the comparand.
        if let Some(tomb_path) =
            self.veto_for(&metadata.rel_path, action_ms, metadata.modified_ms)
        {
            log::warn!(
                "begin_large_file: vetoing {:?} (covering tombstone {:?} beats {} {})",
                metadata.rel_path,
                tomb_path,
                if action_ms.is_some() { "live action" } else { "incoming mtime" },
                action_ms.unwrap_or(metadata.modified_ms),
            );
            return Ok(());
        }
        if is_symlink_path(&safe, &rp)
            .map_err(|e| map_create_err(e, "check target"))?
        {
            warn!(
                "begin_large_file: ignoring {:?}: path contains a symlink",
                metadata.rel_path
            );
            return Ok(());
        }
        self.admit_record(&metadata.rel_path, action_ms, metadata.modified_ms);
        self.flush_ledger();

        if let Some(parent) = rp.parent() {
            safe.create_dir_all(&parent)
                .map_err(|e| map_create_err(e, "create parent"))?;
        }

        // Per-path staging file (see `staging_path`). Never shared with a
        // sibling transfer, so this begin's truncate/set_len cannot touch
        // another transfer's bytes.
        let Some(tmp_rel) = staging_rel(&rp) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid staging path",
            ));
        };
        if let Some(p) = tmp_rel.parent() {
            safe.create_dir_all(&p)
                .map_err(|e| map_create_err(e, "create transfers dir"))?;
        }

        {
            let f = safe.open_create_truncate(&tmp_rel)?;
            f.set_len(metadata.size)?;
        }

        {
            let mut sup = self.suppressed.write();
            sup.insert(metadata.rel_path.clone());
            sup.insert(tmp_rel.as_path().to_path_buf());
        }

        self.in_progress.write().insert(
            metadata.rel_path.clone(),
            LargeFileAssembly {
                tmp_path: tmp_rel,
                total_chunks,
                // Chunk indices are 0..total_chunks; exact final size.
                // Bounded/new after validation: never trust the count for a
                // large up-front allocation.
                received: HashSet::new(),
                expected_hash: metadata.hash,
                dst: rp,
                file_size: metadata.size,
                modified_ms: metadata.modified_ms,
                action_ms,
                base_hash,
                final_hash_pending: None,
            },
        );
        Ok(())
    }

    pub fn receive_large_file_chunk(
        &self,
        path: &PathBuf,
        chunk_index: u32,
        data: &[u8],
    ) -> std::io::Result<ChunkResult> {
        use std::io::{Seek, SeekFrom, Write};

        if self.is_excluded(path) {
            log::debug!("receive_large_file_chunk: skipping excluded path {path:?}");
            return Ok(ChunkResult::Pending);
        }
        let mut map = self.in_progress.write();
        let asm = match map.get_mut(path) {
            Some(a) => a,
            None => {
                warn!("chunk for unknown large file: {path:?}");
                return Ok(ChunkResult::Pending);
            }
        };

        if chunk_index >= asm.total_chunks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "large file chunk_index {chunk_index} out of range (total_chunks={})",
                    asm.total_chunks
                ),
            ));
        }
        if data.len() > FILE_CHUNK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "large file chunk {chunk_index} is {} B, exceeds FILE_CHUNK_SIZE {FILE_CHUNK_SIZE} B",
                    data.len()
                ),
            ));
        }
        let offset = chunk_index as u64 * FILE_CHUNK_SIZE as u64;
        let end = offset.saturating_add(data.len() as u64);
        if offset >= asm.file_size || end > asm.file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "large file chunk_index {chunk_index} (offset {offset}..{end}) exceeds declared size {} B",
                    asm.file_size
                ),
            ));
        }
        let safe = SafeRoot::open(&self.root)?;
        let mut f = safe.open_write_existing(&asm.tmp_path)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;

        asm.received.insert(chunk_index);

        if let Some(hash) = asm.final_hash_pending {
            if asm.received.len() as u32 == asm.total_chunks {
                return Ok(ChunkResult::ReadyToCommit(hash));
            }
        }

        Ok(ChunkResult::Pending)
    }

    pub fn finish_large_file(
        &self,
        path: &PathBuf,
        final_hash: [u8; 32],
    ) -> std::io::Result<FinishResult> {
        if self.is_excluded(path) {
            log::debug!("finish_large_file: skipping excluded path {path:?}");
            self.abort_large_file(path);
            return Ok(FinishResult::Committed);
        }
        {
            let mut map = self.in_progress.write();
            let asm = match map.get_mut(path) {
                Some(a) => a,
                None => {
                    warn!("LargeFileEnd for unknown path: {path:?}");
                    return Ok(FinishResult::Committed);
                }
            };

            if (asm.received.len() as u32) < asm.total_chunks {
                let missing: Vec<u32> = (0..asm.total_chunks)
                    .filter(|i| !asm.received.contains(i))
                    .collect();
                asm.final_hash_pending = Some(final_hash);
                return Ok(FinishResult::MissingChunks(missing));
            }
        }

        self.commit_large_file(path, final_hash)
    }

    pub fn commit_large_file(
        &self,
        path: &PathBuf,
        final_hash: [u8; 32],
    ) -> std::io::Result<FinishResult> {
        if let Some(e) = self.suspended_io_error() {
            return Err(e);
        }
        if self.is_excluded(path) {
            log::debug!("commit_large_file: skipping excluded path {path:?}");
            self.abort_large_file(path);
            return Ok(FinishResult::Committed);
        }
        let asm = match self.in_progress.write().remove(path) {
            Some(a) => a,
            None => {
                warn!("commit_large_file for unknown path: {path:?}");
                return Ok(FinishResult::Committed);
            }
        };
        let outcome = self.commit_large_file_inner(path, &asm, final_hash);
        if outcome.is_err() {
            // Failure consistency: drop this transfer's staging file and
            // release suppression so a partial `.part` can't linger and later
            // watch events for the path aren't ignored forever.
            match SafeRoot::open(&self.root) {
                Ok(safe) => {
                    if let Err(e) = safe.remove_file(&asm.tmp_path) {
                        if e.kind() != io::ErrorKind::NotFound {
                            warn!("commit_large_file: removing tmp for {path:?}: {e}");
                        }
                    }
                }
                Err(e) => warn!("commit_large_file: cannot open root for cleanup: {e}"),
            }
        }
        self.flush_ledger();
        self.schedule_unsuppress(vec![
            path.clone(),
            asm.tmp_path.as_path().to_path_buf(),
        ]);
        outcome
    }

    fn commit_large_file_inner(
        &self,
        path: &PathBuf,
        asm: &LargeFileAssembly,
        final_hash: [u8; 32],
    ) -> std::io::Result<FinishResult> {
        let safe = SafeRoot::open(&self.root)?;

        // Re-check the resurrection guard at commit time: a tombstone may
        // have arrived between LargeFileStart and commit. Veto the write
        // (clean up tmp) instead of recreating a deleted path.
        if let Some(tomb_path) = self.veto_for(path, asm.action_ms, asm.modified_ms) {
            log::warn!(
                "commit_large_file: vetoing {path:?} (covering tombstone {tomb_path:?} beats {} {})",
                if asm.action_ms.is_some() { "live action" } else { "incoming mtime" },
                asm.action_ms.unwrap_or(asm.modified_ms),
            );
            // Owns `asm.tmp_path` exclusively (per-path staging name).
            let _ = safe.remove_file(&asm.tmp_path);
            return Ok(FinishResult::Committed);
        }
        self.admit_record(path, asm.action_ms, asm.modified_ms);
        self.flush_ledger();

        {
            let got = hash_safe_reader(safe.open_read(&asm.tmp_path)?)?;
            if got != final_hash {
                // Only this transfer's own staging file is removed; siblings
                // (e.g. pack-X.idx beside pack-X.pack) are untouched.
                let _ = safe.remove_file(&asm.tmp_path);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("large file hash mismatch for {path:?}"),
                ));
            }
        }

        if is_symlink_path(&safe, &asm.dst)? {
            let _ = safe.remove_file(&asm.tmp_path);
            warn!("commit_large_file: ignoring {path:?}: path contains a symlink");
            return Ok(FinishResult::Committed);
        }

        if !self.policy.read().can_write(path) {
            // Server-wins for read-only path: move a differing local copy to
            // trash, then install the server's file.
            if matches!(safe.kind(&asm.dst)?, Some(EntryKind::File)) {
                let local_hash = hash_file_safe(&safe, &asm.dst);
                if local_hash != Some(final_hash) {
                    self.trash_manager
                        .move_to_trash_rel(path, &self.node_id)
                        .map_err(io::Error::other)?;
                    log::info!(
                        "policy: read-only large file {path:?} diverged — local copy moved to trash"
                    );
                }
            }
        }
        let conflict = {
            let manifest_hash = self.manifest.read().files.get(path).map(|m| m.hash);
            if !self.policy.read().can_write(path) {
                None
            } else if let Some(manifest_hash) = manifest_hash {
                let on_disk_hash = hash_file_safe(&safe, &asm.dst);
                if conflict_needed(manifest_hash, final_hash, asm.base_hash, on_disk_hash) {
                    let unix_secs = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let conflict_rel = conflict_copy_name(path, &self.node_id, unix_secs);
                    match engine_rel(&conflict_rel) {
                        Some(conflict_rp) => {
                            if let Some(p) = conflict_rp.parent() {
                                let _ = safe.create_dir_all(&p);
                            }
                            match safe
                                .read(&asm.dst)
                                .and_then(|bytes| safe.write_atomic(&conflict_rp, &bytes))
                            {
                                Ok(_) => {
                                    log::info!(
                                        "conflict: large file {:?} diverged; \
                                        local copy saved as {:?}",
                                        path,
                                        conflict_rel
                                    );
                                    Some(ConflictInfo {
                                        original_path: path.clone(),
                                        conflict_copy_path: conflict_rel,
                                    })
                                }
                                Err(e) => {
                                    warn!(
                                        "conflict copy failed for large file {:?}: {e}",
                                        path
                                    );
                                    None
                                }
                            }
                        }
                        None => None,
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(parent) = asm.dst.parent() {
            safe.create_dir_all(&parent)
                .map_err(|e| map_create_err(e, "create parent"))?;
        }

        // Moves only this transfer's staging file into place. The staging
        // directory is shared by all transfers and is intentionally never
        // removed here: removing it could race another transfer's
        // create_dir_all in begin_large_file and make its open() fail.
        safe.rename(&asm.tmp_path, &asm.dst)?;

        let (sec, nsec) = mtime_from_ms(asm.modified_ms);
        if let Err(e) = safe.set_mtime(&asm.dst, sec, nsec) {
            warn!("failed to set mtime on large file {:?}: {e}", asm.dst);
        }

        let file_meta = FileMetadata {
            rel_path: path.clone(),
            size: asm.file_size,
            hash: final_hash,
            modified_ms: asm.modified_ms,
            change_sequence: 0,
            is_dir: false,
        };
        self.manifest.write().files.insert(path.clone(), file_meta);
        self.note_synced(path, final_hash);

        if let Some(ci) = conflict {
            Ok(FinishResult::CommittedWithConflict(ci))
        } else {
            Ok(FinishResult::Committed)
        }
    }

    /// Abort one in-progress large-file transfer, removing its staging file
    /// and lifting suppression (§3.5 `LargeFile` abort cleans `transfers/`).
    pub fn abort_large_file(&self, path: &PathBuf) {
        let asm = self.in_progress.write().remove(path);
        if let Some(asm) = asm {
            if let Ok(safe) = SafeRoot::open(&self.root) {
                if let Err(e) = safe.remove_file(&asm.tmp_path) {
                    if e.kind() != io::ErrorKind::NotFound {
                        warn!("abort_large_file: removing tmp for {path:?}: {e}");
                    }
                }
            }
            let tmp_rel = asm.tmp_path.as_path().to_path_buf();
            self.schedule_unsuppress(vec![path.clone(), tmp_rel]);
        }
    }

    pub fn clear_in_progress(&self) {
        let drained: Vec<(PathBuf, LargeFileAssembly)> = {
            let mut map = self.in_progress.write();
            map.drain().collect()
        };
        let mut suppressed = Vec::with_capacity(drained.len() * 2);
        match SafeRoot::open(&self.root) {
            Ok(safe) => {
                for (path, asm) in &drained {
                    if let Err(e) = safe.remove_file(&asm.tmp_path) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            warn!("clear_in_progress: removing tmp for {path:?}: {e}");
                        }
                    }
                    suppressed.push(path.clone());
                    suppressed.push(asm.tmp_path.as_path().to_path_buf());
                }
            }
            Err(e) => {
                warn!("clear_in_progress: cannot open root: {e}");
                for (path, asm) in &drained {
                    suppressed.push(path.clone());
                    suppressed.push(asm.tmp_path.as_path().to_path_buf());
                }
            }
        }
        // Also reclaim any untracked `.part` debris left in `transfers/`; the
        // in-progress map is now empty so every remaining staging file is
        // stale.
        let _ = self.cleanup_stale_staging();
        self.schedule_unsuppress(suppressed);
    }

    /// Catch-up/legacy form of [`SyncEngine::apply_rename_at`] stamped now.
    pub fn apply_rename(&self, from: &PathBuf, to: &PathBuf) -> std::io::Result<()> {
        let node = self.node_id.clone();
        self.apply_rename_at(from, to, now_ms(), &node)
    }

    /// Apply a live rename stamped `action_ms`. The destination is admitted
    /// against tombstones; when vetoed, the moved content is stale and the
    /// source is deleted at `action_ms` instead (as the rename's effect).
    pub fn apply_rename_at(
        &self,
        from: &PathBuf,
        to: &PathBuf,
        action_ms: u64,
        deleter: &str,
    ) -> std::io::Result<()> {
        if let Some(e) = self.suspended_io_error() {
            return Err(e);
        }
        if self.is_excluded(from) || self.is_excluded(to) {
            log::debug!("apply_rename: skipping excluded endpoint: {from:?} → {to:?}");
            return Ok(());
        }
        let Some(from_rp) = engine_rel(from) else {
            warn!("apply_rename: rejected unsafe path: {from:?} → {to:?}");
            return Ok(());
        };
        let Some(to_rp) = engine_rel(to) else {
            warn!("apply_rename: rejected unsafe path: {from:?} → {to:?}");
            return Ok(());
        };
        let safe = SafeRoot::open(&self.root)?;

        if is_symlink_path(&safe, &from_rp)
            .map_err(|e| map_create_err(e, "check rename source"))?
            || is_symlink_path(&safe, &to_rp)
                .map_err(|e| map_create_err(e, "check rename target"))?
        {
            warn!("apply_rename: ignoring {from:?} -> {to:?}: path contains a symlink");
            return Ok(());
        }
        self.clear_synced_prefixes(&[from.clone(), to.clone()]);

        if let Some(tomb_path) = self.veto_for(to, Some(action_ms), 0) {
            log::warn!(
                "apply_rename: {to:?} vetoed by covering tombstone {tomb_path:?}; deleting source {from:?}"
            );
            self.apply_deletes(&[from.clone()], action_ms, deleter)?;
            return Ok(());
        }
        self.admit_record(to, Some(action_ms), 0);
        self.flush_ledger();

        let kind_meta = |p: &Path| -> Option<u64> {
            let rp = engine_rel(p)?;
            safe.metadata(&rp).ok().flatten().map(|m| m.modified_ms)
        };

        let src_kind = safe
            .kind(&from_rp)
            .map_err(|e| map_create_err(e, "check rename source"))?;
        let dst_kind = safe
            .kind(&to_rp)
            .map_err(|e| map_create_err(e, "check rename target"))?;
        if matches!(dst_kind, Some(EntryKind::Symlink)) {
            warn!("apply_rename: ignoring {from:?} -> {to:?}: destination is a symlink");
            return Ok(());
        }
        if matches!(src_kind, Some(EntryKind::Symlink)) {
            warn!("apply_rename: refusing symlink source {from:?}");
            return Ok(());
        }

        if src_kind.is_none() {
            // Idempotent retransmit: source gone. If manifest still holds
            // stale `from`-prefixed keys but `to` already exists on disk,
            // converge the manifest without touching the filesystem.
            if dst_kind.is_some() {
                let pairs: Vec<(PathBuf, PathBuf)> = {
                    let m = self.manifest.read();
                    let mut v = Vec::new();
                    for k in m.files.keys() {
                        if k == from {
                            v.push((k.clone(), to.clone()));
                        } else if let Ok(stripped) = k.strip_prefix(from) {
                            v.push((k.clone(), to.join(stripped)));
                        }
                    }
                    v
                };
                if !pairs.is_empty() {
                    let mut suppressed = Vec::with_capacity(pairs.len() * 2);
                    {
                        let mut m = self.manifest.write();
                        for (old, new) in pairs {
                            if let Some(mut meta) = m.files.remove(&old) {
                                meta.rel_path = new.clone();
                                if meta.is_dir {
                                    if let Some(modified_ms) = kind_meta(&new) {
                                        meta.modified_ms = modified_ms;
                                    }
                                }
                                m.files.insert(new.clone(), meta);
                            }
                            suppressed.push(old);
                            suppressed.push(new);
                        }
                    }
                    {
                        let mut sup = self.suppressed.write();
                        for p in &suppressed {
                            sup.insert(p.clone());
                        }
                    }
                    self.schedule_unsuppress(suppressed);
                }
                self.invalidate_manifest_cache_prefixes(&[from.clone(), to.clone()]);
            } else {
                log::debug!("apply_rename: source absent, skipping: {from:?}");
            }
            return Ok(());
        }

        // Collect every manifest key under `from` (component-wise via
        // strip_prefix, so `a/b` does not match `a/bc`) and remap it under
        // `to`. Includes the top entry itself.
        let pairs: Vec<(PathBuf, PathBuf)> = {
            let m = self.manifest.read();
            let mut v = Vec::new();
            for k in m.files.keys() {
                if k == from {
                    v.push((k.clone(), to.clone()));
                } else if let Ok(stripped) = k.strip_prefix(from) {
                    v.push((k.clone(), to.join(stripped)));
                }
            }
            v
        };

        {
            let mut sup = self.suppressed.write();
            sup.insert(from.clone());
            sup.insert(to.clone());
            for (old, new) in &pairs {
                sup.insert(old.clone());
                sup.insert(new.clone());
            }
        }

        if let Some(parent) = to_rp.parent() {
            safe.create_dir_all(&parent)
                .map_err(|e| map_create_err(e, "rename parent"))?;
        }

        // Idempotent when `dst` already exists (retransmit/race): files
        // overwrite via rename; a failing dir-onto-dir rename still
        // converges via the manifest remap below instead of erroring.
        let rename_result = safe.rename(&from_rp, &to_rp);
        if let Err(e) = rename_result {
            if dst_kind.is_some() || safe.kind(&to_rp)?.is_some() {
                log::warn!("apply_rename: {from:?} → {to:?} rename failed but dst exists, converging manifest: {e}");
            } else {
                return Err(e);
            }
        }

        {
            let mut suppressed = Vec::with_capacity(pairs.len() * 2 + 2);
            suppressed.push(from.clone());
            suppressed.push(to.clone());
            {
                let mut m = self.manifest.write();
                for (old, new) in pairs {
                    if let Some(mut meta) = m.files.remove(&old) {
                        meta.rel_path = new.clone();
                        // Refresh dir/file mtime from disk after the move.
                        if let Some(modified_ms) = kind_meta(&new) {
                            meta.modified_ms = modified_ms;
                        }
                        m.files.insert(new.clone(), meta);
                    }
                    suppressed.push(old);
                    suppressed.push(new);
                }
            }
            // Deduplicate before scheduling (pairs already include from/to).
            suppressed.sort();
            suppressed.dedup();

            log::info!("apply_rename: {from:?} → {to:?}");
            self.schedule_unsuppress(suppressed);
        }
        // The old paths no longer exist; drop their cache entries so a
        // restart rescan does not report them as fresh deletions.
        self.invalidate_manifest_cache_prefixes(&[from.clone(), to.clone()]);
        Ok(())
    }

    pub fn apply_deletes(
        &self,
        paths: &[PathBuf],
        deleted_at_ms: u64,
        deleter: &str,
    ) -> std::io::Result<usize> {
        if let Some(e) = self.suspended_io_error() {
            return Err(e);
        }
        let safe = SafeRoot::open(&self.root)?;
        let mut removed = Vec::with_capacity(paths.len() * 2);
        let mut count = 0usize;
        // Stage tombstone data in memory; persist once at the end.
        // One entry per input path at most.
        let mut tombstones: Vec<(PathBuf, Option<String>, Option<u64>)> =
            Vec::with_capacity(paths.len());

        let outcome = if paths.len() > 1 {
            match self.try_apply_deletes_batch(
                &safe,
                paths,
                deleted_at_ms,
                &mut removed,
                &mut count,
                &mut tombstones,
            ) {
                Ok(true) => Ok(()),
                Ok(false) => self.apply_deletes_inner(
                    &safe,
                    paths,
                    deleted_at_ms,
                    &mut removed,
                    &mut count,
                    &mut tombstones,
                ),
                Err(e) => Err(e),
            }
        } else {
            self.apply_deletes_inner(
                &safe,
                paths,
                deleted_at_ms,
                &mut removed,
                &mut count,
                &mut tombstones,
            )
        };

        // Persist tombstones for whatever was processed (even on a partial
        // failure) and release delete-suppression so later events aren't lost.
        if !tombstones.is_empty() {
            self.ledger_mut(|l| {
                for (path, prev_hash, prev_mtime_ms) in tombstones {
                    l.record(
                        path,
                        deleted_at_ms,
                        deleter.to_string(),
                        prev_hash,
                        prev_mtime_ms,
                    );
                }
                true
            });
            self.flush_ledger();
        }

        removed.sort();
        removed.dedup();
        self.clear_synced_prefixes(paths);
        self.schedule_unsuppress_deletes(removed);
        outcome.map(|()| count)
    }

    /// Fast path for multi-path deletes consisting only of regular files /
    /// missing paths. Returns `Ok(false)` when the generic per-path
    /// implementation is required (a directory, manifested directory, or a
    /// manifest child under a non-directory input path). Preflight performs
    /// no mutations; on `Ok(true)` every effect is applied once.
    #[allow(clippy::too_many_arguments)]
    fn try_apply_deletes_batch(
        &self,
        safe: &SafeRoot,
        paths: &[PathBuf],
        deleted_at_ms: u64,
        removed: &mut Vec<PathBuf>,
        count: &mut usize,
        tombstones: &mut Vec<(PathBuf, Option<String>, Option<u64>)>,
    ) -> std::io::Result<bool> {
        struct Candidate {
            rel: PathBuf,
            prev_hash: Option<String>,
            prev_mtime_ms: Option<u64>,
            protected: bool,
        }

        // Preflight pass (no mutations).
        let mut symlinks: Vec<RelPath> = Vec::new();
        let mut candidates: Vec<Candidate> = Vec::with_capacity(paths.len());
        for rel in paths {
            let Some(rel_rp) = engine_rel(rel) else {
                continue;
            };
            if self.is_excluded(rel) {
                log::debug!("apply_deletes: skipping excluded path {rel:?}");
                continue;
            }
            match safe.kind(&rel_rp)? {
                Some(EntryKind::Symlink) => symlinks.push(rel_rp),
                Some(EntryKind::Dir) => return Ok(false),
                _ => candidates.push(Candidate {
                    rel: rel.clone(),
                    prev_hash: None,
                    prev_mtime_ms: None,
                    protected: false,
                }),
            }
        }

        // Any manifested directory or manifest key under a candidate requires
        // the generic subtree-aware implementation.
        {
            let m = self.manifest.read();
            let candidate_set: HashSet<PathBuf> =
                candidates.iter().map(|c| c.rel.clone()).collect();
            for c in &mut candidates {
                match m.files.get(&c.rel) {
                    Some(meta) if meta.is_dir => return Ok(false),
                    Some(meta) => {
                        c.prev_hash = Some(crate::hex(&meta.hash));
                        c.prev_mtime_ms = Some(meta.modified_ms);
                    }
                    None => {}
                }
            }
            if !candidate_set.is_empty() {
                for k in m.files.keys() {
                    let mut ancestor = k.parent();
                    while let Some(a) = ancestor {
                        if !a.as_os_str().is_empty() && candidate_set.contains(a) {
                            return Ok(false);
                        }
                        ancestor = a.parent();
                    }
                }
            }
        }
        {
            let ledger = self.ledger.read();
            for c in &mut candidates {
                let alive = ledger.alive_since(&c.rel);
                c.protected = alive > 0 && alive >= deleted_at_ms;
            }
        }

        // Unprotected paths move to trash in one index load/save. Protected
        // paths are kept (no trash move / manifest removal / suppression) but
        // still counted and tombstoned, matching the generic path.
        let protected_count = candidates.iter().filter(|c| c.protected).count();
        if protected_count > 0 {
            log::info!(
                "apply_deletes: keeping {} live-recreated path(s) (action newer than delete @{})",
                protected_count,
                deleted_at_ms
            );
        }
        let to_trash: Vec<PathBuf> = candidates
            .iter()
            .filter(|c| !c.protected)
            .map(|c| c.rel.clone())
            .collect();
        if !to_trash.is_empty() {
            self.trash_manager
                .move_to_trash_rel_batch(&to_trash, &self.node_id)
                .map_err(io::Error::other)?;
        }
        for rel_rp in &symlinks {
            let _ = safe.remove_file(rel_rp);
        }

        // All fallible filesystem work succeeded; apply metadata effects.
        let mut unprotected: Vec<PathBuf> = Vec::new();
        {
            let mut sup = self.suppressed_deletes.write();
            for c in &candidates {
                if !c.protected {
                    sup.insert(c.rel.clone());
                    unprotected.push(c.rel.clone());
                    removed.push(c.rel.clone());
                }
            }
        }
        if !unprotected.is_empty() {
            let mut m = self.manifest.write();
            for rel in &unprotected {
                m.files.remove(rel);
            }
        }
        let mut removed_manifest: HashSet<PathBuf> = HashSet::new();
        for c in &candidates {
            let (prev_hash, prev_mtime_ms) = if c.protected {
                (c.prev_hash.clone(), c.prev_mtime_ms)
            } else if removed_manifest.insert(c.rel.clone()) {
                (c.prev_hash.clone(), c.prev_mtime_ms)
            } else {
                // Duplicate input path: manifest entry was already removed.
                (None, None)
            };
            tombstones.push((c.rel.clone(), prev_hash, prev_mtime_ms));
            *count += 1;
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_deletes_inner(
        &self,
        safe: &SafeRoot,
        paths: &[PathBuf],
        deleted_at_ms: u64,
        removed: &mut Vec<PathBuf>,
        count: &mut usize,
        tombstones: &mut Vec<(PathBuf, Option<String>, Option<u64>)>,
    ) -> std::io::Result<()> {
        for rel in paths {
            let Some(rel_rp) = engine_rel(rel) else {
                continue;
            };
            if self.is_excluded(rel) {
                log::debug!("apply_deletes: skipping excluded path {rel:?}");
                continue;
            }
            let kind = safe.kind(&rel_rp)?;
            if matches!(kind, Some(EntryKind::Symlink)) {
                // Engine never follows/trashes symlinks; remove the link itself
                // without tombstoning its target.
                let _ = safe.remove_file(&rel_rp);
                continue;
            }

            // Collect the top path plus every manifest child under it
            // (component-wise: `a/b` must not match `a/bc`) BEFORE removal,
            // so delete-suppression covers the whole subtree recursively.
            // Only paths that are (or may be) directories need the full
            // manifest key scan; a known regular file's subtree is just
            // itself.
            let subtree: Vec<PathBuf> = {
                let m = self.manifest.read();
                let entry = m.files.get(rel);
                let manifest_entry_is_dir = entry.is_some_and(|e| e.is_dir);
                let manifest_lookup_is_none = entry.is_none();
                let is_dir = kind == Some(EntryKind::Dir)
                    || manifest_entry_is_dir
                    || (kind.is_none() && manifest_lookup_is_none);
                // Single-file deletes are the common case; 8 avoids the
                // first reallocs without over-reserving huge manifests.
                let mut v = Vec::with_capacity(8);
                v.push(rel.clone());
                if is_dir {
                    for k in m.files.keys() {
                        if k != rel {
                            if let Ok(stripped) = k.strip_prefix(rel) {
                                let _ = stripped;
                                v.push(k.clone());
                            }
                        }
                    }
                }
                v
            };

            // Live-action guard: a path whose live action is at least as new
            // as this delete was recreated after the delete was issued. It is
            // kept, and the delete only removes what it is newer than.
            let protected: HashSet<PathBuf> = {
                let ledger = self.ledger.read();
                subtree
                    .iter()
                    .filter(|p| {
                        let at = ledger.alive_since(p);
                        at > 0 && at >= deleted_at_ms
                    })
                    .cloned()
                    .collect()
            };

            // Snapshot manifest info BEFORE removal for the tombstone.
            let (prev_hash, prev_mtime_ms) = self
                .manifest
                .read()
                .files
                .get(rel)
                .map(|m| (Some(crate::hex(&m.hash)), Some(m.modified_ms)))
                .unwrap_or((None, None));

            if kind == Some(EntryKind::Dir) && self.dir_has_excluded_descendant(safe, &rel_rp) {
                warn!(
                    "apply_deletes: skipping directory {rel:?} — contains excluded descendant(s)"
                );
                continue;
            }
            if protected.is_empty() {
                {
                    let mut sup = self.suppressed_deletes.write();
                    for p in &subtree {
                        sup.insert(p.clone());
                        removed.push(p.clone());
                    }
                }
                if kind == Some(EntryKind::Dir) {
                    self.trash_manager
                        .move_to_trash_rel(rel, &self.node_id)
                        .map_err(io::Error::other)?;
                    let mut m = self.manifest.write();
                    for child in &subtree {
                        m.files.remove(child);
                    }
                } else {
                    self.trash_manager
                        .move_to_trash_rel(rel, &self.node_id)
                        .map_err(io::Error::other)?;
                    self.manifest.write().files.remove(rel);
                }
            } else {
                log::info!(
                    "apply_deletes: keeping {} live-recreated path(s) under {:?} (action newer than delete @{})",
                    protected.len(),
                    rel,
                    deleted_at_ms
                );
                let mut targets: Vec<PathBuf> = subtree
                    .iter()
                    .filter(|p| !protected.contains(*p))
                    .cloned()
                    .collect();
                targets.sort_by_key(|p| p.components().count());
                let mut gone: Vec<PathBuf> = Vec::new();
                for target in targets {
                    if gone.iter().any(|g| target.starts_with(g)) {
                        continue;
                    }
                    let target_is_dir = match engine_rel(&target) {
                        Some(rp) => safe.kind(&rp)? == Some(EntryKind::Dir),
                        None => false,
                    };
                    if target_is_dir
                        && protected.iter().any(|q| q != &target && q.starts_with(&target))
                    {
                        continue;
                    }
                    self.suppressed_deletes.write().insert(target.clone());
                    removed.push(target.clone());
                    self.trash_manager
                        .move_to_trash_rel(&target, &self.node_id)
                        .map_err(io::Error::other)?;
                    self.manifest
                        .write()
                        .files
                        .retain(|k, _| !k.starts_with(&target));
                    gone.push(target);
                }
            }

            // Record ALWAYS, even when the file was absent on disk and no
            // manifest entry existed (fixes the silent-absent gap: the peer
            // may still hold the file and would otherwise resurrect it).
            // `record` ignores the tombstone when a newer live action exists.
            tombstones.push((rel.clone(), prev_hash, prev_mtime_ms));
            *count += 1;
        }
        Ok(())
    }

    /// True when any filesystem entry beneath `dir` currently matches an
    /// exclusion rule (used to avoid trashing excluded descendants when a
    /// remote delete targets their parent directory).
    fn dir_has_excluded_descendant(&self, safe: &SafeRoot, dir: &RelPath) -> bool {
        let exclusions = self.exclusions_snapshot();
        let (entries, _) = safe.walk();
        entries.iter().any(|(rp, _)| {
            let p = rp.as_path();
            p != dir.as_path()
                && p.starts_with(dir.as_path())
                && engine_rel(p).is_some()
                && exclusions.is_excluded(p)
        })
    }

    fn schedule_unsuppress(&self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let sup = self.suppressed.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(SUPPRESSION_SECS));
            let mut set = sup.write();
            for p in &paths {
                set.remove(p);
            }
        });
    }

    fn schedule_unsuppress_deletes(&self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let sup = self.suppressed_deletes.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(SUPPRESSION_SECS));
            let mut set = sup.write();
            for p in &paths {
                set.remove(p);
            }
        });
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_sync_engine_trash.rs"]
mod trash_tests;
