use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot};
use bytehive_core::HttpResponse;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Open a share root safely (no symlinks, absolute, normalized).
pub fn open_safe_root(root: &Path) -> Result<SafeRoot, String> {
    SafeRoot::open(root).map_err(|e| format!("not found: {e}"))
}

/// Parse a UI-supplied relative path into [`RelPath`]. Leading `/` is
/// tolerated for UI compatibility; `.` segments are ignored; `\` is a normal
/// filename character. Rejects `..`, absolute/prefix components, NUL and
/// `.bh_filesync`. Returns `None` for the root (empty path).
pub fn parse_rel(rel: &str) -> Result<Option<RelPath>, String> {
    let raw = rel.trim_start_matches('/');
    let mut parts: Vec<OsString> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("path traversal not allowed".into());
        }
        if part == ".bh_filesync" {
            return Err("not found".into());
        }
        if part.contains('\0') {
            return Err("invalid path".into());
        }
        parts.push(OsString::from(part));
    }
    if parts.is_empty() {
        return Ok(None);
    }
    RelPath::from_os(parts)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn join_rel_path(base: Option<&RelPath>, name: &OsStr) -> Option<RelPath> {
    let mut parts: Vec<OsString> = Vec::new();
    if let Some(base) = base {
        for c in base.as_path().components() {
            if let Component::Normal(p) = c {
                parts.push(p.to_os_string());
            }
        }
    }
    parts.push(name.to_os_string());
    RelPath::from_os(parts).ok()
}

fn join_rel_buf(base: &Path, name: &OsStr) -> PathBuf {
    let mut p = base.to_path_buf();
    p.push(name);
    p
}

/// Parse and verify a relative path against `safe`: every existing component
/// must be non-symlink (intermediate components must be directories).
/// Missing trailing components are allowed (for mkdir/upload/copy targets).
pub fn resolve_rel(safe: &SafeRoot, rel: &str) -> Result<Option<RelPath>, String> {
    let Some(rp) = parse_rel(rel)? else {
        return Ok(None);
    };
    let comps: Vec<OsString> = rp
        .as_path()
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            _ => None,
        })
        .collect();
    let mut prefix: Vec<OsString> = Vec::new();
    for (i, part) in comps.iter().enumerate() {
        prefix.push(part.clone());
        let cur = RelPath::from_os(prefix.clone()).map_err(|e| e.to_string())?;
        match safe.kind(&cur).map_err(|e| e.to_string())? {
            Some(EntryKind::Symlink) => return Err("not found".into()),
            Some(EntryKind::Dir) => {}
            Some(_) if i + 1 < comps.len() => return Err("not found".into()),
            Some(_) => {}
            None => return Ok(Some(rp)),
        }
    }
    Ok(Some(rp))
}

/// Guardrails for zip downloads. A 504 from a reverse proxy almost always
/// means the request buffered for longer than the proxy's timeout, so fail
/// fast with a clear 400 instead of OOMing or hanging.
pub const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
/// Max files inside a single generated zip (pre-scan estimate).
pub const MAX_ZIP_FILE_COUNT: usize = 5_000;
/// Cap for recursive `dir_size` walks so a huge tree can't stall `ls`.
pub const DIR_SIZE_MAX_ENTRIES: usize = 20_000;
/// TTL for background refresh of `cached_dir_size` entries. Hits are valid
/// regardless of age as long as the single-level fingerprint still matches;
/// the TTL only marks when a matching entry should be served stale *and*
/// queued for async refresh, bounding staleness from out-of-band
/// (external) filesystem changes without ever returning `size_pending`.
pub const DIR_SIZE_CACHE_TTL: Duration = Duration::from_secs(30);
/// Global entry budget for the background full-tree scan (`scan_tree_into_cache`).
/// Unlike the per-request `DIR_SIZE_MAX_ENTRIES` cap, the background scan has
/// no per-directory limit so small folders are exact; the budget only stops
/// pathological trees (millions of entries) from running forever.
pub const SCAN_TREE_MAX_ENTRIES: usize = 5_000_000;
/// Opportunistic bounds so the cache can't grow without limit.
// Each entry is ~100-200 bytes + path, so even 100k entries is only tens
// of MB. Sized to comfortably hold 10k+ folders without thrashing.
const DIR_SIZE_CACHE_SOFT_CAP: usize = 50_000;
const DIR_SIZE_CACHE_HARD_CAP: usize = 100_000;

/// Cached recursive size for one directory.
#[derive(Debug, Clone)]
pub struct CachedDirSize {
    pub bytes: u64,
    pub count: u64,
    pub max_mtime_secs: i64,
    pub child_count: usize,
    pub computed_at: Instant,
}

/// In-memory cache for recursive directory sizes.
///
/// Keys are absolute paths (as built by `resolve()`); values hold the last
/// full-walk totals plus a single-level fingerprint used for validation.
pub type DirSizeCache = Arc<parking_lot::RwLock<HashMap<PathBuf, CachedDirSize>>>;

/// Create an empty dir-size cache.
pub fn new_dir_size_cache() -> DirSizeCache {
    Arc::new(parking_lot::RwLock::new(HashMap::new()))
}

/// Single-level fingerprint: `(max_mtime_secs, child_count)` over the
/// directory itself plus its immediate children (skipping `.bh_filesync`).
///
/// `None` when the directory can't be listed.
fn fingerprint_dir(path: &Path) -> Option<(i64, usize)> {
    let safe = SafeRoot::open(path).ok()?;
    let mut max_mtime: i64 = safe.root_metadata().ok().map(|m| m.mtime_s).unwrap_or(0);
    let entries = safe.read_dir_root().ok()?;
    let mut child_count: usize = 0;
    for entry in entries {
        if entry.name.to_string_lossy() == ".bh_filesync" {
            continue;
        }
        if entry.kind == EntryKind::Symlink {
            continue;
        }
        child_count += 1;
        if let Some(child) = join_rel_path(None, &entry.name) {
            if let Ok(Some(meta)) = safe.metadata(&child) {
                let s = meta.mtime_s;
                if s > max_mtime {
                    max_mtime = s;
                }
            }
        }
    }
    Some((max_mtime, child_count))
}

/// Cached variant of [`dir_size`].
///
/// Fast path is a single-level `read_dir` fingerprint; on fingerprint match
/// the cached totals are returned without walking the tree, regardless of
/// entry age (`computed_at` is kept for diagnostics and eviction ordering
/// only). On fingerprint mismatch the full [`dir_size`] walk runs and the
/// cache is updated. External (out-of-band) changes that leave the
/// single-level fingerprint unchanged stay stale until explicit
/// [`invalidate_dir_cache`] or a TTL-triggered background refresh (see
/// [`dir_size_cache_is_stale`]).
/// Thread-safe with short lock scopes (clone under read, compute outside).
pub fn cached_dir_size(path: &Path, max_entries: usize, cache: &DirSizeCache) -> (u64, u64) {
    let Some((cur_max, cur_count)) = fingerprint_dir(path) else {
        return dir_size(path, max_entries);
    };

    // Short read-locked lookup; clone the totals and drop the guard before
    // any expensive work. Hit iff fingerprint matches — no TTL check, so
    // revisits after the TTL still hit instead of forcing a rewalk.
    let hit = {
        let guard = cache.read();
        guard
            .get(path)
            .filter(|e| e.child_count == cur_count && e.max_mtime_secs == cur_max)
            .map(|e| (e.bytes, e.count))
    };
    if let Some(v) = hit {
        return v;
    }

    let (bytes, count) = dir_size(path, max_entries);
    // Re-fingerprint after the walk so the stored fingerprint reflects the
    // state the totals were computed from.
    let (fp_max, fp_count) = fingerprint_dir(path).unwrap_or((cur_max, cur_count));
    {
        let mut guard = cache.write();
        // Opportunistic bound: evict oldest-first down to the soft cap so
        // the cache can't grow without limit. Eviction runs *before* the
        // insert so the just-computed entry is never evicted. `computed_at`
        // is only used for oldest-first ordering — never for hit validity.
        if guard.len() >= DIR_SIZE_CACHE_SOFT_CAP {
            let mut oldest: Vec<(PathBuf, Instant)> = guard
                .iter()
                .map(|(k, e)| (k.clone(), e.computed_at))
                .collect();
            oldest.sort_by_key(|(_, t)| *t);
            let to_remove = guard.len().saturating_sub(DIR_SIZE_CACHE_SOFT_CAP) + 1;
            for (k, _) in oldest.into_iter().take(to_remove) {
                guard.remove(&k);
            }
        }
        guard.insert(
            path.to_path_buf(),
            CachedDirSize {
                bytes,
                count,
                max_mtime_secs: fp_max,
                child_count: fp_count,
                computed_at: Instant::now(),
            },
        );
    }
    (bytes, count)
}

/// Non-blocking cache lookup: fingerprint + read-lock hit only.
///
/// Returns `Some((bytes, count))` when a cached entry matches the
/// directory's current single-level fingerprint, regardless of entry age.
/// Never walks the tree and never writes to the cache — safe to call on the
/// request path (`handle_ls` / `handle_detect`). A fingerprint-matching
/// entry always hits (never `size_pending`), even when older than
/// [`DIR_SIZE_CACHE_TTL`]; callers use [`dir_size_cache_is_stale`] to decide
/// whether to also queue a background refresh.
pub fn cached_dir_size_fast(path: &Path, cache: &DirSizeCache) -> Option<(u64, u64)> {
    let (cur_max, cur_count) = fingerprint_dir(path)?;
    let guard = cache.read();
    guard
        .get(path)
        .filter(|e| e.child_count == cur_count && e.max_mtime_secs == cur_max)
        .map(|e| (e.bytes, e.count))
}

/// Returns `true` when the cached entry for `path` exists but is older than
/// [`DIR_SIZE_CACHE_TTL`].
///
/// Handlers serve the stale totals immediately (still a hit — never
/// `size_pending`) and queue a background refresh via the existing fill
/// thread path (`scan_tree_into_cache`). Returns `false` for fresh entries
/// and for missing entries (missing entries use the normal miss fill).
pub fn dir_size_cache_is_stale(path: &Path, cache: &DirSizeCache) -> bool {
    let guard = cache.read();
    guard
        .get(path)
        .map(|e| e.computed_at.elapsed() >= DIR_SIZE_CACHE_TTL)
        .unwrap_or(false)
}

/// Returns `true` when no fresh cached size exists for `path`.
///
/// Convenience wrapper over [`cached_dir_size_fast`]: `true` means the
/// caller should report `size_pending: true` (with zero sizes for compat)
/// and let the background scan / on-demand fill populate the entry.
pub fn dir_size_pending(path: &Path, cache: &DirSizeCache) -> bool {
    cached_dir_size_fast(path, cache).is_none()
}

/// Insert a batch of scanned entries, applying the same soft/hard cap
/// eviction policy as [`cached_dir_size`].
///
/// Eviction runs *before* the batch insert and is oldest-first by
/// `computed_at`, so just-scanned entries are never evicted by their own
/// batch. Sized to comfortably hold 10k+ folders (50k soft / 100k hard).
fn insert_cached_batch(cache: &DirSizeCache, batch: Vec<(PathBuf, CachedDirSize)>) {
    if batch.is_empty() {
        return;
    }
    let mut guard = cache.write();
    // Make room for the whole batch before inserting: evict oldest-first
    // down so post-insert len lands at or below the soft cap when possible.
    // No TTL-based purge — stale-but-fingerprint-matching entries are still
    // valid hits, so only true oldest-first eviction applies.
    if guard.len() + batch.len() > DIR_SIZE_CACHE_SOFT_CAP {
        let mut oldest: Vec<(PathBuf, Instant)> = guard
            .iter()
            .map(|(k, e)| (k.clone(), e.computed_at))
            .collect();
        oldest.sort_by_key(|(_, t)| *t);
        let to_remove = (guard.len() + batch.len()).saturating_sub(DIR_SIZE_CACHE_SOFT_CAP);
        for (k, _) in oldest.into_iter().take(to_remove) {
            guard.remove(&k);
        }
    }
    // Safety net: batch itself larger than the hard cap (pathological
    // tree) — still insert; the next batch/insert will trim oldest-first.
    // Never clear() the whole cache: that would force a thundering-herd
    // rewalk of every folder on next ls.
    for (k, v) in batch {
        // If somehow over hard cap, evict a single oldest entry to keep the
        // bound instead of dropping the just-scanned data.
        if guard.len() >= DIR_SIZE_CACHE_HARD_CAP {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, e)| e.computed_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(k, v);
    }
}

/// Background full-tree scan: populate `cache` for `root` and every
/// subdirectory below it, without blocking any request.
///
/// Performs a single iterative post-order walk (`Vec<(PathBuf, bool)>`
/// visited flag) from `root` with exactly one `read_dir` per directory.
/// Each listing is reused both for the single-level fingerprint
/// (`max_mtime_secs`, `child_count`) and for bottom-up aggregation of
/// `(bytes, count)`, so no second fingerprint IO is needed. `.bh_filesync`
/// is skipped everywhere. There is no per-directory entry cap during
/// aggregation (small folders stay exact); a global
/// [`SCAN_TREE_MAX_ENTRIES`] budget plus the `should_stop` poll bound
/// pathological trees and let callers abort on shutdown.
///
/// `should_stop` is a poll closure (to avoid a `crossbeam-channel`
/// dependency here); pass `Some(&|| shutdown.try_recv().is_ok())` from the
/// `filebrowser-dirsize-scan` thread, or `None` for one-shot background
/// fills. Completed subtrees are still flushed to the cache on early abort.
///
/// Returns the number of directories cached.
pub fn scan_tree_into_cache(
    root: &Path,
    cache: &DirSizeCache,
    should_stop: Option<&dyn Fn() -> bool>,
) -> usize {
    let Ok(safe) = SafeRoot::open(root) else {
        return 0;
    };
    let stopped = || should_stop.map(|f| f()).unwrap_or(false);

    struct Partial {
        file_bytes: u64,
        file_count: u64,
        fp_max: i64,
        fp_count: usize,
        child_dirs: Vec<PathBuf>,
    }

    // Keys are root-relative paths (empty = root); cache keys are the
    // canonical absolute paths built via SafeRoot::abs_path.
    let mut stack: Vec<(PathBuf, bool)> = vec![(PathBuf::new(), false)];
    let mut partials: HashMap<PathBuf, Partial> = HashMap::new();
    let mut done: HashMap<PathBuf, (u64, u64)> = HashMap::new();
    let mut batch: Vec<(PathBuf, CachedDirSize)> = Vec::new();
    let mut seen: usize = 0;
    let mut pops: usize = 0;
    let mut over_budget = false;
    let now = Instant::now();

    while let Some((path, visited)) = stack.pop() {
        pops += 1;
        if pops % 256 == 0 && stopped() {
            log::info!("scan_tree_into_cache aborted by shutdown at {:?}", path);
            break;
        }
        if visited {
            if let Some(info) = partials.remove(&path) {
                let mut bytes = info.file_bytes;
                let mut count = info.file_count;
                for child in &info.child_dirs {
                    if let Some((cb, cc)) = done.get(child) {
                        bytes = bytes.saturating_add(*cb);
                        count += *cc;
                    }
                }
                done.insert(path.clone(), (bytes, count));
                let abs_key = if path.as_os_str().is_empty() {
                    safe.path().to_path_buf()
                } else {
                    match RelPath::new(&path) {
                        Ok(rp) => safe.abs_path(&rp),
                        Err(_) => continue,
                    }
                };
                batch.push((
                    abs_key,
                    CachedDirSize {
                        bytes,
                        count,
                        max_mtime_secs: info.fp_max,
                        child_count: info.fp_count,
                        computed_at: now,
                    },
                ));
            }
            continue;
        }
        if stopped() {
            log::info!("scan_tree_into_cache aborted by shutdown before {:?}", path);
            break;
        }
        let rel_rp = if path.as_os_str().is_empty() {
            None
        } else {
            match RelPath::new(&path) {
                Ok(rp) => Some(rp),
                Err(_) => continue,
            }
        };
        // Single SafeRoot listing per directory; feeds fingerprint + totals.
        let dir_mtime: i64 = match &rel_rp {
            Some(rp) => safe
                .metadata(rp)
                .ok()
                .flatten()
                .map(|m| m.mtime_s)
                .unwrap_or(0),
            None => safe
                .root_metadata()
                .ok()
                .map(|m| m.mtime_s)
                .unwrap_or(0),
        };
        let entries = match &rel_rp {
            Some(rp) => safe.read_dir(rp),
            None => safe.read_dir_root(),
        };
        let Ok(entries) = entries else {
            partials.insert(
                path.clone(),
                Partial {
                    file_bytes: 0,
                    file_count: 0,
                    fp_max: dir_mtime,
                    fp_count: 0,
                    child_dirs: Vec::new(),
                },
            );
            stack.push((path, true));
            continue;
        };
        let mut file_bytes: u64 = 0;
        let mut file_count: u64 = 0;
        let mut fp_max: i64 = dir_mtime;
        let mut fp_count: usize = 0;
        let mut child_dirs: Vec<PathBuf> = Vec::new();
        if !over_budget {
            for entry in entries {
                seen += 1;
                if seen > SCAN_TREE_MAX_ENTRIES {
                    over_budget = true;
                    log::warn!(
                        "scan_tree_into_cache truncated: root={:?} budget={} dirs_so_far={}",
                        root,
                        SCAN_TREE_MAX_ENTRIES,
                        done.len()
                    );
                    break;
                }
                if entry.name.to_string_lossy() == ".bh_filesync"
                    || entry.kind == EntryKind::Symlink
                {
                    continue;
                }
                fp_count += 1;
                let Some(child_rp) = join_rel_path(rel_rp.as_ref(), &entry.name) else {
                    continue;
                };
                let meta = safe.metadata(&child_rp).ok().flatten();
                if let Some(m) = &meta {
                    if m.mtime_s > fp_max {
                        fp_max = m.mtime_s;
                    }
                }
                match entry.kind {
                    EntryKind::Dir => child_dirs.push(join_rel_buf(&path, &entry.name)),
                    EntryKind::File => {
                        file_count += 1;
                        file_bytes =
                            file_bytes.saturating_add(meta.map(|m| m.size).unwrap_or(0));
                    }
                    EntryKind::Symlink | EntryKind::Other => {}
                }
            }
        }
        if over_budget {
            // Budget exhausted: cache this dir as file-only (no further
            // descent) so ancestors still get aggregated totals.
            child_dirs.clear();
        }
        partials.insert(
            path.clone(),
            Partial {
                file_bytes,
                file_count,
                fp_max,
                fp_count,
                child_dirs: child_dirs.clone(),
            },
        );
        stack.push((path, true));
        for child in child_dirs.into_iter().rev() {
            stack.push((child, false));
        }
        if seen % 4096 == 0 && stopped() {
            log::info!("scan_tree_into_cache aborted by shutdown during listing");
            break;
        }
    }

    let n = batch.len();
    insert_cached_batch(cache, batch);
    if over_budget || n == 0 {
        log::info!(
            "scan_tree_into_cache done root={:?} dirs={} entries_seen={} over_budget={}",
            root,
            n,
            seen,
            over_budget
        );
    } else {
        log::info!(
            "scan_tree_into_cache done root={:?} dirs={} entries_seen={}",
            root,
            n,
            seen
        );
    }
    n
}

/// Invalidate cache entries affected by a mutation at `path`.
///
/// Removes the exact entry plus:
/// - descendants (`key.starts_with(path)` — e.g. deleting/renaming a dir
///   invalidates cached sizes inside it), and
/// - ancestors (`path.starts_with(key)` — e.g. a file write changes every
///   parent dir's recursive total).
///
/// Callers pass the mutated absolute path (file or dir); ancestors are
/// purged automatically so handlers only need one call per affected path.
pub fn invalidate_dir_cache(cache: &DirSizeCache, path: &Path) {
    let mut guard = cache.write();
    guard.retain(|k, _| !(k == path || k.starts_with(path) || path.starts_with(k)));
}

pub fn resolve(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let safe = open_safe_root(root)?;
    match resolve_rel(&safe, rel)? {
        Some(rp) => Ok(safe.abs_path(&rp)),
        None => Ok(safe.path().to_path_buf()),
    }
}

fn copy_tree_rel(safe: &SafeRoot, from: &RelPath, to: &RelPath) -> Result<(), String> {
    let meta = safe
        .metadata(from)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("not found: {}", from))?;
    match meta.kind {
        EntryKind::Symlink => return Err("refusing to copy symlink".into()),
        EntryKind::Dir => {
            safe.create_dir_all(to).map_err(|e| e.to_string())?;
            for entry in safe.read_dir(from).map_err(|e| e.to_string())? {
                if entry.kind == EntryKind::Symlink {
                    continue;
                }
                if entry.name.to_string_lossy() == ".bh_filesync" {
                    continue;
                }
                let child_from = join_rel_path(Some(from), &entry.name)
                    .ok_or_else(|| "unsafe child path".to_string())?;
                let child_to = join_rel_path(Some(to), &entry.name)
                    .ok_or_else(|| "unsafe child path".to_string())?;
                copy_tree_rel(safe, &child_from, &child_to)?;
            }
            Ok(())
        }
        _ => {
            if let Some(parent) = to.parent() {
                safe.create_dir_all(&parent).map_err(|e| e.to_string())?;
            }
            let bytes = safe.read(from).map_err(|e| e.to_string())?;
            safe.write_atomic(to, &bytes).map_err(|e| e.to_string())
        }
    }
}

/// Safe root-relative copy (files or directories; symlinks rejected/skipped).
pub fn copy_rel(safe: &SafeRoot, from: &RelPath, to: &RelPath) -> Result<(), String> {
    copy_tree_rel(safe, from, to)
}

pub fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    // Explicit paths (legacy signature): reject symlinks at every level and
    // copy files without following them.
    let src_md = std::fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if src_md.file_type().is_symlink() {
        return Err("refusing to copy symlink".into());
    }
    if !src_md.is_dir() {
        return Err("source is not a directory".into());
    }
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        if ty.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let mut dst_path = dst.to_path_buf();
        dst_path.push(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&src_path, &dst_path)?;
        } else {
            let f = std::fs::File::open(&src_path).map_err(|e| e.to_string())?;
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst_path)
                .map_err(|e| e.to_string())?;
            std::io::copy(&mut &f, &mut out).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn dir_size_rel(safe: &SafeRoot, root_rel: Option<&RelPath>, max_entries: usize) -> (u64, u64) {
    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut seen: usize = 0;
    let mut stack: Vec<Option<RelPath>> = vec![root_rel.cloned()];
    while let Some(dir) = stack.pop() {
        let entries = match &dir {
            Some(rp) => safe.read_dir(rp),
            None => safe.read_dir_root(),
        };
        let Ok(entries) = entries else {
            continue;
        };
        for entry in entries {
            seen += 1;
            if seen > max_entries {
                log::warn!(
                    "dir_size truncated: cap={} bytes_so_far={} files_so_far={}",
                    max_entries,
                    total_bytes,
                    file_count
                );
                return (total_bytes, file_count);
            }
            let name = entry.name.to_string_lossy();
            if name == ".bh_filesync" || entry.kind == EntryKind::Symlink {
                continue;
            }
            let Some(child) = join_rel_path(dir.as_ref(), &entry.name) else {
                continue;
            };
            match entry.kind {
                EntryKind::Dir => stack.push(Some(child)),
                EntryKind::File => {
                    file_count += 1;
                    let len = safe
                        .metadata(&child)
                        .ok()
                        .flatten()
                        .map(|m| m.size)
                        .unwrap_or(0);
                    total_bytes = total_bytes.saturating_add(len);
                }
                EntryKind::Symlink | EntryKind::Other => {}
            }
        }
    }
    (total_bytes, file_count)
}

/// Recursively sum a directory: `(total_bytes, file_count)`.
///
/// Walks with an explicit stack (no recursion depth risk), skips the internal
/// `.bh_filesync` folder and symlinks, and stops after `max_entries`
/// filesystem entries so a huge tree can't stall `ls`. `size` of a directory
/// entry itself is ignored; only file contents count.
pub fn dir_size(path: &Path, max_entries: usize) -> (u64, u64) {
    let Ok(safe) = SafeRoot::open(path) else {
        return (0, 0);
    };
    dir_size_rel(&safe, None, max_entries)
}

/// Extensions where deflate barely shrinks anything (already compressed
/// containers, images, audio/video). Stored (no compression) is much cheaper
/// in CPU while producing almost the same size.
fn is_already_compressed(name: &str) -> bool {
    matches!(
        Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "zip"
            | "gz"
            | "tgz"
            | "bz2"
            | "xz"
            | "7z"
            | "rar"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "avif"
            | "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "webm"
            | "mp3"
            | "ogg"
            | "oga"
            | "flac"
            | "aac"
            | "m4a"
            | "opus"
            | "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
    )
}

fn zip_options_for(name: &str) -> zip::write::SimpleFileOptions {
    let base = zip::write::SimpleFileOptions::default();
    if is_already_compressed(name) {
        base.compression_method(zip::CompressionMethod::Stored)
    } else {
        base.compression_method(zip::CompressionMethod::Deflated)
    }
}

fn search_dir_rel(
    safe: &SafeRoot,
    cur_rel: &Path,
    query: &str,
    max: usize,
    results: &mut Vec<Value>,
) {
    if results.len() >= max {
        return;
    }
    results.reserve(max.saturating_sub(results.len()));
    let cur_rp = if cur_rel.as_os_str().is_empty() {
        None
    } else {
        match RelPath::new(cur_rel) {
            Ok(rp) => Some(rp),
            Err(_) => return,
        }
    };
    let entries = match &cur_rp {
        Some(rp) => safe.read_dir(rp),
        None => safe.read_dir_root(),
    };
    let Ok(entries) = entries else {
        return;
    };
    for entry in entries {
        if results.len() >= max {
            return;
        }
        let name = entry.name.to_string_lossy().to_string();
        if name == ".bh_filesync" || entry.kind == EntryKind::Symlink {
            continue;
        }
        let Some(child_rp) = join_rel_path(cur_rp.as_ref(), &entry.name) else {
            continue;
        };
        let child_rel = join_rel_buf(cur_rel, &entry.name);
        let rel = child_rel.to_string_lossy().to_string();
        let meta = safe.metadata(&child_rp).ok().flatten();
        let is_dir = entry.kind == EntryKind::Dir;

        if name.to_lowercase().contains(query) {
            let (size, total_size, file_count) = if is_dir {
                let (bytes, count) = dir_size_rel(safe, Some(&child_rp), 5_000);
                (bytes, bytes, count)
            } else {
                let s = meta.as_ref().map(|m| m.size).unwrap_or(0);
                (s, s, 1)
            };
            let mtime = meta
                .as_ref()
                .map(|m| m.mtime_s.max(0) as u64)
                .unwrap_or(0);
            results.push(json!({
                "name":       name,
                "path":       rel,
                "is_dir":     is_dir,
                "size":       size,
                "total_size": total_size,
                "file_count": file_count,
                "mtime":      mtime,
                "ext":        extension(&name),
            }));
        }

        if is_dir {
            search_dir_rel(safe, &child_rel, query, max, results);
        }
    }
}

pub fn search_dir(base: &Path, cur: &Path, query: &str, max: usize, results: &mut Vec<Value>) {
    if results.len() >= max {
        return;
    }
    let Ok(safe) = SafeRoot::open(base) else {
        return;
    };
    let cur_rel = cur.strip_prefix(base).unwrap_or(Path::new("")).to_path_buf();
    search_dir_rel(&safe, &cur_rel, query, max, results);
}

pub fn zip_directory(abs: &Path, rel: &str) -> HttpResponse {
    zip_directory_filtered(abs, rel, abs, &|_| true)
}

/// Like [`zip_directory`] but omits entries for which `allow` (receiving the
/// path relative to `filter_root`) returns false. Used to enforce ACL `none`
/// paths in archives.
pub fn zip_directory_filtered(
    abs: &Path,
    _rel: &str,
    filter_root: &Path,
    allow: &dyn Fn(&Path) -> bool,
) -> HttpResponse {
    use std::io::Cursor;

    let start = Instant::now();
    log::info!("zip_directory start path={:?}", abs);
    let safe = match SafeRoot::open(abs) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("zip_directory open {:?} failed: {e}", abs);
            return HttpResponse::bad_request(format!("not a directory: {e}"));
        }
    };
    let base_rel = abs
        .strip_prefix(filter_root)
        .unwrap_or(Path::new(""))
        .to_path_buf();

    // Pre-scan so we can reject absurd selections with a clear 400 instead of
    // buffering gigabytes and tripping a reverse-proxy timeout (504).
    let (total_bytes, file_count) = dir_size_rel(&safe, None, DIR_SIZE_MAX_ENTRIES);
    log::info!(
        "zip_directory scan path={:?} files={} uncompressed_bytes={}",
        abs,
        file_count,
        total_bytes
    );
    if file_count as usize > MAX_ZIP_FILE_COUNT {
        log::warn!(
            "zip_directory rejected path={:?} files={} over limit {}",
            abs,
            file_count,
            MAX_ZIP_FILE_COUNT
        );
        return HttpResponse::bad_request(format!(
            "too many files in folder ({file_count} > {MAX_ZIP_FILE_COUNT} max)"
        ));
    }
    if total_bytes > MAX_ZIP_UNCOMPRESSED_BYTES {
        log::warn!(
            "zip_directory rejected path={:?} bytes={} over limit {}",
            abs,
            total_bytes,
            MAX_ZIP_UNCOMPRESSED_BYTES
        );
        return HttpResponse::bad_request(format!(
            "folder too large to zip ({} > {} limit)",
            total_bytes, MAX_ZIP_UNCOMPRESSED_BYTES
        ));
    }

    let mut buf = Cursor::new(Vec::new());
    let mut files_zipped: u64 = 0;
    let mut bytes_in: u64 = 0;
    let build: Result<(), String> = (|| {
        let mut zip = zip::ZipWriter::new(&mut buf);

        fn add_dir(
            zip: &mut zip::ZipWriter<&mut Cursor<Vec<u8>>>,
            safe: &SafeRoot,
            cur_rel: &Path,
            prefix: &Path,
            base_rel: &Path,
            allow: &dyn Fn(&Path) -> bool,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            let cur_rp = if cur_rel.as_os_str().is_empty() {
                None
            } else {
                Some(RelPath::new(cur_rel).map_err(|e| e.to_string())?)
            };
            let entries = match &cur_rp {
                Some(rp) => safe.read_dir(rp),
                None => safe.read_dir_root(),
            }
            .map_err(|e| {
                let msg = format!("read_dir {}: {e}", cur_rel.display());
                log::error!("zip_directory {msg}");
                msg
            })?;
            for entry in entries {
                // Never bundle the internal sync folder or symlinks.
                if entry.name.to_string_lossy() == ".bh_filesync"
                    || entry.kind == EntryKind::Symlink
                {
                    continue;
                }
                let child_rp = match join_rel_path(cur_rp.as_ref(), &entry.name) {
                    Some(rp) => rp,
                    None => continue,
                };
                let child_rel = join_rel_buf(cur_rel, &entry.name);
                let full_rel = base_rel.join(&child_rel);
                if !allow(&full_rel) {
                    continue;
                }
                let arc = join_rel_buf(prefix, &entry.name);
                let rel_str = arc.to_string_lossy().to_string();
                if entry.kind == EntryKind::Dir {
                    let opts = zip_options_for(&rel_str);
                    zip.add_directory(format!("{rel_str}/"), opts)
                        .map_err(|e| {
                            let msg = format!("add_directory {rel_str}: {e}");
                            log::error!("zip_directory {msg}");
                            msg
                        })?;
                    add_dir(
                        zip,
                        safe,
                        &child_rel,
                        &arc,
                        base_rel,
                        allow,
                        files_zipped,
                        bytes_in,
                    )?;
                } else if entry.kind == EntryKind::File {
                    // Stream from disk via SafeRoot (never follows symlinks).
                    let mut f = safe.open_read(&child_rp).map_err(|e| {
                        let msg = format!("open {}: {e}", rel_str);
                        log::warn!("zip_directory skip {msg}");
                        msg
                    })?;
                    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    let opts = zip_options_for(&rel_str);
                    zip.start_file(&rel_str, opts).map_err(|e| {
                        let msg = format!("start_file {rel_str}: {e}");
                        log::error!("zip_directory {msg}");
                        msg
                    })?;
                    std::io::copy(&mut f, zip).map_err(|e| {
                        let msg = format!("copy {rel_str}: {e}");
                        log::error!("zip_directory {msg}");
                        msg
                    })?;
                    *files_zipped += 1;
                    *bytes_in = bytes_in.saturating_add(len);
                }
            }
            Ok(())
        }

        add_dir(
            &mut zip,
            &safe,
            Path::new(""),
            Path::new(""),
            &base_rel,
            allow,
            &mut files_zipped,
            &mut bytes_in,
        )?;
        zip.finish().map_err(|e| {
            let msg = format!("zip finish: {e}");
            log::error!("zip_directory {msg} path={:?}", abs);
            msg
        })?;
        Ok(())
    })();

    if let Err(e) = build {
        log::error!(
            "zip_directory failed path={:?} files_so_far={} elapsed_ms={} error={}",
            abs,
            files_zipped,
            start.elapsed().as_millis(),
            e
        );
        return HttpResponse::internal_error(format!("zip failed: {e}"));
    }

    let out = buf.into_inner();
    log::info!(
        "zip_directory done path={:?} files={} bytes_in={} bytes_out={} elapsed_ms={}",
        abs,
        files_zipped,
        bytes_in,
        out.len(),
        start.elapsed().as_millis()
    );

    let name = abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());

    HttpResponse {
        status: 200,
        content_type: "application/zip".into(),
        headers: {
            let mut h = HashMap::with_capacity(1);
            h.insert(
                "content-disposition".into(),
                format!("attachment; filename=\"{name}.zip\""),
            );
            h
        },
        body: out,
    }
}

/// Zip several root-relative paths into one archive.
///
/// Each entry keeps its relative path as the name inside the zip, so two
/// files with the same base name in different folders do not collide.
/// Directories are added recursively under their own relative path.
/// The internal `.bh_filesync` folder is always skipped.
///
/// Returns `Err(message)` when the selection is empty, too large, or any
/// entry is missing — callers map this to a 400 response. I/O failures while
/// streaming the zip itself are returned as `Ok(500)` so they are not
/// mistaken for a bad selection.
pub fn zip_paths(root: &Path, rels: &[String]) -> Result<HttpResponse, String> {
    zip_paths_filtered(root, rels, &|_| true)
}

/// Like [`zip_paths`] but omits entries for which `allow` (receiving the
/// root-relative path) returns false.
pub fn zip_paths_filtered(
    root: &Path,
    rels: &[String],
    allow: &dyn Fn(&Path) -> bool,
) -> Result<HttpResponse, String> {
    use std::io::Cursor;

    if rels.is_empty() {
        return Err("no paths selected".into());
    }
    if rels.len() > 500 {
        return Err("too many paths selected (max 500)".into());
    }

    let safe = SafeRoot::open(root).map_err(|e| format!("not found: {e}"))?;
    let mut resolved: Vec<(RelPath, String)> = Vec::with_capacity(rels.len());
    for rel in rels {
        let trimmed = rel.trim_start_matches('/');
        if trimmed == ".bh_filesync" || trimmed.starts_with(".bh_filesync/") {
            return Err("cannot download the internal sync folder".into());
        }
        let rp = match resolve_rel(&safe, rel)? {
            Some(rp) => rp,
            None => return Err(format!("not found: {rel}")),
        };
        let meta = safe
            .metadata(&rp)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("not found: {rel}"))?;
        if meta.kind == EntryKind::Symlink {
            return Err(format!("not found: {rel}"));
        }
        if meta.kind != EntryKind::Dir && meta.kind != EntryKind::File {
            return Err(format!("not found: {rel}"));
        }
        resolved.push((rp, rel.clone()));
    }

    let mut buf = Cursor::new(Vec::new());
    let start = Instant::now();
    log::info!("zip_paths start count={} paths={:?}", resolved.len(), rels);

    // Pre-scan estimate: reject absurd selections with a clear 400 instead of
    // buffering gigabytes and tripping a reverse-proxy timeout (504).
    {
        let mut est_bytes: u64 = 0;
        let mut est_files: u64 = 0;
        for (rp, _rel) in &resolved {
            let meta = safe.metadata(rp).ok().flatten();
            if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
                let (b, c) = dir_size_rel(&safe, Some(rp), DIR_SIZE_MAX_ENTRIES);
                est_bytes = est_bytes.saturating_add(b);
                est_files = est_files.saturating_add(c);
                // Empty dirs contribute nothing; count the dir marker itself
                // so the guard can't be bypassed with thousands of empties.
                if c == 0 {
                    est_files += 1;
                }
            } else {
                est_files += 1;
                est_bytes = est_bytes
                    .saturating_add(meta.as_ref().map(|m| m.size).unwrap_or(0));
            }
            if est_files as usize > MAX_ZIP_FILE_COUNT || est_bytes > MAX_ZIP_UNCOMPRESSED_BYTES {
                break;
            }
        }
        log::info!(
            "zip_paths scan count={} est_files={} est_bytes={}",
            resolved.len(),
            est_files,
            est_bytes
        );
        if est_files as usize > MAX_ZIP_FILE_COUNT {
            log::warn!(
                "zip_paths rejected count={} est_files={} over limit {}",
                resolved.len(),
                est_files,
                MAX_ZIP_FILE_COUNT
            );
            return Err(format!(
                "too many files selected ({est_files} > {MAX_ZIP_FILE_COUNT} max)"
            ));
        }
        if est_bytes > MAX_ZIP_UNCOMPRESSED_BYTES {
            log::warn!(
                "zip_paths rejected count={} est_bytes={} over limit {}",
                resolved.len(),
                est_bytes,
                MAX_ZIP_UNCOMPRESSED_BYTES
            );
            return Err(format!(
                "selection too large to zip ({est_bytes} bytes > {MAX_ZIP_UNCOMPRESSED_BYTES} limit)"
            ));
        }
    }

    let mut files_zipped: u64 = 0;
    let mut bytes_in: u64 = 0;
    let build: Result<(), String> = (|| {
        let mut zip = zip::ZipWriter::new(&mut buf);

        fn add_file(
            zip: &mut zip::ZipWriter<&mut Cursor<Vec<u8>>>,
            safe: &SafeRoot,
            rp: &RelPath,
            arcname: &str,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            // Stream from disk via SafeRoot (never follows symlinks).
            let mut f = safe.open_read(rp).map_err(|e| {
                let msg = format!("open {arcname}: {e}");
                log::warn!("zip_paths skip {msg}");
                msg
            })?;
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            let opts = zip_options_for(arcname);
            zip.start_file(arcname, opts).map_err(|e| {
                let msg = format!("start_file {arcname}: {e}");
                log::error!("zip_paths {msg}");
                msg
            })?;
            std::io::copy(&mut f, zip).map_err(|e| {
                let msg = format!("copy {arcname}: {e}");
                log::error!("zip_paths {msg}");
                msg
            })?;
            *files_zipped += 1;
            *bytes_in = bytes_in.saturating_add(len);
            Ok(())
        }

        fn add_dir_recursive(
            zip: &mut zip::ZipWriter<&mut Cursor<Vec<u8>>>,
            safe: &SafeRoot,
            dir_rp: &RelPath,
            prefix: &str,
            allow: &dyn Fn(&Path) -> bool,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            let entries = safe.read_dir(dir_rp).map_err(|e| {
                let msg = format!("read_dir {prefix}: {e}");
                log::error!("zip_paths {msg}");
                msg
            })?;
            for entry in entries {
                let name = entry.name.to_string_lossy().to_string();
                if name == ".bh_filesync" || entry.kind == EntryKind::Symlink {
                    continue;
                }
                let Some(child_rp) = join_rel_path(Some(dir_rp), &entry.name) else {
                    continue;
                };
                if !allow(child_rp.as_path()) {
                    continue;
                }
                let arcname = format!("{prefix}/{name}");
                if entry.kind == EntryKind::Dir {
                    let opts = zip_options_for(&arcname);
                    zip.add_directory(format!("{arcname}/"), opts)
                        .map_err(|e| {
                            let msg = format!("add_directory {arcname}: {e}");
                            log::error!("zip_paths {msg}");
                            msg
                        })?;
                    add_dir_recursive(
                        &mut *zip,
                        safe,
                        &child_rp,
                        &arcname,
                        allow,
                        files_zipped,
                        bytes_in,
                    )?;
                } else if entry.kind == EntryKind::File {
                    add_file(&mut *zip, safe, &child_rp, &arcname, files_zipped, bytes_in)?;
                }
            }
            Ok(())
        }

        for (rp, rel) in &resolved {
            if !allow(rp.as_path()) {
                continue;
            }
            let arcname = rel.trim_start_matches('/').to_string();
            let meta = safe.metadata(rp).map_err(|e| e.to_string())?;
            if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
                let opts = zip_options_for(&arcname);
                zip.add_directory(format!("{arcname}/"), opts)
                    .map_err(|e| {
                        let msg = format!("add_directory {arcname}: {e}");
                        log::error!("zip_paths {msg}");
                        msg
                    })?;
                add_dir_recursive(
                    &mut zip,
                    &safe,
                    rp,
                    &arcname,
                    allow,
                    &mut files_zipped,
                    &mut bytes_in,
                )?;
            } else {
                add_file(&mut zip, &safe, rp, &arcname, &mut files_zipped, &mut bytes_in)?;
            }
        }
        zip.finish().map_err(|e| {
            let msg = format!("zip finish: {e}");
            log::error!("zip_paths {msg}");
            msg
        })?;
        Ok(())
    })();

    if let Err(e) = build {
        log::error!(
            "zip_paths failed count={} files_so_far={} elapsed_ms={} error={}",
            resolved.len(),
            files_zipped,
            start.elapsed().as_millis(),
            e
        );
        // open/read failures for individual entries are client-visible (400),
        // zip-stream failures already logged above; surface as 500 via caller.
        // zip_paths returns Err -> caller maps to 400, so only return Err for
        // selection problems; stream failures become Ok(500) here.
        return Ok(HttpResponse::internal_error(format!("zip failed: {e}")));
    }

    let out = buf.into_inner();
    log::info!(
        "zip_paths done count={} files={} bytes_in={} bytes_out={} elapsed_ms={}",
        resolved.len(),
        files_zipped,
        bytes_in,
        out.len(),
        start.elapsed().as_millis()
    );

    Ok(HttpResponse {
        status: 200,
        content_type: "application/zip".into(),
        headers: {
            let mut h = HashMap::with_capacity(1);
            h.insert(
                "content-disposition".into(),
                "attachment; filename=\"multi-download.zip\"".to_string(),
            );
            h
        },
        body: out,
    })
}

/// Cache key for a root-relative path without touching the filesystem.
pub fn cache_key(root: &Path, rel: &Path) -> PathBuf {
    let mut p = root.to_path_buf();
    for c in rel.components() {
        if let Component::Normal(part) = c {
            p.push(part);
        }
    }
    p
}

pub fn extension(name: &str) -> &str {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
}

pub fn mime_for_file(path: &str) -> &'static str {
    match Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "tiff" | "tif" => "image/tiff",
        "avif" => "image/avif",

        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "ogv" => "video/ogg",

        "mp3" => "audio/mpeg",
        "ogg" | "oga" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "m4a" => "audio/mp4",
        "opus" => "audio/opus",

        "txt" | "md" | "rst" | "ini" | "cfg" | "conf" | "env" | "gitignore" | "log" | "csv" => {
            "text/plain; charset=utf-8"
        }
        "html" | "htm" => "text/html; charset=utf-8",
        "css" | "scss" | "sass" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" | "jsx" => "application/javascript; charset=utf-8",
        "ts" | "tsx" | "mts" => "application/typescript; charset=utf-8",
        "json" | "jsonc" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "yml" | "yaml" => "text/yaml; charset=utf-8",
        "toml" => "application/toml; charset=utf-8",
        "rs" | "py" | "go" | "java" | "c" | "cpp" | "h" | "hpp" | "cs" | "rb" | "php" | "sh"
        | "bash" | "zsh" | "sql" | "kt" | "swift" | "lua" | "r" | "pl" | "ex" | "exs" | "hs"
        | "scala" | "proto" | "graphql" | "gql" | "tf" | "hcl" | "nix" | "vue" | "svelte" => {
            "text/plain; charset=utf-8"
        }

        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "bz2" => "application/x-bzip2",
        "xz" => "application/x-xz",
        "7z" => "application/x-7z-compressed",
        "rar" => "application/x-rar-compressed",

        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod dir_size_cache_tests {
    use super::*;
    use std::fs;
    use std::time::Duration;

    fn write_file(path: &Path, contents: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn cache_hit_avoids_rewalk_until_invalidated() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let sub = root.join("sub");
        write_file(&sub.join("file.txt"), b"hello");

        let cache = new_dir_size_cache();
        let (b1, c1) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!((b1, c1), (5, 1));
        assert!(cache.read().contains_key(&root));

        // Mutate nested content out-of-band. The top-level fingerprint
        // (immediate child dir mtime + child count) is unchanged, so the
        // second call must be a hit returning stale totals without rewalking.
        write_file(
            &sub.join("file.txt"),
            b"hello world, much longer content here",
        );
        let (b2, c2) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!((b2, c2), (5, 1), "expected stale hit before invalidation");

        // Explicit invalidation (as mutation handlers do) purges the root
        // entry via the ancestor rule, so the next call rewalks.
        invalidate_dir_cache(&cache, &sub.join("file.txt"));
        assert!(!cache.read().contains_key(&root));
        let (b3, c3) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!(c3, 1);
        assert!(b3 > b1, "expected rewalk after invalidation: {b3} > {b1}");
        let _ = c2;
    }

    #[test]
    fn new_file_changes_fingerprint_and_misses() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        write_file(&root.join("a.txt"), b"12345");

        let cache = new_dir_size_cache();
        let (b1, c1) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!((b1, c1), (5, 1));

        // New immediate child changes child_count => automatic miss, no
        // explicit invalidation needed.
        write_file(&root.join("b.txt"), b"abcdef");
        let (b2, c2) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!(c2, 2);
        assert_eq!(b2, 11);
    }

    #[test]
    fn subtree_purge_removes_descendants_and_ancestors() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let sub = root.join("sub");
        let nested = sub.join("nested");
        write_file(&nested.join("f.txt"), b"data");

        let cache = new_dir_size_cache();
        let _ = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        let _ = cached_dir_size(&sub, DIR_SIZE_MAX_ENTRIES, &cache);
        let _ = cached_dir_size(&nested, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!(cache.read().len(), 3);

        // Invalidating the middle dir must purge its subtree (nested) and
        // its ancestors (root) via the bidirectional prefix rule.
        invalidate_dir_cache(&cache, &sub);
        assert!(cache.read().is_empty());

        // Repopulate, then invalidating a leaf file purges ancestors too.
        let _ = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        let _ = cached_dir_size(&sub, DIR_SIZE_MAX_ENTRIES, &cache);
        invalidate_dir_cache(&cache, &nested.join("f.txt"));
        assert!(!cache.read().contains_key(&root));
        assert!(!cache.read().contains_key(&sub));
    }

    #[test]
    fn stale_after_ttl_still_hits_and_queues_refresh() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        write_file(&root.join("a.txt"), b"12345");

        let cache = new_dir_size_cache();
        let (b1, _) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!(b1, 5);
        assert!(!dir_size_cache_is_stale(&root, &cache));

        // Age the entry past the TTL; fingerprint still matches so both the
        // blocking and fast paths must still hit (never size_pending).
        {
            let mut guard = cache.write();
            if let Some(e) = guard.get_mut(&root) {
                e.computed_at = Instant::now() - DIR_SIZE_CACHE_TTL - Duration::from_secs(1);
            }
        }
        assert!(dir_size_cache_is_stale(&root, &cache));
        // Fast path still hits despite age.
        assert_eq!(cached_dir_size_fast(&root, &cache), Some((5, 1)));
        assert!(!dir_size_pending(&root, &cache));
        // Blocking path still hits without rewalking (same totals).
        write_file(&root.join("a.txt"), b"12345");
        let (b2, c2) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!((b2, c2), (5, 1));
        // Entry stays stale-aged until a background refresh rescans it.
        assert!(dir_size_cache_is_stale(&root, &cache));
    }

    #[test]
    fn fresh_entry_is_not_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        write_file(&root.join("a.txt"), b"12345");

        let cache = new_dir_size_cache();
        let _ = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert!(!dir_size_cache_is_stale(&root, &cache));
        // Missing entry is not "stale" — it is a genuine miss for fill.
        let missing = tmp.path().join("does-not-exist");
        assert!(!dir_size_cache_is_stale(&missing, &cache));
    }

    #[test]
    fn fast_path_returns_none_on_miss_without_walking() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        write_file(&root.join("a.txt"), b"12345");

        let cache = new_dir_size_cache();
        // Miss: no entry yet, and the lookup must not populate the cache.
        assert_eq!(cached_dir_size_fast(&root, &cache), None);
        assert!(dir_size_pending(&root, &cache));
        assert!(cache.read().is_empty());
    }

    #[test]
    fn fast_path_hits_after_scan_without_rewalk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        write_file(&root.join("a.txt"), b"12345");

        let cache = new_dir_size_cache();
        // Populate via the blocking path once (test-only), then the fast
        // path must hit with identical totals and no walk.
        let (b1, c1) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!((b1, c1), (5, 1));
        assert_eq!(cached_dir_size_fast(&root, &cache), Some((5, 1)));
        assert!(!dir_size_pending(&root, &cache));
    }

    #[test]
    fn scan_tree_populates_root_and_sub() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let sub = root.join("sub");
        let nested = sub.join("nested");
        write_file(&root.join("top.txt"), b"12345"); // 5 bytes
        write_file(&sub.join("mid.txt"), b"abcdef"); // 6 bytes
        write_file(&nested.join("leaf.txt"), b"xyz"); // 3 bytes
                                                      // Internal sync folder must be skipped by the scan.
        write_file(
            &root.join(".bh_filesync").join("skip.txt"),
            b"should-not-count-1234567890",
        );

        let cache = new_dir_size_cache();
        // Fast path misses everywhere before the scan.
        assert_eq!(cached_dir_size_fast(&root, &cache), None);
        assert_eq!(cached_dir_size_fast(&sub, &cache), None);

        let n = scan_tree_into_cache(&root, &cache, None);
        assert!(n >= 3, "expected root+sub+nested cached, got {n}");

        // Bottom-up totals: nested=3/1, sub=9/2, root=14/3.
        assert_eq!(cached_dir_size_fast(&nested, &cache), Some((3, 1)));
        assert_eq!(cached_dir_size_fast(&sub, &cache), Some((9, 2)));
        assert_eq!(cached_dir_size_fast(&root, &cache), Some((14, 3)));
        assert!(!dir_size_pending(&root, &cache));

        // Non-blocking contract: fast hit matches the blocking totals.
        let (b, c) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
        assert_eq!((b, c), (14, 3));
    }

    #[test]
    fn scan_tree_skips_missing_root() {
        let cache = new_dir_size_cache();
        let missing = std::path::PathBuf::from("/definitely/not/here/bytehive-scan-test");
        assert_eq!(scan_tree_into_cache(&missing, &cache, None), 0);
        assert!(cache.read().is_empty());
    }
}
