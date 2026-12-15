use bytehive_core::HttpResponse;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    let mut max_mtime: i64 = 0;
    if let Ok(meta) = std::fs::metadata(path) {
        if let Ok(m) = meta.modified() {
            if let Ok(d) = m.duration_since(std::time::UNIX_EPOCH) {
                max_mtime = d.as_secs() as i64;
            }
        }
    }
    let rd = std::fs::read_dir(path).ok()?;
    let mut child_count: usize = 0;
    for entry in rd.flatten() {
        if entry.file_name().to_string_lossy() == ".bh_filesync" {
            continue;
        }
        child_count += 1;
        if let Ok(meta) = entry.metadata() {
            if let Ok(m) = meta.modified() {
                if let Ok(d) = m.duration_since(std::time::UNIX_EPOCH) {
                    let s = d.as_secs() as i64;
                    if s > max_mtime {
                        max_mtime = s;
                    }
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
    if !root.is_dir() {
        return 0;
    }
    let stopped = || should_stop.map(|f| f()).unwrap_or(false);

    struct Partial {
        file_bytes: u64,
        file_count: u64,
        fp_max: i64,
        fp_count: usize,
        child_dirs: Vec<PathBuf>,
    }

    let mut stack: Vec<(PathBuf, bool)> = vec![(root.to_path_buf(), false)];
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
                batch.push((
                    path,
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
        // Single read_dir per directory; the listing feeds both the
        // fingerprint and the bottom-up totals (no second IO).
        let dir_mtime: i64 = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let Ok(rd) = std::fs::read_dir(&path) else {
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
            for entry in rd.flatten() {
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
                if entry.file_name().to_string_lossy() == ".bh_filesync" {
                    continue;
                }
                fp_count += 1;
                // One metadata call per child, reused for type + len + mtime.
                let meta = entry.metadata().ok();
                if let Some(m) = &meta {
                    if let Ok(t) = m.modified() {
                        if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
                            let s = d.as_secs() as i64;
                            if s > fp_max {
                                fp_max = s;
                            }
                        }
                    }
                }
                let is_dir = meta
                    .as_ref()
                    .map(|m| m.is_dir())
                    .unwrap_or_else(|| entry.path().is_dir());
                if is_dir {
                    child_dirs.push(entry.path());
                } else {
                    file_count += 1;
                    file_bytes =
                        file_bytes.saturating_add(meta.as_ref().map(|m| m.len()).unwrap_or(0));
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
    // Leading '/' is tolerated for UI compatibility; backslash is a normal
    // filename character on Linux and is NOT rewritten.
    let rel = rel.trim_start_matches('/');

    let mut abs = root.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::ParentDir => return Err("path traversal not allowed".into()),
            Component::Prefix(_) | Component::RootDir => {
                return Err("absolute paths not allowed".into())
            }
            Component::Normal(part) => {
                if part == ".bh_filesync" {
                    return Err("not found".into());
                }
                abs.push(part);
                // Never traverse through a symlink, and the leaf itself must
                // not be a symlink (not found semantics).
                if let Ok(md) = std::fs::symlink_metadata(&abs) {
                    if md.file_type().is_symlink() {
                        return Err("not found".into());
                    }
                }
            }
            Component::CurDir => {}
        }
    }

    Ok(abs)
}

pub fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_path)?;
        } else {
            std::fs::copy(entry.path(), &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Recursively sum a directory: `(total_bytes, file_count)`.
///
/// Walks with an explicit stack (no recursion depth risk), skips the internal
/// `.bh_filesync` folder, and stops after `max_entries` filesystem entries so
/// a huge tree can't stall `ls`. `size` of a directory entry itself is ignored;
/// only file contents count. On error the partial totals are returned.
pub fn dir_size(path: &Path, max_entries: usize) -> (u64, u64) {
    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut seen: usize = 0;
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            seen += 1;
            if seen > max_entries {
                log::warn!(
                    "dir_size truncated: path={:?} cap={} bytes_so_far={} files_so_far={}",
                    path,
                    max_entries,
                    total_bytes,
                    file_count
                );
                return (total_bytes, file_count);
            }
            if entry.file_name().to_string_lossy() == ".bh_filesync" {
                continue;
            }
            let p = entry.path();
            // Fast path: use dir-entry metadata when it already tells us the type.
            let is_dir = entry
                .file_type()
                .map(|t| t.is_dir())
                .unwrap_or_else(|_| p.is_dir());
            if is_dir {
                stack.push(p);
            } else {
                file_count += 1;
                // Metadata len is cheaper than opening the file; fall back to 0
                // when it cannot be read.
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                total_bytes = total_bytes.saturating_add(len);
            }
        }
    }
    (total_bytes, file_count)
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

pub fn search_dir(base: &Path, cur: &Path, query: &str, max: usize, results: &mut Vec<Value>) {
    if results.len() >= max {
        return;
    }
    // Pre-reserve for the caller's `max` budget so recursive pushes don't reallocate.
    results.reserve(max.saturating_sub(results.len()));
    let Ok(rd) = std::fs::read_dir(cur) else {
        return;
    };
    for entry in rd.flatten() {
        if results.len() >= max {
            return;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        // Never expose the internal .bh_filesync folder
        if name == ".bh_filesync" {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);

        if name.to_lowercase().contains(query) {
            // Compat contract: `size` is the recursive total for dirs (see
            // handle_ls), plus explicit `total_size`/`file_count` fields.
            // A tight cap keeps search fast even with many dir hits.
            let (size, total_size, file_count) = if is_dir {
                let (bytes, count) = dir_size(&path, 5_000);
                (bytes, bytes, count)
            } else {
                let s = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                (s, s, 1)
            };
            let mtime = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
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

        if is_dir && path.is_dir() {
            search_dir(base, &path, query, max, results);
        }
    }
}

pub fn zip_directory(abs: &Path, _rel: &str) -> HttpResponse {
    use std::io::Cursor;

    let start = Instant::now();
    log::info!("zip_directory start path={:?}", abs);

    // Pre-scan so we can reject absurd selections with a clear 400 instead of
    // buffering gigabytes and tripping a reverse-proxy timeout (504).
    let (total_bytes, file_count) = dir_size(abs, DIR_SIZE_MAX_ENTRIES);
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
            base: &Path,
            cur: &Path,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            let rd = std::fs::read_dir(cur).map_err(|e| {
                let msg = format!("read_dir {}: {e}", cur.display());
                log::error!("zip_directory {msg}");
                msg
            })?;
            for entry in rd.flatten() {
                // Never bundle the internal sync folder.
                if entry.file_name().to_string_lossy() == ".bh_filesync" {
                    continue;
                }
                let path = entry.path();
                let rel = path.strip_prefix(base).unwrap_or(&path);
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if path.is_dir() {
                    let opts = zip_options_for(&rel_str);
                    zip.add_directory(format!("{rel_str}/"), opts)
                        .map_err(|e| {
                            let msg = format!("add_directory {rel_str}: {e}");
                            log::error!("zip_directory {msg}");
                            msg
                        })?;
                    add_dir(zip, base, &path, files_zipped, bytes_in)?;
                } else {
                    // Stream from disk instead of read()-ing the whole file
                    // into RAM, so large folders don't OOM the server.
                    let mut f = std::fs::File::open(&path).map_err(|e| {
                        let msg = format!("open {}: {e}", path.display());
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

        add_dir(&mut zip, abs, abs, &mut files_zipped, &mut bytes_in)?;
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
    use std::io::Cursor;

    if rels.is_empty() {
        return Err("no paths selected".into());
    }
    if rels.len() > 500 {
        return Err("too many paths selected (max 500)".into());
    }

    let mut resolved: Vec<(PathBuf, String)> = Vec::with_capacity(rels.len());
    for rel in rels {
        let abs = resolve(root, rel)?;
        if !abs.exists() {
            return Err(format!("not found: {rel}"));
        }
        if rel == ".bh_filesync" || rel.starts_with(".bh_filesync/") {
            return Err("cannot download the internal sync folder".into());
        }
        resolved.push((abs, rel.clone()));
    }

    let mut buf = Cursor::new(Vec::new());
    let start = Instant::now();
    log::info!("zip_paths start count={} paths={:?}", resolved.len(), rels);

    // Pre-scan estimate: reject absurd selections with a clear 400 instead of
    // buffering gigabytes and tripping a reverse-proxy timeout (504).
    {
        let mut est_bytes: u64 = 0;
        let mut est_files: u64 = 0;
        for (abs, rel) in &resolved {
            if abs.is_dir() {
                let (b, c) = dir_size(abs, DIR_SIZE_MAX_ENTRIES);
                est_bytes = est_bytes.saturating_add(b);
                est_files = est_files.saturating_add(c);
                // Empty dirs contribute nothing; count the dir marker itself
                // so the guard can't be bypassed with thousands of empties.
                if c == 0 {
                    est_files += 1;
                }
            } else {
                est_files += 1;
                est_bytes = est_bytes.saturating_add(abs.metadata().map(|m| m.len()).unwrap_or(0));
            }
            if est_files as usize > MAX_ZIP_FILE_COUNT || est_bytes > MAX_ZIP_UNCOMPRESSED_BYTES {
                break;
            }
            let _ = rel;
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
            abs: &Path,
            arcname: &str,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            // Stream from disk instead of read()-ing the whole file into RAM.
            let mut f = std::fs::File::open(abs).map_err(|e| {
                let msg = format!("open {}: {e}", abs.display());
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
            abs_dir: &Path,
            prefix: &str,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            let rd = std::fs::read_dir(abs_dir).map_err(|e| {
                let msg = format!("read_dir {}: {e}", abs_dir.display());
                log::error!("zip_paths {msg}");
                msg
            })?;
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == ".bh_filesync" {
                    continue;
                }
                let path = entry.path();
                let arcname = format!("{prefix}/{name}");
                if path.is_dir() {
                    let opts = zip_options_for(&arcname);
                    zip.add_directory(format!("{arcname}/"), opts)
                        .map_err(|e| {
                            let msg = format!("add_directory {arcname}: {e}");
                            log::error!("zip_paths {msg}");
                            msg
                        })?;
                    add_dir_recursive(&mut *zip, &path, &arcname, files_zipped, bytes_in)?;
                } else {
                    add_file(&mut *zip, &path, &arcname, files_zipped, bytes_in)?;
                }
            }
            Ok(())
        }

        for (abs, rel) in &resolved {
            let arcname = rel.replace('\\', "/");
            if abs.is_dir() {
                let opts = zip_options_for(&arcname);
                zip.add_directory(format!("{arcname}/"), opts)
                    .map_err(|e| {
                        let msg = format!("add_directory {arcname}: {e}");
                        log::error!("zip_paths {msg}");
                        msg
                    })?;
                add_dir_recursive(&mut zip, abs, &arcname, &mut files_zipped, &mut bytes_in)?;
            } else {
                add_file(&mut zip, abs, &arcname, &mut files_zipped, &mut bytes_in)?;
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
