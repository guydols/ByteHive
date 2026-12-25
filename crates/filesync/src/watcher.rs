use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot};
use crossbeam_channel::Sender;
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use log::{debug, info, warn};
use std::collections::HashMap;
use std::path::{Component, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum FsEvent {
    Changed(PathBuf),
    WriteComplete(PathBuf),
    Deleted(PathBuf),
    Renamed(PathBuf, PathBuf),
    /// A watch could not be added, the kernel queue overflowed, or the
    /// inotify reader failed: the consumer must schedule an immediate rescan
    /// rather than waiting for the periodic full scan.
    RescanRequired,
}

fn is_internal(rp: &RelPath) -> bool {
    rp.as_path()
        .components()
        .any(|c| matches!(c, Component::Normal(p) if p == ".bh_filesync"))
}

fn rel_from_path(p: &std::path::Path) -> Option<RelPath> {
    RelPath::new(p).ok()
}

fn join_rel(rel: &RelPath, name: &std::ffi::OsStr) -> Option<RelPath> {
    let mut parts = Vec::new();
    for c in rel.as_path().components() {
        if let Component::Normal(part) = c {
            parts.push(part.to_os_string());
        }
    }
    parts.push(name.to_os_string());
    RelPath::from_os(parts).ok()
}

/// Add inotify watches for `rel` (a directory) and every safe subdirectory
/// below it. Symlinks are never watched or traversed; `.bh_filesync` is skipped.
fn add_watch_recursive(
    inotify: &mut Inotify,
    wd_map: &mut HashMap<WatchDescriptor, PathBuf>,
    safe: &SafeRoot,
    rel: &RelPath,
    mask: WatchMask,
) -> bool {
    let mut rescan_needed = false;
    let mut stack: Vec<RelPath> = vec![rel.clone()];
    while let Some(dir_rel) = stack.pop() {
        if is_internal(&dir_rel) {
            continue;
        }
        let abs = safe.abs_path(&dir_rel);
        match inotify.watches().add(&abs, mask) {
            Ok(new_wd) => {
                wd_map.insert(new_wd, dir_rel.as_path().to_path_buf());
            }
            Err(e) => {
                warn!("failed to watch {:?}: {e} — scheduling immediate rescan", abs);
                rescan_needed = true;
            }
        }
        let entries = match safe.read_dir(&dir_rel) {
            Ok(e) => e,
            Err(e) => {
                warn!("failed to read dir {:?} while adding watches: {e} — scheduling immediate rescan", abs);
                rescan_needed = true;
                continue;
            }
        };
        for entry in entries {
            if entry.kind != EntryKind::Dir {
                continue;
            }
            let name = entry.name.to_string_lossy();
            if name == ".bh_filesync" {
                continue;
            }
            if let Some(child) = join_rel(&dir_rel, &entry.name) {
                stack.push(child);
            }
        }
    }
    rescan_needed
}

/// Pure prefix-remap used by [`rewrite_wd_map_for_rename`]: returns the new
/// absolute path if `path` is `from_abs` itself or lives below it.
fn remap_path_for_rename(
    path: &std::path::Path,
    from_abs: &std::path::Path,
    to_abs: &std::path::Path,
) -> Option<PathBuf> {
    if path == from_abs {
        Some(to_abs.to_path_buf())
    } else if let Ok(stripped) = path.strip_prefix(from_abs) {
        Some(to_abs.join(stripped))
    } else {
        None
    }
}

/// Rewrite `wd_map` entries whose path is `from_rel` (or a descendant of it)
/// to point at `to_rel`.
///
/// Inotify watches follow the renamed inode, so the kernel watch descriptors
/// stay valid across a rename — only our `wd -> path` bookkeeping goes stale.
/// Without this rewrite, later events inside the moved tree would be reported
/// under the old (phantom) path.
fn rewrite_wd_map_for_rename(
    wd_map: &mut HashMap<WatchDescriptor, PathBuf>,
    from_rel: &std::path::Path,
    to_rel: &std::path::Path,
) {
    let updates: Vec<(WatchDescriptor, PathBuf)> = wd_map
        .iter()
        .filter_map(|(wd, path)| {
            remap_path_for_rename(path, from_rel, to_rel).map(|p| (wd.clone(), p))
        })
        .collect();
    for (wd, new_path) in updates {
        wd_map.insert(wd, new_path);
    }
}

pub fn start_watcher(
    root: PathBuf,
    tx: Sender<FsEvent>,
) -> std::io::Result<thread::JoinHandle<()>> {
    start_watcher_with_stop(root, tx, Arc::new(AtomicBool::new(false)))
}

/// Same as [`start_watcher`] but stops polling when `stop` becomes true.
/// Used by the server to tear down the per-share watcher on share deletion.
pub fn start_watcher_with_stop(
    root: PathBuf,
    tx: Sender<FsEvent>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<thread::JoinHandle<()>> {
    // Never canonicalize: the watcher works on the configured root and skips
    // symlinks (WalkDir follow_links(false) + inotify DONT_FOLLOW mask).
    let watch_mask = WatchMask::CREATE
        | WatchMask::CLOSE_WRITE
        | WatchMask::DELETE
        | WatchMask::DELETE_SELF
        | WatchMask::MOVE_SELF
        | WatchMask::MOVED_FROM
        | WatchMask::MOVED_TO
        | WatchMask::DONT_FOLLOW;

    let mut inotify = Inotify::init()?;
    let mut wd_map: HashMap<WatchDescriptor, PathBuf> = HashMap::with_capacity(64);
    let safe = SafeRoot::open(&root)?;

    let mut initial_rescan = false;
    // Watch the root itself (wd_map value is the root-relative empty path).
    match inotify.watches().add(safe.path(), watch_mask) {
        Ok(wd) => {
            wd_map.insert(wd, PathBuf::new());
        }
        Err(e) => {
            warn!("failed to watch root {:?}: {e} — scheduling immediate rescan", safe.path());
            initial_rescan = true;
        }
    }
    let (walk_entries, _unreadable) = safe.walk();
    for (rp, kind) in walk_entries {
        if kind != EntryKind::Dir || is_internal(&rp) {
            continue;
        }
        let abs = safe.abs_path(&rp);
        match inotify.watches().add(&abs, watch_mask) {
            Ok(wd) => {
                wd_map.insert(wd, rp.as_path().to_path_buf());
            }
            Err(e) => {
                warn!("failed to watch {:?}: {e} — scheduling immediate rescan", abs);
                initial_rescan = true;
            }
        }
    }
    if initial_rescan {
        let _ = tx.send(FsEvent::RescanRequired);
    }

    info!("watching {:?} ({} dirs)", root, wd_map.len());

    let handle = thread::Builder::new()
        .name("inotify-watcher".into())
        .spawn(move || {
            let mut buffer = vec![0u8; 65536];
            let mut pending_moves: HashMap<u32, (PathBuf, Instant)> =
                HashMap::with_capacity(8);
            // Long enough to keep MOVED_FROM/MOVED_TO pairs together under
            // load so a slow move isn't split into Delete + Create.
            const ORPHAN_TIMEOUT: Duration = Duration::from_millis(2000);

            loop {
                if stop.load(Ordering::SeqCst) {
                    debug!("inotify watcher stopping for {:?}", root);
                    break;
                }
                let events: Vec<_> = match inotify.read_events(&mut buffer) {
                    Ok(evs) => evs
                        .map(|e| {
                            (
                                e.wd.clone(),
                                e.mask,
                                e.cookie,
                                e.name.map(|n| PathBuf::from(n)),
                            )
                        })
                        .collect(),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Vec::new(),
                    Err(e) => {
                        warn!("inotify read error: {e} — scheduling immediate rescan");
                        let _ = tx.send(FsEvent::RescanRequired);
                        break;
                    }
                };

                for (wd, mask, cookie, name) in events {
                    if mask.contains(EventMask::Q_OVERFLOW) {
                        warn!(
                            "inotify queue overflow — scheduling immediate rescan (events may have been dropped)"
                        );
                        let _ = tx.send(FsEvent::RescanRequired);
                        continue;
                    }
                    // Watch-lifecycle events target the watched dir itself
                    // (no filename) and must be handled before the
                    // name-based logic below, which would otherwise skip
                    // them via `None => continue`.
                    if mask.contains(EventMask::IGNORED) {
                        if let Some(old) = wd_map.remove(&wd) {
                            debug!("inotify IGNORED, dropped stale watch for {old:?}");
                        }
                        continue;
                    }
                    if mask.contains(EventMask::MOVE_SELF) || mask.contains(EventMask::DELETE_SELF)
                    {
                        if let Some(dir) = wd_map.get(&wd).cloned() {
                            // Drop the stale entry. For a rename the watch
                            // follows the inode: the paired MOVED_FROM /
                            // MOVED_TO handler below rewrites wd_map and
                            // re-adds the subtree, so dropping here is safe
                            // whichever event arrives first. Anything missed
                            // is picked up by the next periodic rescan.
                            wd_map.remove(&wd);
                            let _ = inotify.watches().remove(wd);
                            debug!(
                                "inotify self-event mask={:?} dropped stale watch for {dir:?}",
                                mask
                            );
                        }
                        continue;
                    }

                    let name = match name {
                        Some(n) => n,
                        None => continue,
                    };

                    let dir = match wd_map.get(&wd) {
                        Some(d) => d.clone(),
                        None => continue,
                    };

                    // Rebuild the root-relative path with normal components
                    // only and re-validate through SafeRoot.
                    let mut rel_path = dir;
                    rel_path.push(&name);
                    let Some(rel_rp) = rel_from_path(&rel_path) else {
                        continue;
                    };
                    if is_internal(&rel_rp) {
                        continue;
                    }
                    // Re-check the event target: symlinks are never reported
                    // and never watched.
                    let kind = safe.kind(&rel_rp).ok().flatten();
                    if kind == Some(EntryKind::Symlink) {
                        debug!("inotify skip symlink event rel={:?}", rel_path);
                        continue;
                    }
                    let rel = rel_rp.as_path().to_path_buf();

                    debug!("inotify mask={:?} rel={:?}", mask, rel);

                    if mask.contains(EventMask::MOVED_FROM) {
                        pending_moves.insert(cookie, (rel, Instant::now()));
                    } else if mask.contains(EventMask::MOVED_TO) {
                        let is_dir = mask.contains(EventMask::ISDIR)
                            && kind == Some(EntryKind::Dir);
                        if let Some((from_rel, _)) = pending_moves.remove(&cookie) {
                            debug!("inotify RENAME {:?} → {:?}", from_rel, rel);
                            // Fix stale bookkeeping: watches followed the
                            // inode, so point them at the new location.
                            rewrite_wd_map_for_rename(&mut wd_map, &from_rel, &rel);
                            // Drop the kernel watch if the source path somehow
                            // survived (e.g. cross-device move leaving an
                            // empty dir); ignore errors — it is usually gone.
                            let from_exists = RelPath::new(&from_rel)
                                .ok()
                                .and_then(|rp| safe.kind(&rp).ok().flatten())
                                .is_some();
                            if !from_exists {
                                let stale: Vec<WatchDescriptor> = wd_map
                                    .iter()
                                    .filter_map(|(w, p)| {
                                        if p == &from_rel {
                                            Some(w.clone())
                                        } else {
                                            None
                                        }
                                    })
                                    .collect();
                                for w in stale {
                                    wd_map.remove(&w);
                                    let _ = inotify.watches().remove(w);
                                }
                            }
                            if is_dir {
                                // Re-watch the new subtree: covers entries
                                // dropped by an early MOVE_SELF as well as
                                // children created mid-move.
                                if add_watch_recursive(
                                    &mut inotify,
                                    &mut wd_map,
                                    &safe,
                                    &rel_rp,
                                    watch_mask,
                                ) {
                                    let _ = tx.send(FsEvent::RescanRequired);
                                }
                            }
                            let _ = tx.send(FsEvent::Renamed(from_rel, rel));
                        } else {
                            // Move from outside the watched tree (or an
                            // orphaned MOVED_TO): treat as a new path, and
                            // watch the whole subtree if it is a directory.
                            if is_dir && add_watch_recursive(
                                &mut inotify,
                                &mut wd_map,
                                &safe,
                                &rel_rp,
                                watch_mask,
                            ) {
                                let _ = tx.send(FsEvent::RescanRequired);
                            }
                            let _ = tx.send(FsEvent::WriteComplete(rel));
                        }
                    } else if mask.contains(EventMask::DELETE)
                        || mask.contains(EventMask::DELETE_SELF)
                    {
                        let _ = tx.send(FsEvent::Deleted(rel));
                    } else if mask.contains(EventMask::CREATE) && mask.contains(EventMask::ISDIR) {
                        // Watch the whole new subtree, not just the top dir:
                        // it may already contain files created before the
                        // watch was added.
                        if kind == Some(EntryKind::Dir)
                            && add_watch_recursive(
                                &mut inotify,
                                &mut wd_map,
                                &safe,
                                &rel_rp,
                                watch_mask,
                            )
                        {
                            let _ = tx.send(FsEvent::RescanRequired);
                        }
                        let _ = tx.send(FsEvent::Changed(rel));
                    } else if mask.contains(EventMask::CLOSE_WRITE) {
                        if kind == Some(EntryKind::Symlink) {
                            continue;
                        }
                        let _ = tx.send(FsEvent::WriteComplete(rel));
                    } else if mask.contains(EventMask::CREATE) {
                        debug!("inotify CREATE (awaiting CLOSE_WRITE) rel={:?}", rel);
                    }
                }
                let now = Instant::now();
                let expired: Vec<u32> = pending_moves
                    .iter()
                    .filter(|(_, (_, t))| now.duration_since(*t) > ORPHAN_TIMEOUT)
                    .map(|(k, _)| *k)
                    .collect();
                for cookie in expired {
                    if let Some((rel, _)) = pending_moves.remove(&cookie) {
                        debug!("inotify MOVED_FROM orphan (→ Deleted) rel={:?}", rel);
                        let _ = tx.send(FsEvent::Deleted(rel));
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }
        })?;

    Ok(handle)
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_watcher.rs"]
mod tests;
