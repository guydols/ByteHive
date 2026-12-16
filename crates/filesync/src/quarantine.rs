//! Client-side share marker adoption and crash-safe quarantine.
//!
//! Layout under the local sync root:
//! - `<root>/.bh_filesync/share-id` — marker `{share_id,state}` (core safefs)
//! - `<root>/.bh_filesync/prev-quarantine/` — previous local sync metadata
//! - `<root>/.bh_filesync/transfers/` — in-flight large-file staging
//! - `<root>/.bh_filesync/trash/` — user trash (never touched by quarantine)
//!
//! Quarantine is idempotent and crash-safe in three phases:
//! 1. write the marker in `binding` state with the new share id;
//! 2. move `deletion-ledger.json`, `manifest-cache.json`,
//!    `action-journal.jsonl` into `prev-quarantine/` (skip already moved),
//!    clear `transfers/`, leave `trash/` untouched;
//! 3. flip the marker to `bound`.
//!
//! If the process crashes after phase 1 or 2, the next start sees
//! `state=binding` and resumes phase 2 + 3 (see [`resume_binding`]).

use bytehive_core::safefs::{
    read_marker, write_marker, EntryKind, MarkerState, RelPath, SafeRoot, ShareMarker,
};
use std::io;

pub const PREV_QUARANTINE_DIR: &str = ".bh_filesync/prev-quarantine";
pub const TRANSFERS_DIR: &str = ".bh_filesync/transfers";

/// Local metadata files moved to `prev-quarantine/` on quarantine.
pub const QUARANTINED_FILES: [&str; 3] = [
    "deletion-ledger.json",
    "manifest-cache.json",
    "action-journal.jsonl",
];

fn rel(path: &str) -> RelPath {
    RelPath::parse(path).expect("static quarantine path")
}

/// Phase 1: write the marker in `binding` state with `share_id`.
pub fn write_binding_marker(root: &std::path::Path, share_id: &str) -> io::Result<()> {
    write_marker(
        root,
        &ShareMarker {
            share_id: share_id.to_string(),
            state: MarkerState::Binding,
        },
    )
}

/// Phase 3: flip the marker to `bound` with `share_id`.
pub fn write_bound_marker(root: &std::path::Path, share_id: &str) -> io::Result<()> {
    write_marker(
        root,
        &ShareMarker {
            share_id: share_id.to_string(),
            state: MarkerState::Bound,
        },
    )
}

/// Remove a file or directory tree at `target` safely. Works around
/// `SafeRoot::remove_dir_all` only supporting direct-child paths by opening
/// the parent and removing the leaf through cap-std.
fn remove_tree(safe: &SafeRoot, target: &RelPath) -> io::Result<()> {
    let Some(parent) = target.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot remove root"));
    };
    let dir = safe.open_dir(&parent)?;
    let name = target.file_name();
    match safe.kind(target)? {
        Some(EntryKind::Dir) => {
            if dir.remove_dir_all(name).is_err() {
                dir.remove_dir(name)?;
            }
        }
        Some(_) => dir.remove_file(name)?,
        None => {}
    }
    Ok(())
}

/// Remove all children of `dir_rel` (keeping the directory itself).
fn clear_dir_contents(safe: &SafeRoot, dir_rel: &RelPath) -> io::Result<()> {
    if !matches!(safe.kind(dir_rel)?, Some(EntryKind::Dir)) {
        return Ok(());
    }
    for entry in safe.read_dir(dir_rel)? {
        let mut parts: Vec<std::ffi::OsString> = Vec::new();
        for c in dir_rel.as_path().components() {
            if let std::path::Component::Normal(p) = c {
                parts.push(p.to_os_string());
            }
        }
        parts.push(entry.name.clone());
        if let Ok(child) = RelPath::from_os(parts) {
            let _ = remove_tree(safe, &child);
        }
    }
    Ok(())
}

/// GC old quarantine contents (keep last 1). Called at the *start* of a fresh
/// quarantine only — never on resume, so a crash mid-phase-2 never destroys
/// the files moved so far.
pub fn reset_prev_quarantine(root: &std::path::Path) -> io::Result<()> {
    let safe = SafeRoot::open(root)?;
    let pq = rel(PREV_QUARANTINE_DIR);
    match safe.kind(&pq)? {
        Some(EntryKind::Dir) => clear_dir_contents(&safe, &pq)?,
        Some(_) => remove_tree(&safe, &pq)?,
        None => {}
    }
    safe.create_dir_all(&pq)?;
    Ok(())
}

fn ensure_prev_quarantine(safe: &SafeRoot) -> io::Result<()> {
    let pq = rel(PREV_QUARANTINE_DIR);
    match safe.kind(&pq)? {
        Some(EntryKind::Dir) => Ok(()),
        Some(_) => {
            safe.remove_file(&pq)?;
            safe.create_dir_all(&pq)
        }
        None => safe.create_dir_all(&pq),
    }
}

/// Phase 2 (idempotent): move local sync metadata into `prev-quarantine/`,
/// clean `transfers/` contents, leave `trash/` untouched.
///
/// Already-moved files (destination present, source absent) are skipped, so
/// resuming after a crash at any point converges.
pub fn move_state_and_clean(root: &std::path::Path) -> io::Result<()> {
    let safe = SafeRoot::open(root)?;
    ensure_prev_quarantine(&safe)?;
    let pq = rel(PREV_QUARANTINE_DIR);

    for name in QUARANTINED_FILES {
        let src = rel(&format!(".bh_filesync/{name}"));
        if safe.kind(&src)?.is_none() {
            // Already moved (or never existed): skip.
            continue;
        }
        let dst = rel(&format!("{PREV_QUARANTINE_DIR}/{name}"));
        // Replace any older copy so prev-quarantine holds the latest one.
        if safe.kind(&dst)?.is_some() {
            safe.remove_file(&dst)?;
        }
        safe.rename(&src, &dst)?;
    }

    // Delete/clean transfers/ contents (keep the directory handle optional).
    let transfers = rel(TRANSFERS_DIR);
    clear_dir_contents(&safe, &transfers)?;

    let _ = pq;
    Ok(())
}

/// Resume a crash-interrupted quarantine: when the marker is `binding`,
/// run phase 2 then phase 3. Returns the marker that was resumed, if any.
pub fn resume_binding(root: &std::path::Path) -> io::Result<Option<ShareMarker>> {
    let marker = match read_marker(root) {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(None),
        Err(e) => return Err(e),
    };
    if marker.state != MarkerState::Binding {
        return Ok(None);
    }
    move_state_and_clean(root)?;
    write_bound_marker(root, &marker.share_id)?;
    Ok(Some(marker))
}

/// Full fresh quarantine with `share_id`: GC old prev-quarantine, phase 1,
/// phase 2, phase 3.
pub fn begin_quarantine(root: &std::path::Path, share_id: &str) -> io::Result<()> {
    reset_prev_quarantine(root)?;
    write_binding_marker(root, share_id)?;
    move_state_and_clean(root)?;
    write_bound_marker(root, share_id)?;
    Ok(())
}

/// Explicit Adopt of a local folder for `share_id`: quarantine any stale
/// metadata and write the marker `binding` → `bound`. Used both when the
/// marker is absent and when it belongs to a different share.
pub fn adopt_local(root: &std::path::Path, share_id: &str) -> io::Result<()> {
    begin_quarantine(root, share_id)
}

/// GC helper exposed for tests: remove old quarantine snapshots (keep last 1).
/// Because `prev-quarantine/` holds exactly one generation of files, this
/// removes any extra generation directories left by future formats.
pub fn gc_prev_quarantine(root: &std::path::Path) -> io::Result<usize> {
    let safe = SafeRoot::open(root)?;
    let pq = rel(PREV_QUARANTINE_DIR);
    let Some(EntryKind::Dir) = safe.kind(&pq)? else {
        return Ok(0);
    };
    let entries = safe.read_dir(&pq)?;
    let mut generations: Vec<String> = entries
        .into_iter()
        .filter(|e| e.kind == EntryKind::Dir)
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    if generations.len() <= 1 {
        return Ok(0);
    }
    generations.sort();
    let remove = generations.len() - 1;
    for gen in generations.into_iter().take(remove) {
        let mut parts = Vec::new();
        for c in pq.as_path().components() {
            if let std::path::Component::Normal(p) = c {
                parts.push(p.to_os_string());
            }
        }
        parts.push(gen.into());
        if let Ok(child) = RelPath::from_os(parts) {
            let _ = remove_tree(&safe, &child);
        }
    }
    Ok(remove)
}
