//! Path, hashing and traversal helpers for the Notes app.
//!
//! All filesystem access happens through `bytehive_core::safefs::{SafeRoot,
//! RelPath}`; this module only builds/validates relative paths and walks a
//! `SafeRoot` without following symlinks.

use bytehive_core::safefs::{reject_bh_component, EntryKind, RelPath, SafeMetadata, SafeRoot};
use std::io;
use std::path::PathBuf;

/// Maximum directory depth walked for list/search (protects against hostile
/// or accidentally enormous trees).
pub const MAX_WALK_DEPTH: usize = 64;

/// Length of a blake3 hex digest.
pub const HASH_HEX_LEN: usize = 64;

/// Lower-case hex blake3 digest of `bytes` (matches filesync manifest hashes,
/// which are raw blake3 digests; hex is the wire/UI representation).
pub fn hash_content(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// File/dir name exclusions for notes (temp + editor lock files).
pub fn is_excluded_entry_name(name: &str) -> bool {
    name == ".bh_filesync"
        || name == ".~lock"
        || name.starts_with(".~lock.")
        || name.ends_with(".md.tmp")
}

/// True when `name` is an acceptable note file name (plain `.md`, non-empty
/// stem, not a temp/lock name).
pub fn is_note_file_name(name: &str) -> bool {
    name.ends_with(".md") && name.len() > 3 && !is_excluded_entry_name(name)
}

/// Validate an API note path (relative to the notes folder): valid `RelPath`,
/// no `.bh_filesync` component, `.md` extension, non-empty stem, not a temp or
/// lock name.
pub fn parse_note_rel(raw: &str) -> io::Result<RelPath> {
    if raw.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path required"));
    }
    let rp = RelPath::parse(raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid path: {e}"),
        )
    })?;
    reject_bh_component(&rp).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must not reference .bh_filesync",
        )
    })?;
    let name = rp.file_name().to_string_lossy();
    if !is_note_file_name(&name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only .md notes are allowed",
        ));
    }
    Ok(rp)
}

/// Build a notes-relative `.md` path from a user-supplied note name and the
/// note's parent directory (`None` = notes folder root).
///
/// Trims surrounding whitespace, strips one optional trailing `.md` suffix
/// case-insensitively, trims again, then validates the resulting `<name>.md`
/// filename. Spaces and unicode are preserved. The final path is validated via
/// `parse_note_rel`.
pub fn note_rel_from_name(dir: Option<&RelPath>, name: &str) -> io::Result<RelPath> {
    let trimmed = name.trim();
    let without_ext = if trimmed.len() >= 3
        && trimmed.is_char_boundary(trimmed.len() - 3)
        && trimmed[trimmed.len() - 3..].eq_ignore_ascii_case(".md")
    {
        &trimmed[..trimmed.len() - 3]
    } else {
        trimmed
    };
    let stem = without_ext.trim();
    if stem.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name required",
        ));
    }
    if stem == "." || stem == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid name",
        ));
    }
    if stem.contains('/') || stem.contains('\0') || stem.chars().any(|c| c.is_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid name",
        ));
    }
    let filename = format!("{stem}.md");
    if filename.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name too long",
        ));
    }
    if is_excluded_entry_name(&filename) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name is reserved",
        ));
    }
    let joined = match dir {
        Some(d) => format!("{}/{}", d, filename),
        None => filename,
    };
    parse_note_rel(&joined)
}

/// Validate a notes-relative directory prefix for list/mkdir. Empty/`.` means
/// the notes folder itself (`Ok(None)`). Trailing/repeated separators and `.`
/// components are collapsed (like grant prefixes); `..`, absolute paths,
/// `.bh_filesync` and reserved names are rejected.
pub fn parse_dir_rel(raw: &str) -> io::Result<Option<RelPath>> {
    let raw = raw.trim();
    if raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid directory path",
        ));
    }
    if raw.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must be relative",
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path traversal not allowed",
            ));
        }
        if is_excluded_entry_name(part) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                if part == ".bh_filesync" {
                    "path must not reference .bh_filesync"
                } else {
                    "path uses a reserved name"
                },
            ));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let rp = RelPath::parse(&parts.join("/")).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid prefix: {e}"),
        )
    })?;
    reject_bh_component(&rp).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must not reference .bh_filesync",
        )
    })?;
    Ok(Some(rp))
}

/// Map a notes-relative path to its share-relative path under `folder`.
pub fn full_rel(folder: Option<&RelPath>, note_rel: &RelPath) -> RelPath {
    match folder {
        Some(f) => f.join(note_rel),
        None => note_rel.clone(),
    }
}

/// Join a notes-relative directory prefix onto the notes folder. `None` means
/// an empty prefix (the notes folder itself).
pub fn full_base_rel(folder: Option<&RelPath>, prefix: Option<&RelPath>) -> Option<RelPath> {
    match (folder, prefix) {
        (Some(f), Some(p)) => Some(f.join(p)),
        (Some(f), None) => Some(f.clone()),
        (None, Some(p)) => Some(p.clone()),
        (None, None) => None,
    }
}

/// SafeRoot metadata lookup mapping symlink/loop/missing errors to `NotFound`.
pub fn safe_kind(safe: &SafeRoot, rel: &RelPath) -> io::Result<Option<EntryKind>> {
    match safe.kind(rel) {
        Ok(k) => Ok(k),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || e.kind() == io::ErrorKind::NotADirectory
                || e.raw_os_error() == Some(40) /* ELOOP */ =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// A discovered notes tree entry, with paths both relative to the notes
/// folder (`rel`, as exposed by the API) and to the share root (`full`, used
/// for ACL checks).
#[derive(Debug, Clone)]
pub struct WalkEntry {
    pub rel: RelPath,
    pub full: RelPath,
    pub kind: EntryKind,
    pub meta: Option<SafeMetadata>,
}

/// Walk the notes tree under `folder` without following symlinks. Returns
/// directories and `.md` files (excluding temp/lock names); symlinks and
/// non-`.md` files are omitted. A missing notes folder yields an empty list.
pub fn walk_notes(
    safe: &SafeRoot,
    folder: Option<&RelPath>,
) -> io::Result<Vec<WalkEntry>> {
    // If the notes folder itself is missing, there is simply nothing to list.
    if let Some(f) = folder {
        match safe_kind(safe, f)? {
            None => return Ok(Vec::new()),
            Some(EntryKind::Dir) => {}
            Some(EntryKind::Symlink) => {
                return Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
            }
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "notes folder is not a directory",
                ))
            }
        }
    }
    let mut out = Vec::new();
    walk_dir(safe, folder, folder, None, 0, &mut out)?;
    Ok(out)
}

fn walk_dir(
    safe: &SafeRoot,
    folder: Option<&RelPath>,
    dir_full: Option<&RelPath>,
    dir_rel: Option<&RelPath>,
    depth: usize,
    out: &mut Vec<WalkEntry>,
) -> io::Result<()> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let listing = match dir_full {
        Some(d) => safe.read_dir(d)?,
        None => safe.read_dir_root()?,
    };
    for entry in listing {
        let kind = entry.kind;
        if kind == EntryKind::Symlink {
            continue;
        }
        let name = match entry.name.to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if is_excluded_entry_name(&name) {
            continue;
        }
        let rel = match join_rel(dir_rel, &name) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let full = full_rel(folder, &rel);
        match kind {
            EntryKind::Dir => {
                let meta = safe.metadata(&full).ok().flatten();
                out.push(WalkEntry {
                    rel: rel.clone(),
                    full: full.clone(),
                    kind,
                    meta,
                });
                walk_dir(safe, folder, Some(&full), Some(&rel), depth + 1, out)?;
            }
            EntryKind::File => {
                if !is_note_file_name(&name) {
                    continue;
                }
                let meta = safe.metadata(&full).ok().flatten();
                out.push(WalkEntry {
                    rel,
                    full,
                    kind,
                    meta,
                });
            }
            EntryKind::Other | EntryKind::Symlink => {}
        }
    }
    Ok(())
}

/// Append a single validated component to an optional RelPath.
pub fn join_rel(base: Option<&RelPath>, name: &str) -> io::Result<RelPath> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid name {name:?}"),
        ));
    }
    let joined = match base {
        Some(b) => format!("{}/{}", b, name),
        None => name.to_string(),
    };
    RelPath::parse(&joined)
}

/// Key used for the per-path write mutex.
pub fn lock_key(share_id: &str, full: &RelPath) -> PathBuf {
    PathBuf::from(format!("{share_id}/{}", full.as_path().display()))
}

/// Current wall-clock time in milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_fs_util.rs"]
mod tests;
