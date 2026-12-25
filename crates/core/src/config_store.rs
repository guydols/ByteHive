//! Single writer for `config.toml`.
//!
//! All persisted edits go through [`ConfigStore`]:
//! * a process-wide lock serialises read-modify-write cycles;
//! * the new text is parsed + validated as [`FrameworkConfig`] before it can
//!   replace the file (fail-closed);
//! * writes are atomic: tmp file in the same directory + `fsync` + `rename`
//!   (plus a best-effort parent-directory `fsync`);
//! * the last known-good file is kept as `<config>.bak`;
//! * section splicing replaces only the targeted top-level sections and
//!   preserves comments and every other section verbatim.

use crate::config::{FrameworkConfig, FrameworkSection, GrantDef, ShareDef, SpacesConfig};
use crate::error::CoreError;
use parking_lot::{Mutex, MutexGuard};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-wide lock serialising read-modify-write cycles on the framework
/// config file. Every component that rewrites a section of the config file
/// must hold this across its read and write.
static CONFIG_FILE_LOCK: Mutex<()> = Mutex::new(());

/// Shared lock for config-file read-modify-write cycles.
///
/// Prefer [`ConfigStore::with_locked_mut`] / [`ConfigStore::splice_sections`];
/// this is kept for callers that need to coordinate an entire multi-step
/// transaction. Do not nest it with a `ConfigStore` write (the mutex is not
/// re-entrant).
pub fn config_file_lock() -> &'static Mutex<()> {
    &CONFIG_FILE_LOCK
}

/// Acquire the process-wide config-file lock.
pub fn lock_config_file() -> MutexGuard<'static, ()> {
    CONFIG_FILE_LOCK.lock()
}

/// Handle to a config file. Cheap to clone; the lock is process-wide.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Backup path: `<config file>.bak` in the same directory.
    pub fn backup_path(&self) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(".bak");
        PathBuf::from(os)
    }

    /// Load and validate the config file. Missing, corrupt or invalid files
    /// are errors (fail-closed; no defaults fallback, no silent `.bak` swap).
    pub fn load(&self) -> Result<FrameworkConfig, CoreError> {
        let raw = self.read_raw()?;
        match FrameworkConfig::from_toml(&raw) {
            Ok(cfg) => Ok(cfg),
            Err(CoreError::Config(msg)) => {
                Err(CoreError::Config(format!("{}: {msg}", self.path.display())))
            }
            Err(e) => Err(e),
        }
    }

    /// Read the current raw config text. Missing/unreadable file is an error.
    pub fn read_raw(&self) -> Result<String, CoreError> {
        fs::read_to_string(&self.path)
            .map_err(|e| CoreError::Config(format!("cannot read {:?}: {e}", self.path)))
    }

    /// Read raw config text, returning `fallback` when the file does not exist
    /// yet (first-run / snapshot fallback).
    pub fn read_raw_or(&self, fallback: &str) -> Result<String, CoreError> {
        match fs::read_to_string(&self.path) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(fallback.to_string()),
            Err(e) => Err(CoreError::Config(format!(
                "cannot read {:?}: {e}",
                self.path
            ))),
        }
    }

    /// Lock, read the current file (empty string when absent), pass it to `f`,
    /// validate the returned text as [`FrameworkConfig`], then atomically
    /// replace the file. If `f` or validation fails, the file is untouched.
    pub fn with_locked_mut<F, T>(&self, f: F) -> Result<T, CoreError>
    where
        F: FnOnce(&str) -> Result<(String, T), CoreError>,
    {
        self.with_locked_mut_or("", f)
    }

    /// Like [`Self::with_locked_mut`], but uses `fallback` as the base text
    /// when the config file does not exist yet.
    pub fn with_locked_mut_or<F, T>(&self, fallback: &str, f: F) -> Result<T, CoreError>
    where
        F: FnOnce(&str) -> Result<(String, T), CoreError>,
    {
        let _guard = CONFIG_FILE_LOCK.lock();
        let base = self.read_raw_or(fallback)?;
        let (new_content, value) = f(&base)?;
        self.write_atomic_locked(&new_content)?;
        Ok(value)
    }

    /// Lock, read the current file, splice `fresh` over the named top-level
    /// sections, validate, and atomically write.
    pub fn splice_sections(&self, section_names: &[&str], fresh: &str) -> Result<(), CoreError> {
        let fresh = fresh.to_string();
        self.with_locked_mut(|base| {
            let out = crate::config_store::splice_sections(base, section_names, &fresh);
            Ok((out, ()))
        })
    }

    /// Persist a single app's config value under `[apps.<name>]` (and any
    /// nested tables / arrays-of-tables such as `[[apps.<name>.shares]]`).
    ///
    /// Every existing section whose header path is `apps.<name>` or starts
    /// with `apps.<name>.` is replaced; comments, other apps and unrelated
    /// sections are preserved verbatim. The resulting full config is
    /// validated as [`FrameworkConfig`] before the atomic write.
    pub fn save_app_config(&self, name: &str, value: &toml::Value) -> Result<(), CoreError> {
        let fresh = serialize_app_config(name, value)?;
        let fresh = fresh.as_str();
        self.with_locked_mut(|base| {
            let out = splice_app_sections(base, name, fresh);
            Ok((out, ()))
        })
    }

    /// Remove one app's config sections (`[apps.<name>]` and nested sections)
    /// while preserving comments and all other sections. Atomic + validated.
    pub fn remove_app_config(&self, name: &str) -> Result<(), CoreError> {
        self.with_locked_mut(|base| {
            let out = splice_app_sections(base, name, "");
            Ok((out, ()))
        })
    }

    /// Validate and persist the `[framework]` section only, splicing it over
    /// the existing section while preserving comments and every other section
    /// verbatim. The full resulting config is validated before the atomic
    /// write (existing [`ConfigStore`] guarantees).
    pub fn save_framework_section(&self, section: &FrameworkSection) -> Result<(), CoreError> {
        let section = section.normalized();
        section.validate()?;
        let fresh = serialize_framework_section(&section)?;
        self.splice_sections(&["framework"], &fresh)
    }

    /// Splice `[[shares]]`, `[[grants]]` and `[spaces]` into the config file,
    /// preserving comments and all other sections. Empty collections remove
    /// their corresponding section.
    pub fn splice_shares_grants(
        &self,
        shares: &[ShareDef],
        grants: &[GrantDef],
        spaces: &SpacesConfig,
    ) -> Result<(), CoreError> {
        let fresh = serialize_shares_grants(shares, grants, spaces);
        self.splice_sections(&["shares", "grants", "spaces"], &fresh)
    }

    /// Validate and restore the current config from `<config>.bak`.
    /// The main file must currently be unreadable/corrupt or is replaced by
    /// the backup (an intentionally explicit recovery operation; `load` itself
    /// never silently falls back).
    pub fn restore_backup(&self) -> Result<FrameworkConfig, CoreError> {
        let _guard = CONFIG_FILE_LOCK.lock();
        let bak = self.backup_path();
        let raw = fs::read_to_string(&bak)
            .map_err(|e| CoreError::Config(format!("cannot read backup {:?}: {e}", bak)))?;
        let cfg = match FrameworkConfig::from_toml(&raw) {
            Ok(c) => c,
            Err(CoreError::Config(msg)) => {
                return Err(CoreError::Config(format!(
                    "backup {:?} is invalid: {msg}",
                    bak
                )))
            }
            Err(e) => return Err(e),
        };
        self.write_atomic_locked(&raw)?;
        Ok(cfg)
    }

    /// Lock, validate then atomically write raw config text.
    pub fn write_raw(&self, raw: &str) -> Result<(), CoreError> {
        let _guard = CONFIG_FILE_LOCK.lock();
        self.write_atomic_locked(raw)
    }

    /// Caller must hold [`CONFIG_FILE_LOCK`].
    fn write_atomic_locked(&self, raw: &str) -> Result<(), CoreError> {
        // Parse-validate before touching anything on disk.
        if let Err(e) = FrameworkConfig::from_toml(raw) {
            return Err(CoreError::Config(format!(
                "refusing to write invalid config to {:?}: {e}",
                self.path
            )));
        }

        let parent = effective_parent(&self.path);
        fs::create_dir_all(parent).map_err(|e| {
            CoreError::Config(format!(
                "cannot create directory {:?} for {:?}: {e}",
                parent, self.path
            ))
        })?;

        // Keep the last known-good file (only overwrite `.bak` with valid TOML).
        self.save_backup_locked();

        write_atomic_file(&self.path, raw)
            .map_err(|e| CoreError::Config(format!("cannot write {:?}: {e}", self.path)))
    }

    fn save_backup_locked(&self) {
        let bak = self.backup_path();
        // Existing backups hold secrets too; never leave them group/world
        // readable, even if this write ends up skipping a backup rewrite.
        tighten_owner_only(&bak);
        let current = match fs::read_to_string(&self.path) {
            Ok(s) => s,
            Err(_) => return,
        };
        if FrameworkConfig::from_toml(&current).is_err() {
            // Never overwrite a good backup with a corrupt current file.
            return;
        }
        let same_content =
            fs::read_to_string(&bak).ok().as_deref() == Some(current.as_str());
        if same_content && backup_is_owner_only(&bak) {
            return;
        }
        if let Err(e) = write_atomic_file(&bak, &current) {
            log::warn!("config: cannot update backup {:?}: {e}", bak);
        }
    }
}

fn effective_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

#[cfg(unix)]
fn tighten_owner_only(path: &Path) {
    use rustix::fs::{fchmod, fstat, open, FileType, Mode, OFlags};
    let Ok(fd) = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let Ok(st) = fstat(&fd) else {
        return;
    };
    if !FileType::from_raw_mode(st.st_mode).is_file() {
        return;
    }
    if st.st_mode & 0o077 != 0 {
        let _ = fchmod(&fd, Mode::from_raw_mode(0o600));
    }
}

#[cfg(not(unix))]
fn tighten_owner_only(_path: &Path) {}

/// True when `path` is a regular file with no group/other permission bits.
fn backup_is_owner_only(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::symlink_metadata(path) {
            Ok(m) => m.file_type().is_file() && (m.permissions().mode() & 0o077 == 0),
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

fn tmp_sibling_path(target: &Path) -> PathBuf {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp_name = format!(".{name}.{}.{}.tmp", std::process::id(), n);
    target.with_file_name(tmp_name)
}

fn sync_dir(dir: &Path) {
    // Best effort: durability of the rename on Linux.
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}

/// Write `content` to `target` via a unique temp file in the same directory:
/// write + `fsync` + `rename` + directory `fsync`. On failure the temp file is
/// removed and `target` is untouched.
///
/// The config holds password hashes and plaintext API keys, so both new and
/// existing files are always written with owner-only mode `0600` (tightening
/// any broader pre-existing permissions on main config and backups).
fn write_atomic_file(target: &Path, content: &str) -> std::io::Result<()> {
    let parent = effective_parent(target);
    let tmp = tmp_sibling_path(target);

    let result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, target)?;
        sync_dir(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Serialize a fresh `[framework]` section.
pub fn serialize_framework_section(section: &FrameworkSection) -> Result<String, CoreError> {
    #[derive(serde::Serialize)]
    struct FrameworkFile<'a> {
        framework: &'a FrameworkSection,
    }
    toml::to_string_pretty(&FrameworkFile { framework: section })
        .map_err(|e| CoreError::Config(format!("cannot serialize framework config: {e}")))
}

/// Serialize `[spaces]`, `[[shares]]`, `[[grants]]` blocks. Returns an empty
/// string when all three are empty.
pub fn serialize_shares_grants(
    shares: &[ShareDef],
    grants: &[GrantDef],
    spaces: &SpacesConfig,
) -> String {
    #[derive(serde::Serialize)]
    struct SpacesSection<'a> {
        spaces: &'a SpacesConfig,
    }
    #[derive(serde::Serialize)]
    struct SharesSection<'a> {
        shares: &'a [ShareDef],
    }
    #[derive(serde::Serialize)]
    struct GrantsSection<'a> {
        grants: &'a [GrantDef],
    }

    let mut out = String::new();

    if !spaces.base_dirs.is_empty() {
        match toml::to_string_pretty(&SpacesSection { spaces }) {
            Ok(s) => {
                out.push_str(&s);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push('\n');
            }
            Err(e) => log::error!("config: serialize spaces: {e}"),
        }
    }
    if !shares.is_empty() {
        match toml::to_string_pretty(&SharesSection { shares }) {
            Ok(s) => {
                out.push_str(&s);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push('\n');
            }
            Err(e) => log::error!("config: serialize shares: {e}"),
        }
    }
    if !grants.is_empty() {
        match toml::to_string_pretty(&GrantsSection { grants }) {
            Ok(s) => {
                out.push_str(&s);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push('\n');
            }
            Err(e) => log::error!("config: serialize grants: {e}"),
        }
    }

    out
}

/// Splice `[[shares]]`, `[[grants]]` and `[spaces]` into `original`, preserving
/// comments and all other sections. Pure text helper (no disk IO); callers
/// that persist should use [`ConfigStore::splice_shares_grants`].
pub fn splice_shares_grants(
    original: &str,
    shares: &[ShareDef],
    grants: &[GrantDef],
    spaces: &SpacesConfig,
) -> String {
    let fresh = serialize_shares_grants(shares, grants, spaces);
    splice_sections(original, &["shares", "grants", "spaces"], &fresh)
}

/// Serialize one app's config value as `[apps.<name>]` (with nested
/// `[apps.<name>....]` tables / `[[apps.<name>....]]` arrays-of-tables
/// emitted by the TOML serializer when present).
pub fn serialize_app_config(name: &str, value: &toml::Value) -> Result<String, CoreError> {
    let mut app_table = toml::map::Map::new();
    app_table.insert(name.to_string(), value.clone());
    let mut root = toml::map::Map::new();
    root.insert("apps".to_string(), toml::Value::Table(app_table));
    toml::to_string_pretty(&toml::Value::Table(root))
        .map_err(|e| CoreError::Config(format!("cannot serialize app '{name}' config: {e}")))
}

/// Replace all sections belonging to app `name` (`[apps.<name>]` and any
/// nested `[apps.<name>....]` / `[[apps.<name>....]]` headers) in `original`
/// with `fresh`, preserving comments and every other section verbatim.
///
/// `fresh` is inserted at the position of the first replaced section; if no
/// matching section exists it is appended at the end. Pure text helper (no
/// disk IO); callers that persist should use [`ConfigStore::save_app_config`].
pub fn splice_app_sections(original: &str, name: &str, fresh: &str) -> String {
    splice_matching_sections(
        original,
        |path| path.len() >= 2 && path[0] == "apps" && path[1] == name,
        fresh,
    )
}

fn splice_matching_sections(
    original: &str,
    mut is_target: impl FnMut(&[String]) -> bool,
    fresh: &str,
) -> String {
    let mut before: Vec<&str> = Vec::new();
    let mut after: Vec<&str> = Vec::new();
    let mut found_first = false;
    let mut in_section = false;
    let mut pending: Vec<&str> = Vec::new();

    for line in original.lines() {
        let trimmed = line.trim();

        if let Some(path) = parse_header_path(trimmed) {
            if is_target(&path) {
                pending.clear();
                in_section = true;
                found_first = true;
                continue;
            } else {
                in_section = false;
                let target = if found_first { &mut after } else { &mut before };
                target.extend(pending.drain(..));
                target.push(line);
                continue;
            }
        }

        if in_section {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                pending.push(line);
            } else {
                pending.clear();
            }
        } else {
            let target = if found_first { &mut after } else { &mut before };
            target.extend(pending.drain(..));
            target.push(line);
        }
    }

    let before_str = before.join("\n");
    let after_str = after.join("\n");

    let mut out = before_str.trim_end().to_string();

    if !fresh.trim().is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(fresh.trim_end());
        out.push('\n');
    }

    let after_trimmed = after_str.trim_start();
    if !after_trimmed.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(after_trimmed);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    } else if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }

    out
}

/// Parse a TOML table / array-of-tables header line into its dotted key path
/// components (handling bare keys as well as basic/literal quoted keys).
/// Returns `None` for non-header lines or malformed headers.
fn parse_header_path(trimmed: &str) -> Option<Vec<String>> {
    let (inner, end) = if let Some(rest) = trimmed.strip_prefix("[[") {
        let close = rest.find("]]")?;
        (&rest[..close], 2 + close + 2)
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        (&rest[..close], 1 + close + 1)
    } else {
        return None;
    };
    let remainder = trimmed.get(end..)?.trim();
    if !remainder.is_empty() && !remainder.starts_with('#') {
        return None;
    }
    parse_dotted_key(inner)
}

fn parse_dotted_key(input: &str) -> Option<Vec<String>> {
    let mut chars = input.chars().peekable();
    let mut parts = Vec::new();
    loop {
        while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
            chars.next();
        }
        let part = match chars.peek().copied()? {
            '"' => {
                chars.next();
                let mut out = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => match chars.next()? {
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            'b' => out.push('\u{0008}'),
                            't' => out.push('\t'),
                            'n' => out.push('\n'),
                            'f' => out.push('\u{000C}'),
                            'r' => out.push('\r'),
                            other => out.push(other),
                        },
                        '"' => {
                            closed = true;
                            break;
                        }
                        c => out.push(c),
                    }
                }
                if !closed {
                    return None;
                }
                out
            }
            '\'' => {
                chars.next();
                let mut out = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    out.push(c);
                }
                if !closed {
                    return None;
                }
                out
            }
            _ => {
                let mut out = String::new();
                while let Some(&c) = chars.peek() {
                    if c == '.' || c.is_whitespace() {
                        break;
                    }
                    if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                        return None;
                    }
                    out.push(c);
                    chars.next();
                }
                if out.is_empty() {
                    return None;
                }
                out
            }
        };
        parts.push(part);
        while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
            chars.next();
        }
        match chars.next() {
            Some('.') => continue,
            None => break,
            Some(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Replace the named top-level TOML sections (either `[name]` tables or
/// `[[name]]` arrays-of-tables) with `fresh`, preserving the rest of the file
/// verbatim (comments, formatting and unrelated sections).
///
/// `fresh` is inserted at the position of the first matched section; if no
/// target section exists, it is appended at the end. Empty `fresh` removes the
/// matched sections.
pub fn splice_sections(original: &str, section_names: &[&str], fresh: &str) -> String {
    let names: Vec<String> = section_names
        .iter()
        .map(|n| n.trim().to_ascii_lowercase())
        .collect();

    let mut before: Vec<&str> = Vec::new();
    let mut after: Vec<&str> = Vec::new();
    let mut found_first = false;
    let mut in_section = false;

    let mut pending: Vec<&str> = Vec::new();

    for line in original.lines() {
        let trimmed = line.trim();

        let is_array_hdr =
            trimmed.starts_with("[[") && trimmed.ends_with("]]") && !trimmed.starts_with('#');
        let is_table_hdr =
            trimmed.starts_with('[') && !trimmed.starts_with("[[") && !trimmed.starts_with('#');

        if is_array_hdr || is_table_hdr {
            let inner = if is_array_hdr {
                &trimmed[2..trimmed.len() - 2]
            } else {
                &trimmed[1..trimmed.len() - 1]
            };
            let name = inner.trim().to_ascii_lowercase();
            if names.iter().any(|n| n == &name) {
                pending.clear();
                in_section = true;
                found_first = true;
                continue;
            } else {
                in_section = false;
                let target = if found_first { &mut after } else { &mut before };
                target.extend(pending.drain(..));
                target.push(line);
                continue;
            }
        }

        if in_section {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                pending.push(line);
            } else {
                pending.clear();
            }
        } else {
            let target = if found_first { &mut after } else { &mut before };
            target.extend(pending.drain(..));
            target.push(line);
        }
    }

    let before_str = before.join("\n");
    let after_str = after.join("\n");

    let mut out = before_str.trim_end().to_string();

    if !fresh.trim().is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(fresh.trim_end());
        out.push('\n');
    }

    let after_trimmed = after_str.trim_start();
    if !after_trimmed.is_empty() {
        out.push('\n');
        out.push_str(after_trimmed);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    } else if !out.ends_with('\n') {
        out.push('\n');
    }

    out
}
