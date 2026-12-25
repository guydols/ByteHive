//! SafeRoot — capability-based filesystem access for share content.
//!
//! All share/trash/.bh_filesync I/O must go through this module (v4.4 §3.1).
//! - `RelPath`: normal components only, `\` is a normal char, no `.`/`..`/NUL.
//! - `SafeRoot`: wraps a `cap_std::fs::Dir`, resolves through `openat2`
//!   (`RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS`) with an `openat` +
//!   `O_NOFOLLOW` component-wise fallback. Symlinks are never followed.

use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags, RenameFlags, ResolveFlags};
use rustix::io::Errno;

pub const BH_DIR: &str = ".bh_filesync";
pub const MARKER_FILE: &str = "share-id";

/// A validated relative path inside a root: normal components only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(PathBuf);

impl RelPath {
    /// Validate a share-relative path.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use bytehive_core::safefs::RelPath;
    ///
    /// let rel = RelPath::new(Path::new("docs/notes.txt")).unwrap();
    /// assert_eq!(rel.to_string(), "docs/notes.txt");
    ///
    /// // Absolute paths and traversal components are rejected.
    /// assert!(RelPath::new(Path::new("/etc/passwd")).is_err());
    /// assert!(RelPath::new(Path::new("../secret")).is_err());
    /// ```
    pub fn new(path: &Path) -> io::Result<Self> {
        let raw = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
        })?;
        if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') || raw.contains('\0') || raw.contains("//") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsafe path {:?}", path),
            ));
        }
        let mut out = PathBuf::new();
        for part in raw.split('/') {
            if part.is_empty() || part == "." || part == ".." {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsafe path component in {:?}", path),
                ));
            }
            out.push(part);
        }
        Ok(Self(out))
    }

    /// Parse and validate a share-relative path.
    ///
    /// # Examples
    ///
    /// ```
    /// use bytehive_core::safefs::RelPath;
    ///
    /// let rel = RelPath::parse("docs/notes.txt").unwrap();
    /// assert_eq!(rel.parent().unwrap().to_string(), "docs");
    ///
    /// // Dot components, `..` and absolute paths are rejected.
    /// assert!(RelPath::parse("a/./b").is_err());
    /// assert!(RelPath::parse("../secret").is_err());
    /// assert!(RelPath::parse("/etc/passwd").is_err());
    /// ```
    pub fn parse(s: &str) -> io::Result<Self> {
        Self::new(Path::new(s))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn parent(&self) -> Option<RelPath> {
        let p = self.0.parent()?;
        if p.as_os_str().is_empty() {
            return None;
        }
        Some(Self(p.to_path_buf()))
    }

    pub fn file_name(&self) -> &std::ffi::OsStr {
        self.0.file_name().expect("non-empty RelPath")
    }

    pub fn join(&self, rel: &RelPath) -> RelPath {
        Self(self.0.join(&rel.0))
    }

    pub fn push(&mut self, part: &str) -> io::Result<()> {
        if part.is_empty() || part == "." || part == ".." || part.contains('/') || part.contains('\0')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid path component {:?}", part),
            ));
        }
        self.0.push(part);
        Ok(())
    }

    pub fn starts_with(&self, prefix: &RelPath) -> bool {
        self.0.starts_with(&prefix.0)
    }

    pub fn to_string_lossy(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }

    pub fn from_os(parts: Vec<OsString>) -> io::Result<Self> {
        let mut rp = Self(PathBuf::new());
        for p in parts {
            let s = p.to_string_lossy();
            if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\0') {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid name"));
            }
            rp.0.push(p);
        }
        if rp.0.as_os_str().is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        }
        Ok(rp)
    }
}

impl std::fmt::Display for RelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone)]
pub struct DirEntryInfo {
    pub name: OsString,
    pub kind: EntryKind,
}

/// Check a user-supplied path for the reserved metadata component.
pub fn reject_bh_component(rel: &RelPath) -> io::Result<()> {
    for comp in rel.as_path().components() {
        if comp.as_os_str() == ".bh_filesync" {
            return Err(io::Error::new(io::ErrorKind::NotFound, "not found"));
        }
    }
    Ok(())
}

fn openat2_inner(
    dirfd: &impl AsFd,
    path: &Path,
    flags: OFlags,
    mode: Mode,
) -> io::Result<OwnedFd> {
    let resolve =
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    match rfs::openat2(dirfd, path, flags | OFlags::CLOEXEC, mode, resolve) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::NOSYS) | Err(rustix::io::Errno::INVAL) => {
            fallback_open_nofollow(dirfd, path, flags, mode)
        }
        Err(e) => Err(io::Error::from(e)),
    }
}

/// Component-wise `openat` with `O_NOFOLLOW` (fallback when openat2 is
/// unavailable). Intermediate components are opened as directories only.
fn fallback_open_nofollow(
    dirfd: &impl AsFd,
    path: &Path,
    flags: OFlags,
    mode: Mode,
) -> io::Result<OwnedFd> {
    let mut comps: Vec<Component<'_>> = path.components().collect();
    if comps.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    let leaf = comps.pop().unwrap();
    let Component::Normal(leaf_name) = leaf else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe path"));
    };
    // Duplicate the root fd for walking.
    let mut cur: OwnedFd = dirfd
        .as_fd()
        .try_clone_to_owned()
        .map_err(io::Error::from)?;
    for comp in comps {
        let Component::Normal(part) = comp else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe path"));
        };
        cur = rfs::openat(
            &cur,
            part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
    }
    let fd = rfs::openat(
        &cur,
        leaf_name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(io::Error::from)?;
    Ok(fd)
}

/// Metadata snapshot without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeMetadata {
    pub kind: EntryKind,
    pub size: u64,
    pub modified_ms: u64,
    pub mtime_s: i64,
    pub mtime_ns: u32,
    pub inode: u64,
}

impl SafeMetadata {
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }

    pub fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }

    pub fn is_symlink(&self) -> bool {
        self.kind == EntryKind::Symlink
    }
}

#[derive(Debug, Clone)]
pub struct SafeRoot {
    dir: std::sync::Arc<cap_std::fs::Dir>,
    path: PathBuf,
}

impl SafeRoot {
    /// Open a share root. Every component of `path` must be a real directory
    /// (no symlinks); `..`/`.` components and relative paths are rejected.
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "share root must be absolute",
            ));
        }
        for comp in path.components() {
            if !matches!(comp, Component::RootDir | Component::Normal(_)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "share root must be normalized (no . or ..)",
                ));
            }
        }
        let fd = rfs::openat2(
            rfs::CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|e| {
            let io_e: io::Error = e.into();
            match io_e.kind() {
                io::ErrorKind::InvalidInput => io_e,
                _ if matches!(e, rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    io::Error::new(io::ErrorKind::NotFound, "share root not found")
                }
                _ => io_e,
            }
        })?;
        let file: File = fd.into();
        Ok(Self {
            dir: std::sync::Arc::new(cap_std::fs::Dir::from_std_file(file)),
            path: path.to_path_buf(),
        })
    }

    pub fn fd(&self) -> impl AsFd + '_ {
        self.dir.as_ref()
    }

    /// The configured root path (normalized as passed to [`SafeRoot::open`]).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Absolute path for a validated relative path (display / cache keys).
    pub fn abs_path(&self, rel: &RelPath) -> PathBuf {
        self.path.join(rel.as_path())
    }

    /// Stat a path without following symlinks.
    pub fn metadata(&self, rel: &RelPath) -> io::Result<Option<SafeMetadata>> {
        let Some(st) = self.symlink_metadata(rel)? else {
            return Ok(None);
        };
        Ok(Some(meta_from_stat(&st)))
    }

    /// Stat the root directory itself.
    pub fn root_metadata(&self) -> io::Result<SafeMetadata> {
        let st = rfs::fstat(self.dir.as_fd()).map_err(io::Error::from)?;
        Ok(meta_from_stat(&st))
    }

    fn open_at(
        &self,
        rel: &RelPath,
        flags: OFlags,
        mode: Mode,
    ) -> io::Result<OwnedFd> {
        openat2_inner(&self.dir, rel.as_path(), flags, mode)
    }

    /// Open a regular file for reading without following symlinks.
    pub fn open_read(&self, rel: &RelPath) -> io::Result<File> {
        let fd = self.open_at(rel, OFlags::RDONLY | OFlags::NOFOLLOW, Mode::empty())?;
        let md = rfs::fstat(&fd).map_err(io::Error::from)?;
        let ft = rfs::FileType::from_raw_mode(md.st_mode);
        if !ft.is_file() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "not a file"));
        }
        Ok(fd.into())
    }

    /// Open a subdirectory handle, no symlink components.
    pub fn open_dir(&self, rel: &RelPath) -> io::Result<cap_std::fs::Dir> {
        let fd = self.open_at(
            rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        Ok(cap_std::fs::Dir::from_std_file(fd.into()))
    }

    /// Stat without following symlinks (neither the leaf nor any parent
    /// component). `None` if missing; Err on a symlink in an ancestor.
    pub fn symlink_metadata(&self, rel: &RelPath) -> io::Result<Option<rfs::Stat>> {
        // Open the parent directory strictly (no symlink components), then
        // stat the single leaf component with SYMLINK_NOFOLLOW.
        let res = match rel.parent() {
            Some(parent) => match self.open_dir_no_follow_fd(&parent) {
                Ok(parent_fd) => {
                    rfs::statat(&parent_fd, rel.file_name(), AtFlags::SYMLINK_NOFOLLOW)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            },
            None => rfs::statat(self.fd(), rel.file_name(), AtFlags::SYMLINK_NOFOLLOW),
        };
        match res {
            Ok(st) => Ok(Some(st)),
            Err(rustix::io::Errno::NOENT) | Err(rustix::io::Errno::NOTDIR) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn kind(&self, rel: &RelPath) -> io::Result<Option<EntryKind>> {
        Ok(self.symlink_metadata(rel)?.map(|st| kind_of(st.st_mode)))
    }

    pub fn is_symlink(&self, rel: &RelPath) -> io::Result<bool> {
        Ok(matches!(self.kind(rel)?, Some(EntryKind::Symlink)))
    }

    /// Read a whole file (regular files only; no symlinks).
    pub fn read(&self, rel: &RelPath) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let mut f = self.open_read(rel)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn read_to_string(&self, rel: &RelPath) -> io::Result<String> {
        let bytes = self.read(rel)?;
        String::from_utf8(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8"))
    }

    /// Create a new file exclusively (`create_new` semantics).
    pub fn create_new(&self, rel: &RelPath, data: &[u8]) -> io::Result<()> {
        let fd = self.open_at(
            rel,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o644),
        )?;
        let mut f: File = fd.into();
        use std::io::Write;
        f.write_all(data)?;
        rfs::fsync(&f).map_err(io::Error::from)?;
        Ok(())
    }

    /// Atomic write: tmp file in the same directory, fsync, rename over dest.
    /// The temp file starts owner-only (0600) while content is written, then
    /// receives the destination's existing regular-file mode (or 0644 for new
    /// files) before the atomic rename. Parent directories must already exist.
    pub fn write_atomic(&self, rel: &RelPath, data: &[u8]) -> io::Result<()> {
        let parent_fd = self.open_parent_fd(rel)?;
        // Preserve the mode of an existing regular file without following a
        // destination symlink (replacing a symlink uses the new-file mode).
        let existing_mode = existing_regular_mode(&parent_fd, rel.file_name());
        let (tmp_name, mut f) = create_temp_file(&parent_fd, rel)?;
        let res = (|| -> io::Result<()> {
            use std::io::Write;
            f.write_all(data)?;
            finalize_temp_mode(&f, existing_mode)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = res {
            drop(f);
            unlink_tmp(&parent_fd, &tmp_name);
            return Err(e);
        }
        drop(f);
        if let Err(e) = rename_replace_at(&parent_fd, &tmp_name, rel.file_name()) {
            unlink_tmp(&parent_fd, &tmp_name);
            return Err(e);
        }
        rfs::fsync(&parent_fd).map_err(io::Error::from)?;
        Ok(())
    }

    /// Like [`Self::write_atomic`] but refuses to replace an existing
    /// destination (`io::ErrorKind::AlreadyExists`); the temp file is cleaned
    /// up on conflict or any other error.
    pub fn write_atomic_noreplace(&self, rel: &RelPath, data: &[u8]) -> io::Result<()> {
        let parent_fd = self.open_parent_fd(rel)?;
        let existing_mode = existing_regular_mode(&parent_fd, rel.file_name());
        let (tmp_name, mut f) = create_temp_file(&parent_fd, rel)?;
        let res = (|| -> io::Result<()> {
            use std::io::Write;
            f.write_all(data)?;
            finalize_temp_mode(&f, existing_mode)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = res {
            drop(f);
            unlink_tmp(&parent_fd, &tmp_name);
            return Err(e);
        }
        drop(f);
        if let Err(e) = rename_noreplace_at(
            &parent_fd,
            std::ffi::OsStr::new(&tmp_name),
            &parent_fd,
            rel.file_name(),
        ) {
            unlink_tmp(&parent_fd, &tmp_name);
            return Err(e);
        }
        rfs::fsync(&parent_fd).map_err(io::Error::from)?;
        Ok(())
    }

    /// Copy a regular file into a temp file in the destination parent, fsync
    /// it, then atomically rename it over `to` (replacing an existing
    /// destination and preserving its mode when it is a regular file).
    /// Returns the number of bytes copied.
    pub fn copy_file_atomic(&self, from: &RelPath, to: &RelPath) -> io::Result<u64> {
        let mut src = self.open_read(from)?;
        let parent_fd = self.open_parent_fd(to)?;
        let existing_mode = existing_regular_mode(&parent_fd, to.file_name());
        let (tmp_name, mut tmp) = create_temp_file(&parent_fd, to)?;
        let res = (|| -> io::Result<u64> {
            let bytes = std::io::copy(&mut src, &mut tmp)?;
            finalize_temp_mode(&tmp, existing_mode)?;
            tmp.sync_all()?;
            Ok(bytes)
        })();
        let bytes = match res {
            Ok(bytes) => bytes,
            Err(e) => {
                drop(tmp);
                unlink_tmp(&parent_fd, &tmp_name);
                return Err(e);
            }
        };
        drop(tmp);
        if let Err(e) = rename_replace_at(&parent_fd, &tmp_name, to.file_name()) {
            unlink_tmp(&parent_fd, &tmp_name);
            return Err(e);
        }
        rfs::fsync(&parent_fd).map_err(io::Error::from)?;
        Ok(bytes)
    }

    fn open_dir_no_follow_fd(&self, rel: &RelPath) -> io::Result<OwnedFd> {
        openat2_inner(
            &self.dir,
            rel.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
    }

    /// Open an existing regular file for writing without truncating or following symlinks.
    pub fn open_write_existing(&self, rel: &RelPath) -> io::Result<File> {
        let fd = self.open_at(rel, OFlags::WRONLY | OFlags::NOFOLLOW, Mode::empty())?;
        let md = rfs::fstat(&fd).map_err(io::Error::from)?;
        if !rfs::FileType::from_raw_mode(md.st_mode).is_file() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "not a file"));
        }
        Ok(fd.into())
    }

    /// Create or truncate a regular file (never follows symlinks).
    pub fn open_create_truncate(&self, rel: &RelPath) -> io::Result<File> {
        let fd = self.open_at(
            rel,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o644),
        )?;
        Ok(fd.into())
    }

    /// Open a file for append, creating it if needed (never follows symlinks).
    pub fn open_append_create(&self, rel: &RelPath) -> io::Result<File> {
        let fd = self.open_at(
            rel,
            OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o644),
        )?;
        Ok(fd.into())
    }

    /// Set mtime on an existing path without following symlinks.
    pub fn set_mtime(&self, rel: &RelPath, mtime_s: i64, mtime_ns: u32) -> io::Result<()> {
        let parent = self.open_parent_fd(rel)?;
        let ts = rfs::Timespec {
            tv_sec: mtime_s as _,
            tv_nsec: mtime_ns as _,
        };
        let times = rfs::Timestamps {
            last_access: ts,
            last_modification: ts,
        };
        rfs::utimensat(&parent, rel.file_name(), &times, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)
    }

    /// Create directories component-wise without following symlinks.
    pub fn create_dir_all(&self, rel: &RelPath) -> io::Result<()> {
        let mut cur: OwnedFd = self
            .dir
            .as_fd()
            .try_clone_to_owned()
            .map_err(io::Error::from)?;
        let mut acc = RelPath(PathBuf::new());
        for comp in rel.as_path().components() {
            let Component::Normal(part) = comp else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe"));
            };
            acc.push(&part.to_string_lossy())?;
            match rfs::openat(
                &cur,
                part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => cur = fd,
                Err(rustix::io::Errno::NOENT) => {
                    match rfs::mkdirat(&cur, part, Mode::from_raw_mode(0o755)) {
                        Ok(()) => {}
                        Err(rustix::io::Errno::EXIST) => {}
                        Err(e) => return Err(e.into()),
                    }
                    let fd = rfs::openat(
                        &cur,
                        part,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(io::Error::from)?;
                    cur = fd;
                }
                Err(e) => {
                    let io_e: io::Error = e.into();
                    if matches!(e, rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) {
                        return Err(io::Error::new(io::ErrorKind::NotADirectory, "symlink"));
                    }
                    return Err(io_e);
                }
            }
        }
        Ok(())
    }

    pub fn remove_file(&self, rel: &RelPath) -> io::Result<()> {
        match self.kind(rel)? {
            Some(EntryKind::Symlink) | Some(EntryKind::File) | Some(EntryKind::Other) => {}
            Some(EntryKind::Dir) => {
                return Err(io::Error::new(io::ErrorKind::IsADirectory, "is dir"))
            }
            None => return Err(io::Error::new(io::ErrorKind::NotFound, "not found")),
        }
        let parent = self.open_parent_fd(rel)?;
        rfs::unlinkat(&parent, rel.file_name(), AtFlags::empty()).map_err(io::Error::from)
    }

    fn remove_dir_impl(&self, dirfd: impl AsFd + Copy, rel: &RelPath) -> io::Result<()> {
        let dir = rfs::openat(
            dirfd,
            rel.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let dir_file: File = dir.into();
        let capdir = cap_std::fs::Dir::from_std_file(dir_file);
        for entry in capdir.entries()?.flatten() {
            let name = entry.file_name();
            let child = RelPath::from_os(vec![name.clone()])?;
            let st = rfs::statat(capdir.as_fd(), name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                .map_err(io::Error::from)?;
            match kind_of(st.st_mode) {
                EntryKind::Dir => self.remove_dir_impl(capdir.as_fd(), &child)?,
                _ => {
                    rfs::unlinkat(capdir.as_fd(), name.as_os_str(), AtFlags::empty())
                        .map_err(io::Error::from)?;
                }
            }
        }
        drop(capdir);
        rfs::unlinkat(dirfd, rel.as_path(), AtFlags::REMOVEDIR).map_err(io::Error::from)
    }

    pub fn remove_dir_all(&self, rel: &RelPath) -> io::Result<()> {
        match self.kind(rel)? {
            Some(EntryKind::Dir) => {}
            Some(_) => return Err(io::Error::new(io::ErrorKind::NotADirectory, "not dir")),
            None => return Err(io::Error::new(io::ErrorKind::NotFound, "not found")),
        }
        self.remove_dir_impl(self.dir.as_fd(), rel)
    }

    fn open_parent_fd(&self, rel: &RelPath) -> io::Result<OwnedFd> {
        match rel.parent() {
            Some(p) => self.open_dir_no_follow_fd(&p),
            None => self
                .dir
                .as_fd()
                .try_clone_to_owned()
                .map_err(io::Error::from),
        }
    }

    /// Rename within the same SafeRoot (atomic on the same filesystem).
    pub fn rename(&self, from: &RelPath, to: &RelPath) -> io::Result<()> {
        let from_parent = self.open_parent_fd(from)?;
        let to_parent = self.open_parent_fd(to)?;
        rfs::renameat(&from_parent, from.file_name(), &to_parent, to.file_name())
            .map_err(io::Error::from)
    }

    /// Rename without replacing an existing destination; returns
    /// `io::ErrorKind::AlreadyExists` on conflict.
    ///
    /// Uses `renameat2(RENAME_NOREPLACE)`; on filesystems that do not support
    /// the flag it falls back to a stat + plain rename check (inherent TOCTOU
    /// race on those filesystems).
    pub fn rename_noreplace(&self, from: &RelPath, to: &RelPath) -> io::Result<()> {
        let from_parent = self.open_parent_fd(from)?;
        let to_parent = self.open_parent_fd(to)?;
        rename_noreplace_at(
            &from_parent,
            from.file_name(),
            &to_parent,
            to.file_name(),
        )
    }

    /// List a directory. Symlinks are reported (callers omit them).
    pub fn read_dir(&self, rel: &RelPath) -> io::Result<Vec<DirEntryInfo>> {
        let fd = self.open_at(
            rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        self.read_dir_from_fd(fd)
    }

    /// List the root directory itself.
    pub fn read_dir_root(&self) -> io::Result<Vec<DirEntryInfo>> {
        let fd = self
            .dir
            .as_fd()
            .try_clone_to_owned()
            .map_err(io::Error::from)?;
        self.read_dir_from_fd(fd)
    }

    fn read_dir_from_fd(&self, fd: OwnedFd) -> io::Result<Vec<DirEntryInfo>> {
        let file: File = fd.into();
        let capdir = cap_std::fs::Dir::from_std_file(file);
        let mut out = Vec::new();
        for entry in capdir.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            let st = rfs::statat(
                capdir.as_fd(),
                name.as_os_str(),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(io::Error::from)?;
            out.push(DirEntryInfo {
                name,
                kind: kind_of(st.st_mode),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Recursively walks the tree without following symlinks. Returns all
    /// regular files and directories (symlinks omitted), and collects
    /// unreadable directory paths.
    pub fn walk(&self) -> (Vec<(RelPath, EntryKind)>, Vec<RelPath>) {
        let mut entries = Vec::new();
        let mut unreadable = Vec::new();
        // Use an empty internal dir handle for the root listing.
        let root_fd = match self.dir.as_fd().try_clone_to_owned() {
            Ok(fd) => fd,
            Err(_) => {
                return (entries, unreadable);
            }
        };
        let root_dir = cap_std::fs::Dir::from_std_file(File::from(root_fd));
        self.walk_dir(&root_dir, None, &mut entries, &mut unreadable);
        (entries, unreadable)
    }

    fn walk_dir(
        &self,
        dir: &cap_std::fs::Dir,
        prefix: Option<&RelPath>,
        entries: &mut Vec<(RelPath, EntryKind)>,
        unreadable: &mut Vec<RelPath>,
    ) {
        let listing: io::Result<Vec<(OsString, EntryKind)>> = dir
            .entries()
            .and_then(|it| {
                let mut v = Vec::new();
                for e in it {
                    let e = e?;
                    let name = e.file_name();
                    let st = rfs::statat(dir.as_fd(), name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(io::Error::from)?;
                    v.push((name, kind_of(st.st_mode)));
                }
                Ok(v)
            });
        let listing = match listing {
            Ok(l) => l,
            Err(_) => {
                if let Some(p) = prefix {
                    unreadable.push(p.clone());
                }
                return;
            }
        };
        for (name, kind) in listing {
            let name_str = name.to_string_lossy().into_owned();
            let mut parts: Vec<OsString> = Vec::new();
            if let Some(p) = prefix {
                for c in p.as_path().components() {
                    if let Component::Normal(part) = c {
                        parts.push(part.to_os_string());
                    }
                }
            }
            parts.push(OsString::from(name_str.clone()));
            let child = match RelPath::from_os(parts) {
                Ok(c) => c,
                Err(_) => continue,
            };
            match kind {
                EntryKind::Symlink => continue,
                EntryKind::Dir => {
                    entries.push((child.clone(), EntryKind::Dir));
                    match dir.open_dir_nofollow_local(&name_str) {
                        Ok(sub) => self.walk_dir(&sub, Some(&child), entries, unreadable),
                        Err(_) => unreadable.push(child),
                    }
                }
                EntryKind::File | EntryKind::Other => entries.push((child, kind)),
            }
        }
    }
}

trait OpenDirNoFollow {
    fn open_dir_nofollow_local(&self, name: &str) -> io::Result<cap_std::fs::Dir>;
}

impl OpenDirNoFollow for cap_std::fs::Dir {
    fn open_dir_nofollow_local(&self, name: &str) -> io::Result<cap_std::fs::Dir> {
        let fd = rfs::openat(
            self.as_fd(),
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let file: File = fd.into();
        Ok(cap_std::fs::Dir::from_std_file(file))
    }
}

fn unlink_tmp(parent_fd: &OwnedFd, name: &str) {
    let _ = rfs::unlinkat(parent_fd, name, AtFlags::empty());
}

fn existing_regular_mode(parent_fd: &OwnedFd, name: &std::ffi::OsStr) -> Option<Mode> {
    match rfs::statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if rfs::FileType::from_raw_mode(st.st_mode).is_file() => {
            Some(Mode::from_raw_mode(st.st_mode & 0o7777))
        }
        _ => None,
    }
}

/// Create a temporary sibling file with owner-only mode (0600) from the
/// start, so secret content is never briefly group/world readable before the
/// final destination mode is applied and the file is renamed into place.
fn create_temp_file(
    parent_fd: &OwnedFd,
    target: &RelPath,
) -> io::Result<(String, File)> {
    let tmp_name = format!(
        ".{}.tmp-{}",
        target.file_name().to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    );
    let fd = rfs::openat(
        parent_fd,
        tmp_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(io::Error::from)?;
    Ok((tmp_name, fd.into()))
}

/// Apply the destination's existing mode when replacing a regular file, or
/// the default new-file mode 0644, before the atomic rename.
fn finalize_temp_mode(f: &File, existing_mode: Option<Mode>) -> io::Result<()> {
    let mode = existing_mode.unwrap_or_else(|| Mode::from_raw_mode(0o644));
    rfs::fchmod(f, mode).map_err(io::Error::from)
}

fn rename_replace_at(parent_fd: &OwnedFd, from_name: &str, to_name: &std::ffi::OsStr) -> io::Result<()> {
    rfs::renameat(parent_fd, from_name, parent_fd, to_name).map_err(io::Error::from)
}

fn already_exists_error() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "destination already exists")
}

fn rename_noreplace_at(
    from_parent: &OwnedFd,
    from_name: &std::ffi::OsStr,
    to_parent: &OwnedFd,
    to_name: &std::ffi::OsStr,
) -> io::Result<()> {
    match rfs::renameat_with(
        from_parent,
        from_name,
        to_parent,
        to_name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::EXIST || e == Errno::NOTEMPTY => Err(already_exists_error()),
        Err(e)
            if matches!(
                e,
                Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP
            ) =>
        {
            // Filesystem/kernel does not support RENAME_NOREPLACE. Fall back
            // to an existence check + plain rename (racy on such filesystems).
            match rfs::statat(to_parent, to_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Err(already_exists_error()),
                Err(Errno::NOENT) => {
                    rfs::renameat(from_parent, from_name, to_parent, to_name)
                        .map_err(io::Error::from)
                }
                Err(e) => Err(io::Error::from(e)),
            }
        }
        Err(e) => Err(io::Error::from(e)),
    }
}

fn meta_from_stat(st: &rfs::Stat) -> SafeMetadata {
    let mtime_s = st.st_mtime as i64;
    let mtime_ns = st.st_mtime_nsec as u32;
    let modified_ms = if mtime_s >= 0 {
        (mtime_s as u64)
            .saturating_mul(1000)
            .saturating_add(mtime_ns as u64 / 1_000_000)
    } else {
        0
    };
    let kind = kind_of(st.st_mode);
    SafeMetadata {
        kind,
        size: if kind == EntryKind::File {
            st.st_size.max(0) as u64
        } else {
            0
        },
        modified_ms,
        mtime_s,
        mtime_ns,
        inode: st.st_ino as u64,
    }
}

fn kind_of(mode: u32) -> EntryKind {
    let ft = rfs::FileType::from_raw_mode(mode);
    if ft.is_symlink() {
        EntryKind::Symlink
    } else if ft.is_dir() {
        EntryKind::Dir
    } else if ft.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

/// True when a path has no symlink component (strict open via `SafeRoot`).
pub fn open_strict_dir(path: &Path) -> io::Result<SafeRoot> {
    SafeRoot::open(path)
}

/// Share marker state (`<root>/.bh_filesync/share-id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MarkerState {
    Binding,
    Bound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareMarker {
    pub share_id: String,
    pub state: MarkerState,
}

fn marker_rel() -> RelPath {
    RelPath(PathBuf::from(BH_DIR).join(MARKER_FILE))
}

fn bh_dir_rel() -> RelPath {
    RelPath(PathBuf::from(BH_DIR))
}

/// Read the share marker. `Ok(None)` when the marker file is missing.
/// Errors on unreadable/corrupt markers or symlinked paths.
pub fn read_marker(root: &Path) -> io::Result<Option<ShareMarker>> {
    let safe = SafeRoot::open(root)?;
    let rel = marker_rel();
    match safe.read(&rel) {
        Ok(bytes) => {
            let marker: ShareMarker = serde_json::from_slice(&bytes).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid share marker: {e}"),
                )
            })?;
            if marker.share_id.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "share marker has empty share_id",
                ));
            }
            Ok(Some(marker))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write the share marker atomically (bootstrap tmp + rename + fsync).
/// Never creates a share id; callers own marker lifecycle.
pub fn write_marker(root: &Path, marker: &ShareMarker) -> io::Result<()> {
    let safe = SafeRoot::open(root)?;
    safe.create_dir_all(&bh_dir_rel())?;
    if matches!(safe.kind(&marker_rel())?, Some(EntryKind::Symlink)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to write marker over a symlink",
        ));
    }
    let raw = serde_json::to_vec_pretty(marker)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    safe.write_atomic(&marker_rel(), &raw)
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_safefs.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_safefs_properties.rs"]
mod property_tests;
