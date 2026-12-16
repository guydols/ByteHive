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

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags, ResolveFlags};

pub const BH_DIR: &str = ".bh_filesync";
pub const MARKER_FILE: &str = "share-id";

/// A validated relative path inside a root: normal components only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(PathBuf);

impl RelPath {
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
    /// The destination is replaced even if it is a symlink (the symlink is
    /// not followed). Parent directories must already exist.
    pub fn write_atomic(&self, rel: &RelPath, data: &[u8]) -> io::Result<()> {
        let parent = rel.parent();
        let parent_fd: OwnedFd = match &parent {
            Some(p) => self.open_dir_no_follow_fd(p)?,
            None => self
                .dir
                .as_fd()
                .try_clone_to_owned()
                .map_err(io::Error::from)?,
        };
        let tmp_name = format!(
            ".{}.tmp-{}",
            rel.file_name().to_string_lossy(),
            uuid::Uuid::new_v4().simple()
        );
        let fd = rfs::openat(
            &parent_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map_err(io::Error::from)?;
        let mut f: File = fd.into();
        use std::io::Write;
        let res = (|| -> io::Result<()> {
            f.write_all(data)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = res {
            let _ = rfs::unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(e);
        }
        drop(f);
        let r = rfs::renameat(
            &parent_fd,
            tmp_name.as_str(),
            &parent_fd,
            rel.file_name(),
        );
        if r.is_err() {
            let _ = rfs::unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
        }
        r.map_err(io::Error::from)?;
        rfs::fsync(&parent_fd).map_err(io::Error::from)?;
        Ok(())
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
        let parent = self.open_parent_fd(rel)?;
        self.remove_dir_impl(parent.as_fd(), rel)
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
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn rel(s: &str) -> RelPath {
        RelPath::parse(s).unwrap()
    }

    #[test]
    fn relpath_validation() {
        assert!(RelPath::parse("a/b.txt").is_ok());
        assert!(RelPath::parse("a\\b.txt").is_ok()); // backslash is a normal char
        assert!(RelPath::parse("../x").is_err());
        assert!(RelPath::parse("/abs").is_err());
        assert!(RelPath::parse("a//b").is_err() || RelPath::new(Path::new("a//b")).is_err());
        assert!(RelPath::parse("").is_err());
        assert!(RelPath::parse("a/").is_err());
        assert!(RelPath::parse("a/./b").is_err());
        assert!(RelPath::parse("a/../b").is_err());
        assert!(RelPath::parse("a\0b").is_err());
        let r = rel("a/b.txt");
        assert_eq!(r.parent().unwrap().to_string_lossy(), "a");
        assert_eq!(r.file_name(), "b.txt");
    }

    #[test]
    fn backslash_is_regular_file_name() {
        let d = tempfile::tempdir().unwrap();
        let root = SafeRoot::open(d.path()).unwrap();
        root.write_atomic(&rel("weird\\name.txt"), b"hi").unwrap();
        assert_eq!(root.read(&rel("weird\\name.txt")).unwrap(), b"hi");
        assert!(root.symlink_metadata(&rel("weird\\name.txt")).unwrap().is_some());
    }

    #[test]
    fn open_blocks_symlink_file_and_dir() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
        std::fs::create_dir(outside.path().join("outdir")).unwrap();
        std::fs::write(outside.path().join("outdir/x.txt"), b"x").unwrap();
        std::fs::write(d.path().join("real.txt"), b"ok").unwrap();
        symlink(outside.path().join("secret.txt"), d.path().join("link.txt")).unwrap();
        symlink(outside.path().join("outdir"), d.path().join("linkdir")).unwrap();
        let root = SafeRoot::open(d.path()).unwrap();
        assert!(root.open_read(&rel("link.txt")).is_err());
        assert!(root.read(&rel("link.txt")).is_err());
        assert!(root.open_read(&rel("linkdir/x.txt")).is_err());
        assert!(root.open_dir(&rel("linkdir")).is_err());
        assert!(root.read(&rel("real.txt")).is_ok());
        assert_eq!(root.kind(&rel("link.txt")).unwrap(), Some(EntryKind::Symlink));
        assert_eq!(root.kind(&rel("linkdir")).unwrap(), Some(EntryKind::Symlink));
    }

    #[test]
    fn root_with_symlink_component_rejected() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = d.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(SafeRoot::open(&link).is_err());
        assert!(SafeRoot::open(d.path()).is_ok());
    }

    #[test]
    fn walk_omits_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("s.txt"), b"s").unwrap();
        std::fs::write(d.path().join("a.txt"), b"a").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/b.txt"), b"b").unwrap();
        symlink(outside.path().join("s.txt"), d.path().join("link.txt")).unwrap();
        symlink(outside.path(), d.path().join("linkdir")).unwrap();
        let root = SafeRoot::open(d.path()).unwrap();
        let (mut entries, unreadable) = root.walk();
        assert!(unreadable.is_empty());
        entries.sort_by(|a, b| a.0.to_string_lossy().cmp(&b.0.to_string_lossy()));
        let names: Vec<String> = entries.iter().map(|e| e.0.to_string_lossy()).collect();
        assert_eq!(names, vec!["a.txt", "sub", "sub/b.txt"]);
    }

    #[test]
    fn write_atomic_replaces_and_is_never_partial() {
        let d = tempfile::tempdir().unwrap();
        let root = Arc::new(SafeRoot::open(d.path()).unwrap());
        root.write_atomic(&rel("f.bin"), b"hello").unwrap();
        assert_eq!(root.read(&rel("f.bin")).unwrap(), b"hello");
        // Concurrent reader sees only complete versions while writer flips content.
        let stop = Arc::new(AtomicBool::new(false));
        let root2 = Arc::clone(&root);
        let stop2 = Arc::clone(&stop);
        let reader = std::thread::spawn(move || {
            let a = vec![b'a'; 4096];
            let b = vec![b'b'; 4096];
            let initial = b"hello".to_vec();
            while !stop2.load(Ordering::Relaxed) {
                let data = root2.read(&rel("f.bin")).unwrap();
                assert!(
                    data == initial || data == a || data == b,
                    "partial read: {}",
                    data.len()
                );
            }
        });
        let a = vec![b'a'; 4096];
        let b = vec![b'b'; 4096];
        for i in 0..200 {
            root.write_atomic(&rel("f.bin"), if i % 2 == 0 { &a } else { &b }).unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        // Overwriting a symlink replaces the link, never writes through it.
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        std::fs::write(&victim, b"orig").unwrap();
        symlink(&victim, d.path().join("sym")).unwrap();
        root.write_atomic(&rel("sym"), b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"orig");
        assert_eq!(root.read(&rel("sym")).unwrap(), b"new");
    }

    #[test]
    fn toctou_swap_never_reads_outside() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("x.txt"), b"SECRET-OUTSIDE").unwrap();
        std::fs::create_dir(d.path().join("swap")).unwrap();
        std::fs::write(d.path().join("swap/x.txt"), b"INSIDE").unwrap();
        let inside = d.path().join("swap");
        let root = Arc::new(SafeRoot::open(d.path()).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let swap_path = d.path().to_path_buf();
        let outside_path = outside.path().to_path_buf();
        let swapper = std::thread::spawn(move || {
            let sp = swap_path.join("swap");
            let real = swap_path.join("swap-real");
            while !stop2.load(Ordering::Relaxed) {
                let _ = std::fs::rename(&sp, &real);
                let _ = symlink(&outside_path, &sp);
                let _ = std::fs::remove_file(&sp);
                let _ = std::fs::rename(&real, &sp);
            }
        });
        let mut saw_secret = false;
        for _ in 0..5000 {
            if let Ok(data) = root.read(&rel("swap/x.txt")) {
                if data == b"SECRET-OUTSIDE" {
                    saw_secret = true;
                    break;
                }
            }
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(!saw_secret, "TOCTOU leaked file outside root");
        let _ = inside;
    }

    #[test]
    fn create_dir_all_nofollow_and_rename() {
        let d = tempfile::tempdir().unwrap();
        let root = SafeRoot::open(d.path()).unwrap();
        root.create_dir_all(&rel("a/b/c")).unwrap();
        assert_eq!(root.kind(&rel("a/b/c")).unwrap(), Some(EntryKind::Dir));
        root.rename(&rel("a/b/c"), &rel("a/c2")).unwrap();
        assert_eq!(root.kind(&rel("a/b/c")).unwrap(), None);
        assert_eq!(root.kind(&rel("a/c2")).unwrap(), Some(EntryKind::Dir));
        // Symlink dir must not be traversed by create_dir_all.
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), d.path().join("esc")).unwrap();
        assert!(root.create_dir_all(&rel("esc/new")).is_err());
        assert!(!outside.path().join("new").exists());
    }

    #[test]
    fn remove_dir_all_does_not_follow_symlink() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep.txt"), b"keep").unwrap();
        std::fs::create_dir(d.path().join("dir")).unwrap();
        std::fs::write(d.path().join("dir/a.txt"), b"a").unwrap();
        symlink(outside.path(), d.path().join("dir/link")).unwrap();
        let root = SafeRoot::open(d.path()).unwrap();
        root.remove_dir_all(&rel("dir")).unwrap();
        assert!(root.kind(&rel("dir")).unwrap().is_none());
        assert_eq!(std::fs::read(outside.path().join("keep.txt")).unwrap(), b"keep");
    }
}
