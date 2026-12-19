//! Server logging: stderr (unchanged), a rotated server log file that mirrors
//! every stderr record, and a rotated JSON-lines file recording bus traffic.
//!
//! Layout under the logs root (default `<binary dir>/logs`, see
//! [`resolve_log_dir`]):
//!
//! ```text
//! logs/server/server.log        active server log (same records as stderr)
//! logs/server/server.log.1..N   rotated copies, newest = .1
//! logs/bus/bus.jsonl            active bus record, one JSON object per line
//! logs/bus/bus.jsonl.1..N       rotated copies
//! ```
//!
//! Failures here never panic: I/O errors are reported once on the transition
//! into the failing state (to stderr), and the record is dropped from the
//! file only.

use crate::bus::{BusMessage, BusReceiver, MessageBus};
use crate::config::LoggingConfig;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Subdirectory of the binary directory used when `[logging] dir` is unset.
pub const LOG_SUBDIR: &str = "logs";
/// Server log path relative to the logs root.
pub const SERVER_LOG_REL: &str = "server/server.log";
/// Bus log path relative to the logs root.
pub const BUS_LOG_REL: &str = "bus/bus.jsonl";
/// Queue depth of the bus logger subscription. Large so bursts are absorbed
/// while the writer thread catches up; drops are still counted.
pub const BUS_LOG_QUEUE_DEPTH: usize = 65_536;
/// Placeholder written in place of redacted values.
pub const REDACTED: &str = "[REDACTED]";

const MIB: u64 = 1024 * 1024;
/// Directory recursion limit for cleanup (logs/<stream>/file is depth 2).
const CLEANUP_MAX_DEPTH: usize = 3;

/// Object keys whose value is redacted if the lowercased, alphanumeric-only
/// key *contains* one of these.
const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "credential",
];
/// Object keys redacted only on an exact (normalized) match.
const SENSITIVE_EXACT: &[&str] = &[
    "login",
    "auth",
    "pass",
    "pwd",
    "key",
    "session",
    "sessionid",
];

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// Default logs root: `<dir of exe>/logs`, or `./logs` if the exe path is
/// unavailable or has no parent.
pub fn default_log_dir_from(exe: io::Result<PathBuf>) -> PathBuf {
    match exe {
        Ok(path) => match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(LOG_SUBDIR),
            _ => PathBuf::from(LOG_SUBDIR),
        },
        Err(_) => PathBuf::from(LOG_SUBDIR),
    }
}

/// Resolve the logs root: the configured `[logging] dir` if set (non-blank),
/// otherwise the binary-relative default.
pub fn resolve_log_dir(cfg: &LoggingConfig) -> PathBuf {
    match cfg.dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => default_log_dir_from(std::env::current_exe()),
    }
}

pub fn server_log_path(root: &Path) -> PathBuf {
    root.join(SERVER_LOG_REL)
}

pub fn bus_log_path(root: &Path) -> PathBuf {
    root.join(BUS_LOG_REL)
}

fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

// ---------------------------------------------------------------------------
// Rotating file
// ---------------------------------------------------------------------------

struct OpenFile {
    file: File,
    size: u64,
}

fn open_append(path: &Path) -> io::Result<OpenFile> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let size = file.metadata()?.len();
    Ok(OpenFile { file, size })
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn rename_if_exists(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Shift `name` -> `name.1` -> … -> `name.<max_files>`, dropping the oldest.
/// With `max_files == 0` the active file is simply removed.
pub fn rotate_files(path: &Path, max_files: u32) -> io::Result<()> {
    if max_files == 0 {
        return remove_if_exists(path);
    }
    remove_if_exists(&numbered(path, max_files))?;
    for i in (1..max_files).rev() {
        rename_if_exists(&numbered(path, i), &numbered(path, i + 1))?;
    }
    rename_if_exists(path, &numbered(path, 1))
}

/// Append-only file that rotates by size. All writes go through one mutex, so
/// concurrent writers within the process never interleave a line or rotate
/// twice. (Multiple processes writing the same file are not supported.)
pub struct RotatingFile {
    path: PathBuf,
    max_bytes: Option<u64>,
    max_files: u32,
    state: Mutex<Option<OpenFile>>,
}

impl RotatingFile {
    /// `max_file_mb == 0` disables size rotation.
    pub fn new(path: impl Into<PathBuf>, max_file_mb: u64, max_files: u32) -> Self {
        Self {
            path: path.into(),
            max_bytes: (max_file_mb > 0).then(|| max_file_mb.saturating_mul(MIB)),
            max_files,
            state: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one record. Rotates first if the record would push the active
    /// file past the size limit (a file is never rotated while empty, so an
    /// oversized single record is still written). The file is opened lazily
    /// and reopened after any error.
    pub fn write_line(&self, line: &[u8]) -> io::Result<()> {
        let mut state = self.state.lock();
        let result = self.write_locked(&mut *state, line);
        if result.is_err() {
            *state = None;
        }
        result
    }

    fn write_locked(&self, state: &mut Option<OpenFile>, line: &[u8]) -> io::Result<()> {
        if state.is_none() {
            *state = Some(open_append(&self.path)?);
        }
        let need = line.len() as u64;
        let must_rotate = match (state.as_ref(), self.max_bytes) {
            (Some(open), Some(max)) => open.size > 0 && open.size + need > max,
            _ => false,
        };
        if must_rotate {
            *state = None; // close the handle before renaming
            rotate_files(&self.path, self.max_files)?;
            *state = Some(open_append(&self.path)?);
        }
        let open = state
            .as_mut()
            .ok_or_else(|| io::Error::other("log file not open"))?;
        open.file.write_all(line)?;
        open.size += need;
        Ok(())
    }
}

/// A `RotatingFile` that reports I/O failures to stderr once per transition
/// (failing / recovered) instead of once per record.
pub struct LogSink {
    name: &'static str,
    file: RotatingFile,
    failing: AtomicBool,
    lost: AtomicU64,
}

impl LogSink {
    pub fn new(name: &'static str, file: RotatingFile) -> Self {
        Self {
            name,
            file,
            failing: AtomicBool::new(false),
            lost: AtomicU64::new(0),
        }
    }

    /// Records lost to I/O errors so far.
    pub fn lost_records(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }

    pub fn write_line(&self, line: &[u8]) {
        match self.file.write_line(line) {
            Ok(()) => {
                if self.failing.swap(false, Ordering::Relaxed) {
                    eprintln!(
                        "{}: writes to {} recovered",
                        self.name,
                        self.file.path().display()
                    );
                }
            }
            Err(e) => {
                self.lost.fetch_add(1, Ordering::Relaxed);
                if !self.failing.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "warning: {}: write to {} failed: {e} — continuing with stderr only",
                        self.name,
                        self.file.path().display()
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Time formatting (UTC, no external date crate)
// ---------------------------------------------------------------------------

/// Format Unix milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn format_utc_ms(ms: u64) -> String {
    let secs = ms / 1000;
    let millis = ms % 1000;
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ---------------------------------------------------------------------------
// Server log (stderr tee)
// ---------------------------------------------------------------------------

/// One server-log line: `<ts> <LEVEL> [<target>] <message>\n`.
pub fn format_server_line(ts_ms: u64, record: &log::Record) -> String {
    format!(
        "{} {:<5} [{}] {}\n",
        format_utc_ms(ts_ms),
        record.level().as_str(),
        record.target(),
        record.args()
    )
}

/// Forwards records that pass the stderr filter to both stderr and the server
/// log file, so the file holds exactly the records shown on stderr.
struct TeeLogger {
    stderr: env_logger::Logger,
    server: LogSink,
}

impl log::Log for TeeLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        log::Log::enabled(&self.stderr, metadata)
    }

    fn log(&self, record: &log::Record) {
        if !self.stderr.matches(record) {
            return;
        }
        log::Log::log(&self.stderr, record);
        let line = format_server_line(now_ms(), record);
        self.server.write_line(line.as_bytes());
    }

    fn flush(&self) {
        log::Log::flush(&self.stderr);
    }
}

/// Install the global logger: the given env_logger on stderr, teed to
/// `<root>/server/server.log`. Call once, early in `main`.
pub fn init(
    stderr: env_logger::Logger,
    root: &Path,
    cfg: &LoggingConfig,
) -> Result<(), log::SetLoggerError> {
    let max_level = stderr.filter();
    let server = LogSink::new(
        "server log",
        RotatingFile::new(server_log_path(root), cfg.max_file_mb, cfg.max_files),
    );
    log::set_boxed_logger(Box::new(TeeLogger { stderr, server }))?;
    log::set_max_level(max_level);
    Ok(())
}

// ---------------------------------------------------------------------------
// Bus JSONL
// ---------------------------------------------------------------------------

/// Redact credential-like values in place. Object values whose key looks
/// sensitive (see `SENSITIVE_*`) are replaced by [`REDACTED`] wholesale; string
/// values starting with `Bearer ` or `Basic ` are replaced as well.
pub fn redact_payload(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_sensitive_key(key) {
                    *val = Value::String(REDACTED.to_string());
                } else {
                    redact_payload(val);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_payload(item);
            }
        }
        Value::String(s) => {
            if looks_like_auth_header(s) {
                *s = REDACTED.to_string();
            }
        }
        _ => {}
    }
}

pub fn is_sensitive_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    SENSITIVE_SUBSTRINGS.iter().any(|s| norm.contains(s))
        || SENSITIVE_EXACT.iter().any(|s| norm == *s)
}

fn looks_like_auth_header(s: &str) -> bool {
    let t = s.trim_start();
    ["bearer ", "basic "]
        .iter()
        .any(|p| t.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p)))
}

#[derive(Serialize)]
struct BusLine<'a> {
    timestamp: String,
    id: u64,
    source: &'a str,
    topic: &'a str,
    payload: &'a Value,
}

/// One bus.jsonl line (newline-terminated) for `msg`, payload redacted.
/// `timestamp` is the message's `timestamp_ms` rendered as UTC ISO-8601.
pub fn bus_record_line(msg: &BusMessage) -> String {
    let mut payload = msg.payload.clone();
    redact_payload(&mut payload);
    let line = BusLine {
        timestamp: format_utc_ms(msg.timestamp_ms),
        id: msg.id,
        source: &msg.source,
        topic: &msg.topic,
        payload: &payload,
    };
    let mut out = serde_json::to_string(&line)
        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string());
    out.push('\n');
    out
}

fn bus_loop(rx: BusReceiver, sink: LogSink) {
    let mut reported = 0u64;
    loop {
        let status = rx.recv_timeout(Duration::from_secs(1));
        if let Ok(msg) = &status {
            sink.write_line(bus_record_line(msg).as_bytes());
        }
        let dropped = rx.dropped();
        if dropped > reported {
            log::warn!(
                "bus logger: {} message(s) dropped (subscriber queue full); \
                 bus.jsonl is incomplete — {} dropped in total",
                dropped - reported,
                dropped
            );
            reported = dropped;
        }
        if let Err(crossbeam_channel::RecvTimeoutError::Disconnected) = status {
            break;
        }
    }
}

/// Subscribe to every topic with a large queue and write each message to
/// `<root>/bus/bus.jsonl` on a background thread. The subscription is made
/// synchronously, so messages published after this returns are captured.
pub fn spawn_bus_logger(
    bus: &MessageBus,
    root: &Path,
    cfg: &LoggingConfig,
) -> io::Result<JoinHandle<()>> {
    let rx = bus.subscribe("*", BUS_LOG_QUEUE_DEPTH);
    let sink = LogSink::new(
        "bus log",
        RotatingFile::new(bus_log_path(root), cfg.max_file_mb, cfg.max_files),
    );
    std::thread::Builder::new()
        .name("bus-logger".into())
        .spawn(move || bus_loop(rx, sink))
}

// ---------------------------------------------------------------------------
// Cleanup
// ---------------------------------------------------------------------------

/// Retention limits, derived from `[logging]`. `None` disables that limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub retention: Option<Duration>,
    pub max_total_bytes: Option<u64>,
}

impl RetentionPolicy {
    pub fn from_config(cfg: &LoggingConfig) -> Self {
        Self {
            retention: (cfg.retention_days > 0)
                .then(|| Duration::from_secs(cfg.retention_days.saturating_mul(86_400))),
            max_total_bytes: (cfg.max_total_mb > 0).then(|| cfg.max_total_mb.saturating_mul(MIB)),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    pub deleted_expired: usize,
    pub deleted_for_size: usize,
    pub bytes_freed: u64,
    pub total_bytes_after: u64,
    /// Active files alone exceed the cap; nothing more could be deleted.
    pub over_cap_with_active: bool,
}

struct Entry {
    path: PathBuf,
    size: u64,
    mtime: SystemTime,
    /// `Some(n)` for a rotated file `<stream>.log.n` / `<stream>.jsonl.n`.
    /// Only rotated files are ever candidates for deletion.
    rotated: Option<u32>,
}

/// `server.log.3` -> Some(3); `bus.jsonl.1` -> Some(1); `server.log` -> None.
pub fn parse_rotated_name(name: &str) -> Option<u32> {
    let (base, num) = name.rsplit_once('.')?;
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !(base.ends_with(".log") || base.ends_with(".jsonl")) {
        return None;
    }
    num.parse().ok()
}

fn collect(dir: &Path, depth: usize, now: SystemTime, out: &mut Vec<Entry>) {
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    for entry in read.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if ft.is_dir() {
            if depth < CLEANUP_MAX_DEPTH {
                collect(&path, depth + 1, now, out);
            }
        } else if ft.is_file() {
            let Ok(meta) = entry.metadata() else { continue };
            let name = entry.file_name();
            let rotated = name.to_str().and_then(parse_rotated_name);
            out.push(Entry {
                path,
                size: meta.len(),
                mtime: meta.modified().unwrap_or(now),
                rotated,
            });
        }
    }
}

fn remove_entry(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            log::warn!("log cleanup: cannot delete {}: {e}", path.display());
            false
        }
    }
}

/// One cleanup pass over `root` (recursively, shallow). Order:
/// 1. delete rotated files whose mtime is older than `retention`;
/// 2. if the total size still exceeds `max_total_bytes`, delete rotated files
///    oldest-first (mtime, then highest rotation number) until under the cap.
///
/// Active files (`server.log`, `bus.jsonl`, anything not rotated) are never
/// deleted. `now` is injected for testing.
pub fn cleanup(root: &Path, policy: &RetentionPolicy, now: SystemTime) -> CleanupReport {
    // Typical layout: server/ + bus/ subdirs with 2 active files plus up to
    // 2 * max_files rotated copies (default max_files = 5, so ~12 entries).
    let mut entries = Vec::with_capacity(16);
    collect(root, 0, now, &mut entries);
    let mut report = CleanupReport::default();

    if let Some(ret) = policy.retention {
        if let Some(cutoff) = now.checked_sub(ret) {
            let mut kept = Vec::with_capacity(entries.len());
            for e in entries {
                if e.rotated.is_some() && e.mtime < cutoff && remove_entry(&e.path) {
                    report.deleted_expired += 1;
                    report.bytes_freed += e.size;
                } else {
                    kept.push(e);
                }
            }
            entries = kept;
        }
    }

    let mut total: u64 = entries.iter().map(|e| e.size).sum();
    if let Some(cap) = policy.max_total_bytes {
        if total > cap {
            let mut candidates: Vec<&Entry> =
                entries.iter().filter(|e| e.rotated.is_some()).collect();
            candidates.sort_by(|a, b| {
                a.mtime
                    .cmp(&b.mtime)
                    .then_with(|| b.rotated.cmp(&a.rotated))
            });
            let mut doomed: Vec<(&Path, u64)> = Vec::with_capacity(candidates.len());
            for c in candidates {
                if total <= cap {
                    break;
                }
                doomed.push((&c.path, c.size));
                total = total.saturating_sub(c.size);
            }
            for (path, size) in doomed {
                if remove_entry(&path) {
                    report.deleted_for_size += 1;
                    report.bytes_freed += size;
                }
            }
            if total > cap {
                report.over_cap_with_active = true;
                log::warn!(
                    "log cleanup: logs dir {} is {} bytes, over the {} byte cap, \
                     and only active files remain",
                    root.display(),
                    total,
                    cap
                );
            }
        }
    }

    report.total_bytes_after = total;
    report
}

/// Run [`cleanup`] now, then every `interval_secs` (0 = once, at startup).
/// Runs on a background thread so startup is not blocked.
pub fn spawn_cleanup(root: PathBuf, cfg: &LoggingConfig) -> io::Result<JoinHandle<()>> {
    let policy = RetentionPolicy::from_config(cfg);
    let interval = Duration::from_secs(cfg.cleanup_interval_secs);
    std::thread::Builder::new()
        .name("log-cleanup".into())
        .spawn(move || loop {
            let report = cleanup(&root, &policy, SystemTime::now());
            if report.deleted_expired + report.deleted_for_size > 0 {
                log::info!(
                    "log cleanup: removed {} expired and {} over-cap rotated file(s), freed {} bytes",
                    report.deleted_expired,
                    report.deleted_for_size,
                    report.bytes_freed
                );
            }
            if interval.is_zero() {
                break;
            }
            std::thread::sleep(interval);
        })
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_logging.rs"]
mod tests;
