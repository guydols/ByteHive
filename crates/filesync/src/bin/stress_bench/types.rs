use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub struct DhatAllocSite {
    pub total_bytes: u64,
    pub total_blocks: u64,
    /// Maximum bytes live at any one time from this site (peak live bytes).
    pub peak_bytes: u64,
    pub peak_blocks: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    /// Bytes allocated but never read or written.
    pub bytes_never_accessed: u64,
    /// Call-stack frames from innermost (allocation site) to outermost caller.
    pub frames: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct DhatSummary {
    pub output_path: std::path::PathBuf,
    /// The profiled command string (from `cmd` in the JSON).
    pub command: Option<String>,
    /// Profiled PID (from `pid` in the JSON).
    pub pid: Option<u64>,
    /// Grand total bytes allocated across all sites over the entire run.
    pub total_bytes: u64,
    pub total_blocks: u64,
    /// Peak bytes for the single largest allocation site (largest `mb` value).
    pub max_site_peak_bytes: u64,
    /// Top 25 allocation sites sorted by peak live bytes descending.
    pub top_sites: Vec<DhatAllocSite>,
    /// Set when parsing failed; describes the error.
    pub parse_error: Option<String>,
}

impl DhatSummary {
    pub fn error(path: &std::path::Path, msg: String) -> Self {
        Self {
            output_path: path.to_path_buf(),
            command: None,
            pid: None,
            total_bytes: 0,
            total_blocks: 0,
            max_site_peak_bytes: 0,
            top_sites: vec![],
            parse_error: Some(msg),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThreadSample {
    /// Thread name (from /proc/<pid>/task/<tid>/comm).
    pub name: String,
    /// Total CPU usage percentage (user + system) since last sample.
    pub cpu_percent: f64,
    pub user_cpu_percent: f64,
    pub sys_cpu_percent: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessSample {
    pub elapsed_secs: f64,

    /// Total CPU — values above 100% indicate multi-core usage.
    pub cpu_percent: f64,
    pub user_cpu_percent: f64,
    pub sys_cpu_percent: f64,

    /// Resident Set Size in bytes (VmRSS from /proc/<pid>/status).
    pub rss_bytes: u64,
    /// Virtual memory size in bytes (VmSize from /proc/<pid>/status).
    pub vm_size_bytes: u64,
    /// Shared memory in bytes (RssFile + RssShmem from /proc/<pid>/status).
    pub shared_bytes: u64,
    /// Private (anonymous) memory in bytes (rss - shared).
    pub private_bytes: u64,

    pub thread_count: u32,
    pub threads: Vec<ThreadSample>,

    /// Cumulative bytes read from disk (read_bytes from /proc/<pid>/io).
    pub io_read_bytes: u64,
    /// Cumulative bytes written to disk (write_bytes from /proc/<pid>/io).
    pub io_write_bytes: u64,

    /// Cumulative bytes on the loopback interface.
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub elapsed_secs: f64,
    pub kind: EventKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    PhaseStart(String),
    PhaseEnd(String),
    FilesCreated {
        count: usize,
        total_bytes: u64,
    },
    FilesModified {
        count: usize,
        total_bytes: u64,
    },
    FilesDeleted {
        count: usize,
    },
    IntegrityCheck {
        phase: String,
        passed: bool,
        matched: usize,
        mismatched: usize,
        missing: usize,
        extra: usize,
    },
    SyncWaitComplete {
        duration_secs: f64,
    },
    Info(String),
}

#[derive(Clone, Debug, Default)]
pub struct WorkloadStats {
    pub files_created: usize,
    pub files_modified: usize,
    pub files_deleted: usize,
    pub bytes_written: u64,
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_stress_bench_types.rs"]
mod tests;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrityResult {
    pub matched: usize,
    pub mismatched: Vec<PathBuf>,
    pub missing_from_dest: Vec<PathBuf>,
    pub extra_in_dest: Vec<PathBuf>,
}

impl IntegrityResult {
    pub fn passed(&self) -> bool {
        self.mismatched.is_empty() && self.missing_from_dest.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogLine {
    /// Seconds since benchmark start when this line was received.
    pub elapsed_secs: f64,
    /// Origin of the log line: "server" or "client".
    pub source: String,
    /// Parsed log level: "ERROR", "WARN", "INFO", "DEBUG", "TRACE", or "INFO" for unrecognised prefixes.
    pub level: String,
    pub message: String,
}
