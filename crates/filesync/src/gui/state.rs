use parking_lot::RwLock;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    InitialSync,
    /// Actively exchanging an incremental (post-initial-sync) batch of
    /// changes with the peer — files being sent/received in the background
    /// while the connection is otherwise idle.
    Syncing,
    Idle,
    Paused,
    /// The server has received the connection but an administrator has not yet
    /// approved this client.  The client retries with a longer back-off while
    /// in this state.
    AwaitingApproval,
    Error(String),
}

impl ConnectionStatus {
    pub fn label(&self) -> &str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting…",
            Self::InitialSync => "Initial sync…",
            Self::Syncing => "Syncing…",
            Self::Idle => "Connected",
            Self::Paused => "Paused",
            Self::AwaitingApproval => "Awaiting approval…",
            Self::Error(_) => "Error",
        }
    }

    pub fn colour(&self) -> [u8; 4] {
        match self {
            Self::Idle => [34, 197, 94, 255],
            Self::InitialSync => [59, 130, 246, 255],
            Self::Syncing => [14, 165, 233, 255],
            Self::Connecting => [245, 158, 11, 255],
            Self::Paused => [168, 85, 247, 255],
            Self::AwaitingApproval => [251, 191, 36, 255],
            Self::Error(_) => [239, 68, 68, 255],
            Self::Disconnected => [148, 163, 184, 255],
        }
    }
}

const LOG_CAPACITY: usize = 60;

#[derive(Debug, Clone)]
pub struct EventLog(Vec<String>);

impl EventLog {
    pub fn new() -> Self {
        Self(Vec::with_capacity(LOG_CAPACITY))
    }

    pub fn push(&mut self, msg: impl Into<String>) {
        if self.0.len() >= LOG_CAPACITY {
            self.0.remove(0);
        }
        self.0.push(msg.into());
    }

    pub fn entries(&self) -> &[String] {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConflictKind {
    BothModified,
    LocalOnly,
    RemoteOnly,
    BothCreated,
}

impl ConflictKind {
    pub fn label(&self) -> &str {
        match self {
            Self::BothModified => "Both modified",
            Self::LocalOnly => "Deleted remotely",
            Self::RemoteOnly => "Deleted locally",
            Self::BothCreated => "Both created",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Conflict {
    pub id: usize,
    pub filename: String,
    /// Absolute path to the containing folder.
    pub folder_path: String,
    pub local_modified: String,
    pub remote_modified: String,
    pub kind: ConflictKind,
}

/// A deleted file or folder waiting in the trash. Mirrors the fields the
/// Trash tab needs from `bytehive_core::TrashEntry` without pulling the
/// core type into shared UI state.
#[derive(Debug, Clone)]
pub struct TrashItem {
    pub id: String,
    pub original_path: String,
    pub size: u64,
    pub deleted_at_ms: u64,
    pub is_dir: bool,
}

/// Per-share GUI status summary (Offline / Revoked / Read-only / Detached /
/// Local-only / Waiting for admin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareStatusKind {
    Connecting,
    Online,
    Offline,
    NeedsAdopt,
    Revoked,
    HardError,
    ReadOnly,
    Detached,
    LocalOnly,
    WaitingAdmin,
}

impl ShareStatusKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Connecting => "Connecting…",
            Self::Online => "Connected",
            Self::Offline => "Offline",
            Self::NeedsAdopt => "Offline — needs Adopt",
            Self::Revoked => "Revoked",
            Self::HardError => "Error",
            Self::ReadOnly => "Read-only",
            Self::Detached => "Detached",
            Self::LocalOnly => "Local-only",
            Self::WaitingAdmin => "Waiting for admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareStatusItem {
    pub name: String,
    pub local: String,
    pub share_id: String,
    pub kind: ShareStatusKind,
    pub status_label: String,
    pub local_only: usize,
    pub adopt_requested: bool,
    pub can_adopt: bool,
    pub can_retry: bool,
}

impl From<&crate::client::ClientShareStatus> for ShareStatusKind {
    fn from(s: &crate::client::ClientShareStatus) -> Self {
        use crate::client::ClientShareStatus as C;
        match s {
            C::Connecting => Self::Connecting,
            C::Online => Self::Online,
            C::Offline(_) => Self::Offline,
            C::NeedsAdopt => Self::NeedsAdopt,
            C::Revoked => Self::Revoked,
            C::HardError(_) => Self::HardError,
            C::ReadOnly => Self::ReadOnly,
            C::Detached => Self::Detached,
            C::LocalOnly => Self::LocalOnly,
            C::WaitingAdmin { .. } => Self::WaitingAdmin,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileNode {
    pub id: usize,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    /// Whether this node is included in the sync scope.
    pub included: bool,
    /// Only relevant for directories — whether children are shown.
    pub expanded: bool,
    pub children: Vec<FileNode>,
}

impl FileNode {
    pub fn dir(id: usize, name: &str, path: &str, children: Vec<FileNode>) -> Self {
        Self {
            id,
            name: name.to_string(),
            path: path.to_string(),
            is_dir: true,
            included: true,
            expanded: true,
            children,
        }
    }

    pub fn file(id: usize, name: &str, path: &str) -> Self {
        Self {
            id,
            name: name.to_string(),
            path: path.to_string(),
            is_dir: false,
            included: true,
            expanded: false,
            children: vec![],
        }
    }
}

#[derive(Debug, Clone)]
pub struct FlatNode {
    pub id: usize,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub included: bool,
    pub expanded: bool,
    pub depth: usize,
    pub has_children: bool,
}

/// Recursively flattens the tree into render rows, respecting expansion state.
pub fn flatten_tree(nodes: &[FileNode]) -> Vec<FlatNode> {
    // At least one row per top-level node; recursion appends children.
    let mut out = Vec::with_capacity(nodes.len());
    flatten_recursive(nodes, 0, &mut out);
    out
}

fn flatten_recursive(nodes: &[FileNode], depth: usize, out: &mut Vec<FlatNode>) {
    for node in nodes {
        out.push(FlatNode {
            id: node.id,
            name: node.name.clone(),
            path: node.path.clone(),
            is_dir: node.is_dir,
            included: node.included,
            expanded: node.expanded,
            depth,
            has_children: !node.children.is_empty(),
        });
        if node.is_dir && node.expanded {
            flatten_recursive(&node.children, depth + 1, out);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SideTab {
    Stats,
    Conflicts,
    Trash,
}

#[derive(Debug, Clone)]
pub struct SyncSnapshot {
    pub status: ConnectionStatus,

    pub file_count: usize,
    pub dir_count: usize,
    pub total_bytes: u64,

    pub files_sent: u64,
    pub bytes_sent: u64,
    pub files_received: u64,
    pub bytes_received: u64,

    pub transfer_total: u64,
    /// Bytes transferred so far in the current progress operation
    /// (initial sync or the active live-sync batch).
    pub transfer_done: u64,

    /// Timestamp of the most recent incremental (live) sync activity —
    /// used to detect when a live-sync batch has gone quiet so the UI can
    /// drop back from `Syncing` to `Idle`.
    pub last_activity: Option<Instant>,

    pub conflicts: Vec<Conflict>,

    /// Per-share status items shown in the dashboard.
    pub shares: Vec<ShareStatusItem>,

    pub trash: Vec<TrashItem>,

    pub last_connected: Option<Instant>,
    pub log: EventLog,
}

impl Default for SyncSnapshot {
    fn default() -> Self {
        Self {
            status: ConnectionStatus::Disconnected,
            file_count: 0,
            dir_count: 0,
            total_bytes: 0,
            files_sent: 0,
            bytes_sent: 0,
            files_received: 0,
            bytes_received: 0,
            transfer_total: 0,
            transfer_done: 0,
            last_activity: None,
            conflicts: Vec::new(),
            shares: Vec::new(),
            trash: Vec::new(),
            last_connected: None,
            log: EventLog::new(),
        }
    }
}

impl SyncSnapshot {
    pub fn log_event(&mut self, msg: impl Into<String>) {
        self.log.push(msg);
    }

    /// Marks the start (or continuation) of a live incremental-sync batch.
    /// Transitions the status to `Syncing` and, if this is the start of a
    /// new batch (status was previously `Idle`), resets the progress-only
    /// transfer fields. Cumulative lifetime counters (`files_sent`,
    /// `bytes_sent`, `files_received`, `bytes_received`) are never reset
    /// while the app runs.
    pub fn begin_sync_activity(&mut self) {
        if self.status == ConnectionStatus::Idle {
            self.transfer_total = 0;
            self.transfer_done = 0;
            self.status = ConnectionStatus::Syncing;
        }
        self.last_activity = Some(Instant::now());
    }

    /// Called periodically (e.g. on a UI tick) to drop back from `Syncing`
    /// to `Idle` once no live-sync activity has been observed for
    /// `idle_after`.
    pub fn end_sync_activity_if_quiet(&mut self, idle_after: std::time::Duration) {
        if self.status == ConnectionStatus::Syncing {
            let quiet = self
                .last_activity
                .map(|t| t.elapsed() >= idle_after)
                .unwrap_or(true);
            if quiet {
                self.status = ConnectionStatus::Idle;
                self.last_connected = Some(Instant::now());
            }
        }
    }

    /// Adds a new conflict entry with a freshly-allocated, unique id.
    pub fn push_conflict(
        &mut self,
        filename: String,
        folder_path: String,
        local_modified: String,
        remote_modified: String,
        kind: ConflictKind,
    ) {
        self.conflicts.push(Conflict {
            id: next_conflict_id(),
            filename,
            folder_path,
            local_modified,
            remote_modified,
            kind,
        });
    }
}

static NEXT_CONFLICT_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

/// Allocates a fresh, process-unique conflict id (used so conflicts raised
/// from different code paths never collide).
pub fn next_conflict_id() -> usize {
    NEXT_CONFLICT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub type SharedState = Arc<RwLock<SyncSnapshot>>;

pub fn new_shared_state() -> SharedState {
    Arc::new(RwLock::new(SyncSnapshot::default()))
}

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_state.rs"]
mod tests;
