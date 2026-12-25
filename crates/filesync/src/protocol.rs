use bytehive_core::shares::Role;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

pub const BUNDLE_MAX_BYTES: usize = 8 * 1024 * 1024;
pub const BUNDLE_MAX_FILES: usize = 500;
pub const LARGE_FILE_THRESHOLD: u64 = 8 * 1024 * 1024;
pub const FILE_CHUNK_SIZE: usize = 8 * 1024 * 1024;
/// Maximum compressed wire frame size. Large manifests (hundreds of
/// thousands of entries) compress to tens of MiB, so keep headroom above
/// bundle/chunk sizes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on the decompressed payload size (the 4-byte little-endian LZ4
/// length prefix inside a frame body). Both `read_message` and the transport
/// `FrameReader` reject a larger declared size *before* allocating or
/// decompressing, so a peer cannot force a huge allocation / CPU burn with a
/// tiny compressed frame.
///
/// This is intentionally larger than [`MAX_FRAME_BYTES`]: bincode manifests
/// contain per-entry paths and hashes and expand significantly when
/// decompressed (e.g. ~195k entries ≈ 55 MiB raw vs ~20 MiB compressed).
pub const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Pre-approval / pre-bind phase limits: a few KiB only, so an unknown
/// client cannot make the server allocate/decompress a large frame before an
/// admin approves it. The post-bind phase uses the full limits above.
pub const PRE_APPROVAL_MAX_FRAME_BYTES: usize = 16 * 1024;
pub const PRE_APPROVAL_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024;
/// Protocol version 12 adds `base_hash: Option<[u8; 32]>` to `FileData` and
/// `Message::LargeFileStart` (conflict detection for concurrent edits), renames
/// `TripwireReport.hold_id` to `client_ref` (same wire position), and appends
/// `Message::TripwireReportAck` at the end of the enum.
pub const PROTOCOL_VERSION: u32 = 12;
/// Seconds a connection may stay in the pre-ShareBind phase (Hello/ShareList).
pub const PRE_BIND_TIMEOUT_SECS: u64 = 15;
pub const DEBOUNCE_MS: u64 = 200;
pub const FILE_STABILITY_MS: u64 = 500;
pub const FILE_CHANGE_COALESCE_MS: u64 = 100;
/// Window during which watcher echoes of locally-applied remote actions are
/// ignored. Must stay comfortably above the watcher's orphan `MOVED_FROM`
/// timeout (2000ms) so moved-to-trash paths do not leak a delayed
/// `FsEvent::Deleted` after suppression lifts.
pub const SUPPRESSION_SECS: u64 = 5;
pub const SEND_QUEUE_DEPTH: usize = 512;
pub const CLIENT_BROADCAST_DEPTH: usize = 512;
pub const HASH_THREADS: usize = 4;
pub const READ_THREADS: usize = 4;
pub const BH_DIR: &str = ".bh_filesync";
pub const TMP_DIR: &str = ".bh_filesync/transfers";
pub const TRASH_DIR: &str = ".bh_filesync/trash";
pub const TRASH_INDEX_FILE: &str = "index.json";
pub const FULL_SCAN_INTERVAL_SECS: u64 = 3600; // 1 hour

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    pub rel_path: PathBuf,
    pub size: u64,
    pub hash: [u8; 32],
    pub modified_ms: u64,
    pub change_sequence: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub files: HashMap<PathBuf, FileMetadata>,
    pub node_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileData {
    pub metadata: FileMetadata,
    pub content: Vec<u8>,
    /// Live user-action time (ms). `Some` marks a live action that is
    /// admitted against tombstones by this stamp instead of `modified_ms`;
    /// `None` is a catch-up transfer judged by `modified_ms`.
    pub action_ms: Option<u64>,
    /// Hash of the content this edit was based on (PROTOCOL_VERSION 12).
    /// `Some` lets the receiver detect a stale base (concurrent edits from
    /// the same ancestor) even when the on-disk file matches the manifest;
    /// `None` falls back to the legacy on-disk divergence check.
    pub base_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBundle {
    pub files: Vec<FileData>,
    pub bundle_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TombstoneDto {
    pub path: PathBuf,
    /// Tombstone stamp, or the live-action stamp when `alive` is true.
    pub deleted_at_ms: u64,
    pub deleter_node: String,
    pub prev_hash: Option<String>,
    pub prev_mtime_ms: Option<u64>,
    /// `true` = live-action record (`deleted_at_ms` is the action time),
    /// `false` = tombstone.
    pub alive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectCode {
    Forbidden,
    Unknown,
    Offline,
    VersionMismatch,
    Other,
    /// Device was offline longer than the deletion-ledger retention (or is
    /// already flagged) and requires administrator approval to resync.
    /// Appended at END to keep bincode discriminants stable.
    ResyncRequired,
}

impl RejectCode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "forbidden" => Some(RejectCode::Forbidden),
            "unknown" => Some(RejectCode::Unknown),
            "offline" => Some(RejectCode::Offline),
            "version_mismatch" => Some(RejectCode::VersionMismatch),
            "other" => Some(RejectCode::Other),
            "resync_required" => Some(RejectCode::ResyncRequired),
            _ => None,
        }
    }
}

impl std::fmt::Display for RejectCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            RejectCode::Forbidden => "forbidden",
            RejectCode::Unknown => "unknown",
            RejectCode::Offline => "offline",
            RejectCode::VersionMismatch => "version_mismatch",
            RejectCode::Other => "other",
            RejectCode::ResyncRequired => "resync_required",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareListItem {
    pub id: String,
    pub name: String,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    Hello {
        node_id: String,
        protocol_version: u32,
        // wire compat only, no longer used for auth
        credential: Option<String>,
    },
    ApprovalPending {
        fingerprint: String,
    },
    Rejected {
        code: RejectCode,
        reason: String,
    },
    ManifestExchange(Manifest),
    Bundle(FileBundle),
    ChangeAcknowledgment {
        bundle_id: u64,
        sequence_numbers: Vec<u64>,
    },
    Delete {
        paths: Vec<PathBuf>,
        deleted_at_ms: u64,
        deleter: String,
    },
    LedgerExchange {
        entries: Vec<TombstoneDto>,
    },
    LedgerAck {
        received: usize,
    },
    SyncComplete,
    LargeFileStart {
        metadata: FileMetadata,
        total_chunks: u32,
        /// See [`FileData::action_ms`].
        action_ms: Option<u64>,
        /// See [`FileData::base_hash`] (PROTOCOL_VERSION 12, LAST field).
        base_hash: Option<[u8; 32]>,
    },
    LargeFileChunk {
        path: PathBuf,
        chunk_index: u32,
        data: Vec<u8>,
    },

    LargeFileEnd {
        path: PathBuf,
        final_hash: [u8; 32],
    },

    RequestChunks {
        path: PathBuf,
        chunk_indices: Vec<u32>,
    },

    Rename {
        from: PathBuf,
        to: PathBuf,
        /// Live-action time of the rename (admission of `to`).
        action_ms: u64,
    },
    // NOTE: a `move_id: u64` (e.g. `timestamp_id()`) was considered for
    // Rename dedup, but is deliberately omitted: `Message` is serialised
    // with bincode (positional, not self-describing), so adding a field
    // breaks wire compat with older peers (old bytes fail to decode, and
    // new bytes fail on old peers). Dedup instead relies on the idempotent
    // `apply_rename` (source-absent + dst-present converges the manifest
    // and returns Ok). If a move id is ever added, it needs a protocol
    // version bump plus dual-decode handling.

    InsufficientDiskSpace {
        available_bytes: u64,
        required_bytes: u64,
    },
    // App-level heartbeat (PROTOCOL_VERSION 9). Appended at END so existing
    // bincode discriminants are unchanged. Ping/Pong are swallowed in
    // transport::io_loop and never reach app recv loops.
    Ping,
    Pong,
    // Action-journal drain (PROTOCOL_VERSION 10). Appended at END so the
    // discriminants above are unchanged. `ActionBatchEnd` closes one chunk
    // of journalled actions; the peer answers with `ActionBatchAck` once the
    // chunk is applied, and only then does the sender drop those entries.
    ActionBatchEnd {
        upto_seq: u64,
    },
    ActionBatchAck {
        upto_seq: u64,
    },

    // ---- Multi-share ACL wire protocol (PROTOCOL_VERSION 11). All variants
    // appended at END so existing bincode discriminants stay stable. ----
    ShareBind {
        share_name: String,
        share_id: Option<String>,
    },
    ShareBound {
        share_id: String,
        regions: Vec<(String, Role)>,
    },
    AccessChanged {
        regions: Vec<(String, Role)>,
    },
    AccessRevoked {
        reason: String,
    },
    PermissionDenied {
        reason: String,
        paths: Vec<PathBuf>,
    },
    ShareListRequest,
    ShareList {
        shares: Vec<ShareListItem>,
    },
    TripwireReport {
        /// Client-supplied correlation hash (`blake3(share + sorted paths)`),
        /// used only for dedup/re-report matching. The server generates the
        /// authoritative hold id and returns it in `TripwireReportAck`.
        client_ref: String,
        count: u64,
        sample: Vec<PathBuf>,
    },
    TripwireHold {
        hold_id: String,
        count: u64,
    },
    TripwireResolved {
        hold_id: String,
        discard: bool,
        paths: Vec<PathBuf>,
        done: bool,
    },
    // Tripwire report acknowledgement (PROTOCOL_VERSION 12). Appended at END
    // so existing bincode discriminants stay stable. `hold_id` is the
    // server-generated incident id when accepted; on rejection it is `None`
    // and `reason` explains why.
    TripwireReportAck {
        client_ref: String,
        hold_id: Option<String>,
        count: u64,
        reason: Option<String>,
    },
}

pub fn serialise_message(msg: &Message) -> io::Result<Vec<u8>> {
    let raw = bincode::serialize(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let compressed = lz4_flex::compress_prepend_size(&raw);

    if compressed.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "serialised frame {} B exceeds MAX_FRAME_BYTES {} B",
                compressed.len(),
                MAX_FRAME_BYTES
            ),
        ));
    }

    let mut frame = Vec::with_capacity(4 + compressed.len());
    frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
    frame.extend_from_slice(&compressed);
    Ok(frame)
}

pub fn write_frame(w: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    w.write_all(frame)?;
    w.flush()
}

pub fn write_message(w: &mut impl Write, msg: &Message) -> io::Result<()> {
    let frame = serialise_message(msg)?;
    write_frame(w, &frame)
}

/// Decode an LZ4-compressed bincode message body (without the outer 4-byte
/// big-endian frame-length header). Shared by the blocking `read_message`
/// codec and `transport::FrameReader::poll` so both enforce the same frame and
/// decompressed-size limits and produce identical errors.
pub(crate) fn decode_frame_body(body: &[u8]) -> io::Result<Message> {
    decode_frame_body_with_limit(body, MAX_DECOMPRESSED_BYTES)
}

/// [`decode_frame_body`] with an explicit decompressed cap (pre-approval
/// frames pass [`PRE_APPROVAL_MAX_DECOMPRESSED_BYTES`]).
pub(crate) fn decode_frame_body_with_limit(
    body: &[u8],
    max_decompressed: usize,
) -> io::Result<Message> {
    let (uncompressed_len, payload) = lz4_flex::block::uncompressed_size(body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    if uncompressed_len > max_decompressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "decompressed payload {uncompressed_len} B exceeds MAX_DECOMPRESSED_BYTES {max_decompressed} B"
            ),
        ));
    }

    let raw = lz4_flex::block::decompress(payload, uncompressed_len)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    bincode::deserialize(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn read_message(r: &mut impl Read) -> io::Result<Message> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;

    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming frame {len} B exceeds MAX_FRAME_BYTES {MAX_FRAME_BYTES} B"),
        ));
    }

    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;

    decode_frame_body(&buf)
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_protocol_properties.rs"]
mod property_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_protocol_wire.rs"]
mod wire_tests;
