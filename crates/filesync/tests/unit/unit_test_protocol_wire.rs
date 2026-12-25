//! Golden wire-format snapshots for every `Message` variant.
//!
//! These snapshots lock the bincode + LZ4 encoding of every variant in
//! declaration order (including appended protocol v10/v11 variants) so an
//! accidental reorder, field change, or discriminant change is caught as a
//! byte-level diff. Regenerate intentionally with `INSTA_UPDATE=always`.

use super::*;
use bytehive_core::shares::Role;
use std::collections::HashMap;
use std::path::PathBuf;

fn meta(rel: &str) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: 16,
        hash: [0x11; 32],
        modified_ms: 1_700_000_000_000,
        change_sequence: 7,
        is_dir: false,
    }
}

fn file_data(name: &str, content: &[u8], action_ms: Option<u64>) -> FileData {
    FileData {
        metadata: meta(name),
        content: content.to_vec(),
        action_ms,
        base_hash: None,
    }
}

fn file_bundle(action_ms: Option<u64>) -> FileBundle {
    FileBundle {
        files: vec![file_data("docs/readme.txt", b"hello", action_ms)],
        bundle_id: 42,
    }
}

fn regions() -> Vec<(String, Role)> {
    vec![
        (String::new(), Role::Editor),
        ("sub".to_string(), Role::Viewer),
        ("secret".to_string(), Role::None),
    ]
}

fn tombstone(path: &str, alive: bool) -> TombstoneDto {
    TombstoneDto {
        path: PathBuf::from(path),
        deleted_at_ms: 1_700_000_000_500,
        deleter_node: "node-a".to_string(),
        prev_hash: Some("ab".repeat(32)),
        prev_mtime_ms: Some(1_700_000_000_000),
        alive,
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut out, "{b:02x}").expect("write to String");
    }
    out
}

fn golden_messages() -> Vec<(&'static str, Message)> {
    let mut manifest_files = HashMap::new();
    manifest_files.insert(PathBuf::from("docs/readme.txt"), meta("docs/readme.txt"));

    // Every `Message` variant, in declaration order. Extra cases cover both
    // `action_ms` forms for `Bundle`/`FileData` and `LargeFileStart`.
    vec![
        (
            "hello",
            Message::Hello {
                node_id: "node-a".to_string(),
                protocol_version: PROTOCOL_VERSION,
                credential: Some("s3cr3t".to_string()),
            },
        ),
        (
            "approval_pending",
            Message::ApprovalPending {
                fingerprint: "0011223344556677".to_string(),
            },
        ),
        (
            "rejected",
            Message::Rejected {
                code: RejectCode::Forbidden,
                reason: "not approved".to_string(),
            },
        ),
        (
            "rejected_resync_required",
            Message::Rejected {
                code: RejectCode::ResyncRequired,
                reason: "offline longer than the 90-day deletion-ledger retention; admin approval required to resync".to_string(),
            },
        ),
        (
            "manifest_exchange",
            Message::ManifestExchange(Manifest {
                files: manifest_files,
                node_id: "node-a".to_string(),
            }),
        ),
        (
            "bundle_action_ms_some",
            Message::Bundle(file_bundle(Some(9_000))),
        ),
        (
            "bundle_action_ms_none",
            Message::Bundle(file_bundle(None)),
        ),
        (
            "change_acknowledgment",
            Message::ChangeAcknowledgment {
                bundle_id: 42,
                sequence_numbers: vec![1, 2, 3],
            },
        ),
        (
            "delete",
            Message::Delete {
                paths: vec![PathBuf::from("docs/old.txt")],
                deleted_at_ms: 1_700_000_000_500,
                deleter: "node-a".to_string(),
            },
        ),
        (
            "ledger_exchange",
            Message::LedgerExchange {
                entries: vec![
                    tombstone("docs/gone.txt", false),
                    tombstone("docs/live.txt", true),
                ],
            },
        ),
        ("ledger_ack", Message::LedgerAck { received: 2 }),
        ("sync_complete", Message::SyncComplete),
        (
            "large_file_start_action_ms_some",
            Message::LargeFileStart {
                metadata: meta("media/big.bin"),
                total_chunks: 4,
                action_ms: Some(9_001),
                base_hash: None,
            },
        ),
        (
            "large_file_start_action_ms_none",
            Message::LargeFileStart {
                metadata: meta("media/big.bin"),
                total_chunks: 4,
                action_ms: None,
                base_hash: None,
            },
        ),
        (
            "large_file_chunk",
            Message::LargeFileChunk {
                path: PathBuf::from("media/big.bin"),
                chunk_index: 2,
                data: b"chunk-data".to_vec(),
            },
        ),
        (
            "large_file_end",
            Message::LargeFileEnd {
                path: PathBuf::from("media/big.bin"),
                final_hash: [0x22; 32],
            },
        ),
        (
            "request_chunks",
            Message::RequestChunks {
                path: PathBuf::from("media/big.bin"),
                chunk_indices: vec![0, 1, 3],
            },
        ),
        (
            "rename",
            Message::Rename {
                from: PathBuf::from("docs/old.txt"),
                to: PathBuf::from("docs/new.txt"),
                action_ms: 4_242,
            },
        ),
        (
            "insufficient_disk_space",
            Message::InsufficientDiskSpace {
                available_bytes: 1_000,
                required_bytes: 2_000,
            },
        ),
        ("ping", Message::Ping),
        ("pong", Message::Pong),
        ("action_batch_end", Message::ActionBatchEnd { upto_seq: 100 }),
        ("action_batch_ack", Message::ActionBatchAck { upto_seq: 101 }),
        (
            "share_bind",
            Message::ShareBind {
                share_name: "Docs".to_string(),
                share_id: Some("share-1".to_string()),
            },
        ),
        (
            "share_bound",
            Message::ShareBound {
                share_id: "share-1".to_string(),
                regions: regions(),
            },
        ),
        (
            "access_changed",
            Message::AccessChanged {
                regions: regions(),
            },
        ),
        (
            "access_revoked",
            Message::AccessRevoked {
                reason: "removed by admin".to_string(),
            },
        ),
        (
            "permission_denied",
            Message::PermissionDenied {
                reason: "viewer".to_string(),
                paths: vec![PathBuf::from("docs/readme.txt")],
            },
        ),
        ("share_list_request", Message::ShareListRequest),
        (
            "share_list",
            Message::ShareList {
                shares: vec![
                    ShareListItem {
                        id: "share-1".to_string(),
                        name: "Docs".to_string(),
                        role: Role::Editor,
                    },
                    ShareListItem {
                        id: "share-2".to_string(),
                        name: "Media".to_string(),
                        role: Role::Viewer,
                    },
                ],
            },
        ),
        (
            "tripwire_report",
            Message::TripwireReport {
                // Renamed field (wire layout unchanged): keep the same bytes
                // as the previous hold_id golden snapshot.
                client_ref: "hold-1".to_string(),
                count: 3,
                sample: vec![PathBuf::from("docs/readme.txt")],
            },
        ),
        (
            "tripwire_hold",
            Message::TripwireHold {
                hold_id: "hold-1".to_string(),
                count: 3,
            },
        ),
        (
            "tripwire_resolved",
            Message::TripwireResolved {
                hold_id: "hold-1".to_string(),
                discard: true,
                paths: vec![PathBuf::from("docs/readme.txt")],
                done: false,
            },
        ),
        (
            "tripwire_report_ack",
            Message::TripwireReportAck {
                client_ref: "hold-1".to_string(),
                hold_id: Some("hold-1".to_string()),
                count: 3,
                reason: None,
            },
        ),
    ]
}

#[test]
fn protocol_version_is_twelve() {
    assert_eq!(PROTOCOL_VERSION, 12);
}

#[test]
fn message_wire_golden_snapshots() {
    insta::with_settings!({snapshot_path => "../snapshots"}, {
        for (name, msg) in golden_messages() {
            let frame = serialise_message(&msg)
                .unwrap_or_else(|e| panic!("serialise {name} failed: {e}"));
            insta::assert_snapshot!(name, hex(&frame));
        }
    });
}
