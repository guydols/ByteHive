//! Quarantine edge paths (directory/file prev-quarantine forms,
//! corrupt-marker resume, GC helper) and protocol branches (RejectCode
//! Display, oversized serialise error).

use std::io::Cursor;
use std::path::PathBuf;

use bytehive_filesync::protocol::{
    read_message, serialise_message, Message, RejectCode, MAX_FRAME_BYTES,
};
use bytehive_filesync::quarantine::{
    gc_prev_quarantine, move_state_and_clean, reset_prev_quarantine, resume_binding,
    PREV_QUARANTINE_DIR,
};

#[test]
fn reset_prev_quarantine_clears_directory_and_file_forms() {
    // Directory form with nested children (including subdirectories).
    let d = tempfile::tempdir().unwrap();
    let pq = d.path().join(PREV_QUARANTINE_DIR);
    std::fs::create_dir_all(pq.join("nested/deeper")).unwrap();
    std::fs::write(pq.join("old.txt"), b"old").unwrap();
    std::fs::write(pq.join("nested/deeper/file.txt"), b"deep").unwrap();
    std::fs::write(pq.join("subdir-file.txt"), b"sub").unwrap();
    reset_prev_quarantine(d.path()).unwrap();
    assert!(pq.is_dir());
    assert_eq!(std::fs::read_dir(&pq).unwrap().count(), 0);

    // File form: remove file and recreate as directory.
    let d2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d2.path().join(".bh_filesync")).unwrap();
    let pq2 = d2.path().join(PREV_QUARANTINE_DIR);
    std::fs::write(&pq2, b"not a dir").unwrap();
    reset_prev_quarantine(d2.path()).unwrap();
    assert!(pq2.is_dir());
    assert_eq!(std::fs::read_dir(&pq2).unwrap().count(), 0);
}

#[test]
fn move_state_and_clean_handles_file_prev_quarantine_and_dir_children() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join(".bh_filesync/transfers/nested")).unwrap();
    std::fs::write(d.path().join(".bh_filesync/transfers/a.part"), b"a").unwrap();
    std::fs::write(d.path().join(".bh_filesync/transfers/nested/b.part"), b"b").unwrap();
    std::fs::write(d.path().join(".bh_filesync/deletion-ledger.json"), b"{}").unwrap();
    // prev-quarantine is a file, forcing ensure_prev_quarantine's replace branch.
    std::fs::write(d.path().join(PREV_QUARANTINE_DIR), b"stale file").unwrap();

    move_state_and_clean(d.path()).unwrap();
    let pq = d.path().join(PREV_QUARANTINE_DIR);
    assert!(pq.is_dir());
    assert_eq!(
        std::fs::read(pq.join("deletion-ledger.json")).unwrap(),
        b"{}"
    );
    let transfers = d.path().join(".bh_filesync/transfers");
    assert_eq!(std::fs::read_dir(&transfers).unwrap().count(), 0);
}

#[test]
fn resume_binding_returns_error_on_corrupt_marker() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join(".bh_filesync")).unwrap();
    std::fs::write(d.path().join(".bh_filesync/share-id"), b"{ not json").unwrap();
    let err = resume_binding(d.path()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn gc_prev_quarantine_keeps_newest_generation() {
    let d = tempfile::tempdir().unwrap();
    // Missing prev-quarantine => 0.
    assert_eq!(gc_prev_quarantine(d.path()).unwrap(), 0);

    let pq = d.path().join(PREV_QUARANTINE_DIR);
    std::fs::create_dir_all(pq.join("gen1")).unwrap();
    std::fs::write(pq.join("gen1/file"), b"1").unwrap();
    std::fs::create_dir_all(pq.join("gen2")).unwrap();
    std::fs::create_dir_all(pq.join("gen3")).unwrap();
    // Non-directory entries are ignored.
    std::fs::write(pq.join("readme.txt"), b"x").unwrap();

    let removed = gc_prev_quarantine(d.path()).unwrap();
    assert_eq!(removed, 2);
    assert!(!pq.join("gen1").exists());
    assert!(!pq.join("gen2").exists());
    assert!(pq.join("gen3").is_dir());
    assert!(pq.join("readme.txt").is_file());

    // One generation left => nothing to do.
    assert_eq!(gc_prev_quarantine(d.path()).unwrap(), 0);
}

#[test]
fn reject_code_display_strings() {
    assert_eq!(RejectCode::Forbidden.to_string(), "forbidden");
    assert_eq!(RejectCode::Unknown.to_string(), "unknown");
    assert_eq!(RejectCode::Offline.to_string(), "offline");
    assert_eq!(RejectCode::VersionMismatch.to_string(), "version_mismatch");
    assert_eq!(RejectCode::Other.to_string(), "other");
    assert_eq!(RejectCode::ResyncRequired.to_string(), "resync_required");
    assert_eq!(
        RejectCode::parse("resync_required"),
        Some(RejectCode::ResyncRequired)
    );
}

#[test]
fn serialise_message_rejects_oversized_frame() {
    // Incompressible deterministic data just over MAX_FRAME_BYTES so the lz4
    // frame exceeds the limit.
    let len = MAX_FRAME_BYTES + 1024;
    let mut data = vec![0u8; len];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in data.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    let msg = Message::LargeFileChunk {
        path: PathBuf::from("big.bin"),
        chunk_index: 0,
        data,
    };
    let err = serialise_message(&msg).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("MAX_FRAME_BYTES"),
        "unexpected error: {err}"
    );

    // Sanity: ordinary frames still round-trip.
    let frame = serialise_message(&Message::SyncComplete).unwrap();
    let msg = read_message(&mut Cursor::new(frame)).unwrap();
    assert!(matches!(msg, Message::SyncComplete));
}
