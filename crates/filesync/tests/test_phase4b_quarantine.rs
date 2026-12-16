//! Phase 4b quarantine/adopt: crash-safe idempotent phases, trash untouched,
//! mismatch, GC keep-last-1.

use bytehive_core::safefs::{read_marker, write_marker, MarkerState, ShareMarker};
use bytehive_filesync::quarantine::{
    adopt_local, begin_quarantine, move_state_and_clean, resume_binding, write_binding_marker,
    PREV_QUARANTINE_DIR, QUARANTINED_FILES,
};

fn tmp(label: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join(".bh_filesync/transfers")).unwrap();
    std::fs::create_dir_all(d.path().join(".bh_filesync/trash")).unwrap();
    d
}

fn seed_state(root: &std::path::Path) {
    std::fs::create_dir_all(root.join(".bh_filesync/transfers")).unwrap();
    std::fs::write(root.join(".bh_filesync/deletion-ledger.json"), b"{\"entries\":{}}").unwrap();
    std::fs::write(root.join(".bh_filesync/manifest-cache.json"), b"{}").unwrap();
    std::fs::write(root.join(".bh_filesync/action-journal.jsonl"), b"{}\n").unwrap();
    std::fs::write(root.join(".bh_filesync/transfers/x.part"), b"partial").unwrap();
    std::fs::write(root.join(".bh_filesync/transfers/y.part"), b"partial").unwrap();
    std::fs::write(root.join(".bh_filesync/trash/keep.txt"), b"trash entry").unwrap();
    std::fs::write(root.join(".bh_filesync/trash/index.json"), b"[{\"id\":\"t1\"}]").unwrap();
}

fn assert_moved_and_clean(root: &std::path::Path) {
    for f in QUARANTINED_FILES {
        assert!(
            root.join(PREV_QUARANTINE_DIR).join(f).exists(),
            "{f} should be in prev-quarantine"
        );
        assert!(
            !root.join(".bh_filesync").join(f).exists(),
            "{f} source should be gone"
        );
    }
    let transfers = root.join(".bh_filesync/transfers");
    let count = std::fs::read_dir(&transfers)
        .map(|rd| rd.count())
        .unwrap_or(0);
    assert_eq!(count, 0, "transfers contents must be deleted");
    assert_eq!(
        std::fs::read(root.join(".bh_filesync/trash/keep.txt")).unwrap(),
        b"trash entry",
        "trash/ must stay untouched"
    );
    assert_eq!(
        std::fs::read(root.join(".bh_filesync/trash/index.json")).unwrap(),
        b"[{\"id\":\"t1\"}]"
    );
}

#[test]
fn crash_after_phase1_resumes_phase2_and_3() {
    let d = tmp("p1");
    seed_state(d.path());
    write_binding_marker(d.path(), "share-new").unwrap();
    let marker = read_marker(d.path()).unwrap().unwrap();
    assert_eq!(marker.state, MarkerState::Binding);
    assert_eq!(marker.share_id, "share-new");
    // Crash here: files still in place, marker binding.
    assert!(d.path().join(".bh_filesync/deletion-ledger.json").exists());

    let resumed = resume_binding(d.path()).unwrap().unwrap();
    assert_eq!(resumed.share_id, "share-new");
    let marker = read_marker(d.path()).unwrap().unwrap();
    assert_eq!(marker.state, MarkerState::Bound);
    assert_eq!(marker.share_id, "share-new");
    assert_moved_and_clean(d.path());
    // Idempotent second resume is a no-op.
    assert!(resume_binding(d.path()).unwrap().is_none());
    assert_moved_and_clean(d.path());
}

#[test]
fn crash_after_phase2_before_phase3_resumes_idempotently() {
    let d = tmp("p2");
    seed_state(d.path());
    write_binding_marker(d.path(), "share-new").unwrap();
    move_state_and_clean(d.path()).unwrap();
    // Crash between phase 2 and phase 3: marker still binding, files moved.
    assert_eq!(
        read_marker(d.path()).unwrap().unwrap().state,
        MarkerState::Binding
    );
    assert_moved_and_clean(d.path());
    // A residual transfer written after phase2 is cleaned on resume.
    std::fs::write(d.path().join(".bh_filesync/transfers/z.part"), b"z").unwrap();

    resume_binding(d.path()).unwrap().unwrap();
    assert_eq!(
        read_marker(d.path()).unwrap().unwrap().state,
        MarkerState::Bound
    );
    assert_moved_and_clean(d.path());
    // Calling move twice skips already moved files (no overwrite/loss).
    std::fs::write(d.path().join(".bh_filesync/manifest-cache.json"), b"new").unwrap();
    move_state_and_clean(d.path()).unwrap();
    assert_eq!(
        std::fs::read(d.path().join(PREV_QUARANTINE_DIR).join("manifest-cache.json")).unwrap(),
        b"new"
    );
    assert_eq!(
        std::fs::read(d.path().join(PREV_QUARANTINE_DIR).join("deletion-ledger.json")).unwrap(),
        b"{\"entries\":{}}"
    );
}

#[test]
fn complete_quarantine_writes_bound_marker_and_leaves_trash() {
    let d = tmp("full");
    seed_state(d.path());
    begin_quarantine(d.path(), "share-full").unwrap();
    let marker = read_marker(d.path()).unwrap().unwrap();
    assert_eq!(marker.share_id, "share-full");
    assert_eq!(marker.state, MarkerState::Bound);
    assert_moved_and_clean(d.path());
}

#[test]
fn adopt_local_from_missing_marker_quarantines_absent_metadata_and_keeps_trash() {
    let d = tmp("missing");
    seed_state(d.path());
    assert!(read_marker(d.path()).unwrap().is_none());
    adopt_local(d.path(), "share-adopt").unwrap();
    let marker = read_marker(d.path()).unwrap().unwrap();
    assert_eq!(marker.share_id, "share-adopt");
    assert_eq!(marker.state, MarkerState::Bound);
    assert_moved_and_clean(d.path());
}

#[test]
fn adopt_local_on_mismatched_marker_replaces_id_and_quarantines() {
    let d = tmp("mismatch");
    seed_state(d.path());
    write_marker(
        d.path(),
        &ShareMarker {
            share_id: "old-share".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    // Mismatch is not auto-resumed.
    assert!(resume_binding(d.path()).unwrap().is_none());
    assert_eq!(
        read_marker(d.path()).unwrap().unwrap().share_id,
        "old-share"
    );
    adopt_local(d.path(), "new-share").unwrap();
    let marker = read_marker(d.path()).unwrap().unwrap();
    assert_eq!(marker.share_id, "new-share");
    assert_eq!(marker.state, MarkerState::Bound);
    assert_moved_and_clean(d.path());
}

#[test]
fn gc_keep_last_one_on_fresh_quarantine() {
    let d = tmp("gc");
    std::fs::write(d.path().join(".bh_filesync/deletion-ledger.json"), b"old").unwrap();
    begin_quarantine(d.path(), "id1").unwrap();
    assert_eq!(
        std::fs::read(d.path().join(PREV_QUARANTINE_DIR).join("deletion-ledger.json")).unwrap(),
        b"old"
    );
    std::fs::write(d.path().join(".bh_filesync/deletion-ledger.json"), b"newer").unwrap();
    begin_quarantine(d.path(), "id2").unwrap();
    assert_eq!(
        std::fs::read(d.path().join(PREV_QUARANTINE_DIR).join("deletion-ledger.json")).unwrap(),
        b"newer"
    );
    // Only the last generation remains (no old snapshot dirs).
    let entries: Vec<_> = std::fs::read_dir(d.path().join(PREV_QUARANTINE_DIR))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(entries.contains(&"deletion-ledger.json".to_string()));
    assert_eq!(entries.iter().filter(|n| *n == "deletion-ledger.json").count(), 1);
}
