//! SafeRoot symlink/traversal hardening, unreadable-directory carry-over,
//! and share marker / offline semantics.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytehive_core::safefs::{read_marker, write_marker, MarkerState, ShareMarker};
use bytehive_filesync::{
    bundler::stream_messages,
    exclusions::{ExclusionConfig, Exclusions},
    protocol::{FileBundle, FileData, FileMetadata, Message},
    sync_engine::SyncEngine,
};
use crossbeam_channel::bounded;

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // A freshly created temp file is owned by the process's effective uid;
    // root bypasses mode-based permission checks.
    let probe_dir = tempfile::tempdir().unwrap();
    let probe = probe_dir.path().join("uid-probe");
    fs::write(&probe, b"").unwrap();
    fs::metadata(&probe).unwrap().uid() == 0
}

fn make_engine(root: &Path) -> SyncEngine {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    SyncEngine::new(root.to_path_buf(), "test-node".to_string(), ex)
}

fn file_bundle(rel: &str, content: &[u8]) -> FileBundle {
    let hash: [u8; 32] = blake3::hash(content).into();
    FileBundle {
        files: vec![FileData {
            metadata: FileMetadata {
                change_sequence: 0,
                rel_path: PathBuf::from(rel),
                size: content.len() as u64,
                hash,
                modified_ms: 1_000,
                is_dir: false,
            },
            content: content.to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 1,
    }
}

#[test]
fn symlink_file_and_dir_omitted_from_manifest_scan() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"SECRET").unwrap();
    fs::write(root.path().join("real.txt"), b"ok").unwrap();
    symlink(
        outside.path().join("secret.txt"),
        root.path().join("link.txt"),
    )
    .unwrap();
    symlink(outside.path(), root.path().join("linkdir")).unwrap();

    let engine = make_engine(root.path());
    let m = engine.scan().unwrap();
    assert!(m.files.contains_key(&PathBuf::from("real.txt")));
    assert!(!m.files.contains_key(&PathBuf::from("link.txt")));
    assert!(!m.files.contains_key(&PathBuf::from("linkdir")));
    assert!(!m
        .files
        .contains_key(&PathBuf::from("linkdir/secret.txt")));
    assert!(!m.files.keys().any(|k| k.to_string_lossy().contains("secret")));
}

#[test]
fn bundler_skips_symlink_paths() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"SECRET").unwrap();
    symlink(
        outside.path().join("secret.txt"),
        root.path().join("link.txt"),
    )
    .unwrap();

    let (tx, rx) = bounded(16);
    stream_messages(
        root.path(),
        &[PathBuf::from("link.txt")],
        &tx,
        None,
        &|_, _| None,
        &|_| None,
    );
    drop(tx);
    let msgs: Vec<Message> = rx.iter().collect();
    assert!(msgs.is_empty(), "symlink must not be bundled: {msgs:?}");
}

#[test]
fn symlink_targets_ignored_on_inbound_write_and_sync_continues() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, b"ORIGINAL").unwrap();
    symlink(&victim, root.path().join("swap.txt")).unwrap();
    symlink(outside.path(), root.path().join("linkdir")).unwrap();

    let engine = make_engine(root.path());

    // Leaf symlink: inbound write is ignored, and the rest of the same bundle
    // still applies; the symlink target outside the root is never modified.
    let mut bundle = file_bundle("swap.txt", b"PWNED");
    let mut ok = file_bundle("ok.txt", b"OK");
    bundle.files.append(&mut ok.files);
    let applied = engine.apply_bundle(&bundle).unwrap();
    assert_eq!(applied.written, 1);
    assert_eq!(fs::read(root.path().join("ok.txt")).unwrap(), b"OK");
    assert_eq!(fs::read(&victim).unwrap(), b"ORIGINAL");
    assert!(fs::symlink_metadata(root.path().join("swap.txt"))
        .unwrap()
        .file_type()
        .is_symlink());

    // Intermediate symlink directory: ignored too, nothing created outside,
    // and other bundle entries still land.
    let mut nested = file_bundle("linkdir/new.txt", b"PWNED");
    let mut ok2 = file_bundle("ok2.txt", b"OK2");
    nested.files.append(&mut ok2.files);
    let applied2 = engine.apply_bundle(&nested).unwrap();
    assert_eq!(applied2.written, 1);
    assert_eq!(fs::read(root.path().join("ok2.txt")).unwrap(), b"OK2");
    assert!(!outside.path().join("new.txt").exists());
}

#[test]
fn unreadable_subdir_carries_previous_entries_and_no_deletes() {
    let root = tempfile::tempdir().unwrap();
    let sub = root.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("a.txt"), b"keep me").unwrap();

    let engine = make_engine(root.path());
    engine.scan().unwrap();
    assert!(engine
        .get_manifest()
        .files
        .contains_key(&PathBuf::from("sub/a.txt")));

    // Root bypasses mode-based permission checks; skip when running as root.
    if running_as_root() {
        eprintln!("skipping unreadable-dir test: running as root bypasses chmod");
        return;
    }
    // Make the subdir unreadable.
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&sub).is_ok() {
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("skipping unreadable-dir test: running with permission bypass");
        return;
    }

    let result = engine.scan();
    // Restore permissions before asserting so tempdir cleanup works.
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();

    let m = result.expect("scan should succeed with carried-over entries");
    assert!(
        m.files.contains_key(&PathBuf::from("sub/a.txt")),
        "previous manifest entry under unreadable dir must be carried over"
    );
    assert!(engine.scan_incomplete(), "scan_incomplete must be set");
    // No tombstones/deletes were recorded for the unreadable subtree.
    for dto in engine.ledger_entries() {
        assert!(
            !(dto.path == PathBuf::from("sub/a.txt")
                || dto.path == PathBuf::from("sub"))
                || dto.alive,
            "unexpected delete tombstone for unreadable path: {:?}",
            dto.path
        );
    }

    // Once readable again, a real deletion is reflected normally.
    fs::remove_file(sub.join("a.txt")).unwrap();
    let m2 = engine.scan().unwrap();
    assert!(!m2.files.contains_key(&PathBuf::from("sub/a.txt")));
    assert!(!engine.scan_incomplete());
}

#[test]
fn scan_never_creates_marker_and_missing_marker_offline_when_expected() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("f.txt"), b"data").unwrap();
    let engine = make_engine(root.path());

    // Legacy scan (no expected share id) works and never creates the marker.
    engine.scan().unwrap();
    assert!(read_marker(root.path()).unwrap().is_none());
    assert!(!root.path().join(".bh_filesync/share-id").exists());

    // Enforced mode: missing marker => Offline error, manifest preserved,
    // no marker auto-created.
    engine.set_expected_share_id("share-A");
    let err = engine.scan().unwrap_err();
    assert!(
        err.to_string().contains("offline"),
        "expected offline error, got: {err}"
    );
    assert!(engine
        .get_manifest()
        .files
        .contains_key(&PathBuf::from("f.txt")));
    assert!(!root.path().join(".bh_filesync/share-id").exists());
    assert!(engine.check_marker().is_err());
}

#[test]
fn marker_mismatch_and_binding_are_offline_bound_is_ok() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("f.txt"), b"data").unwrap();
    let engine = make_engine(root.path());
    engine.set_expected_share_id("share-A");

    write_marker(
        root.path(),
        &ShareMarker {
            share_id: "share-B".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let err = engine.scan().unwrap_err();
    assert!(err.to_string().contains("offline"), "got: {err}");
    assert!(engine.get_manifest().files.is_empty());

    write_marker(
        root.path(),
        &ShareMarker {
            share_id: "share-A".into(),
            state: MarkerState::Binding,
        },
    )
    .unwrap();
    assert!(engine.scan().is_err(), "binding marker must be offline");

    write_marker(
        root.path(),
        &ShareMarker {
            share_id: "share-A".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let m = engine.scan().unwrap();
    assert!(m.files.contains_key(&PathBuf::from("f.txt")));
    assert_eq!(engine.check_marker().unwrap().share_id, "share-A");
    // Engine never rewrites the marker.
    let marker = read_marker(root.path()).unwrap().unwrap();
    assert_eq!(marker.state, MarkerState::Bound);
}

#[test]
fn symlinked_marker_is_offline_and_never_followed() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("share-id");
    fs::write(
        &target,
        serde_json::to_vec(&ShareMarker {
            share_id: "share-A".into(),
            state: MarkerState::Bound,
        })
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(root.path().join(".bh_filesync")).unwrap();
    symlink(&target, root.path().join(".bh_filesync/share-id")).unwrap();

    let engine = make_engine(root.path());
    engine.set_expected_share_id("share-A");
    assert!(engine.scan().is_err(), "symlinked marker must be rejected");
    assert!(read_marker(root.path()).is_err());
}

#[test]
fn symlink_root_rejected_by_scan() {
    let base = tempfile::tempdir().unwrap();
    let real = base.path().join("real");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("f.txt"), b"data").unwrap();
    let link = base.path().join("rootlink");
    symlink(&real, &link).unwrap();

    let engine = make_engine(&link);
    assert!(
        engine.scan().is_err(),
        "scan must reject a symlinked share root"
    );
    assert!(engine.get_manifest().files.is_empty());
}

#[test]
fn backslash_filename_is_regular_in_manifest_scan() {
    let root = tempfile::tempdir().unwrap();
    let rel = "a\\b.txt";
    fs::write(root.path().join(rel), b"hi").unwrap();
    let engine = make_engine(root.path());
    let m = engine.scan().unwrap();
    let meta = m
        .files
        .get(&PathBuf::from(rel))
        .expect("backslash filename must be indexed as-is");
    let expected: [u8; 32] = blake3::hash(b"hi").into();
    assert_eq!(meta.hash, expected);
}
