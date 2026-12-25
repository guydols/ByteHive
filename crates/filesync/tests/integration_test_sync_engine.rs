use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use bytehive_filesync::{
    exclusions::{ExclusionConfig, Exclusions},
    hex,
    ledger::{now_ms, DeletionLedger},
    protocol::{FileBundle, FileData, FileMetadata, TombstoneDto, FILE_CHUNK_SIZE},
    sync_engine::{safe_relative, SyncEngine},
};

fn tmp_dir(suffix: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "filesync_se_{}_{suffix}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn make_engine(root: PathBuf) -> SyncEngine {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    SyncEngine::new(root, "test-node".to_string(), ex)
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
                modified_ms: 1000,
                is_dir: false,
            },
            content: content.to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 1,
    }
}

fn dir_bundle(rel: &str) -> FileBundle {
    FileBundle {
        files: vec![FileData {
            metadata: FileMetadata {
                change_sequence: 0,
                rel_path: PathBuf::from(rel),
                size: 0,
                hash: [0u8; 32],
                modified_ms: 0,
                is_dir: true,
            },
            content: vec![],
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 2,
    }
}

#[test]
fn safe_relative_accepts_normal_paths() {
    assert!(safe_relative(Path::new("file.txt")));
    assert!(safe_relative(Path::new("a/b/c.rs")));
    assert!(safe_relative(Path::new("deep/nested/path/to/file")));
}

#[test]
fn safe_relative_rejects_dotdot() {
    assert!(!safe_relative(Path::new("../escape")));
    assert!(!safe_relative(Path::new("a/../../etc/passwd")));
    assert!(!safe_relative(Path::new("sub/../..")));
}

#[test]
fn safe_relative_rejects_absolute_paths() {
    assert!(!safe_relative(Path::new("/absolute/path")));
    assert!(!safe_relative(Path::new("/etc/shadow")));
}

#[test]
fn apply_bundle_writes_file_to_disk() {
    let dir = tmp_dir("write_file");
    let engine = make_engine(dir.clone());
    let n = engine
        .apply_bundle(&file_bundle("hello.txt", b"hello world"))
        .unwrap()
        .written;
    assert_eq!(n, 1);
    assert_eq!(fs::read(dir.join("hello.txt")).unwrap(), b"hello world");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_updates_manifest() {
    let dir = tmp_dir("manifest_update");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("data.bin", b"content"))
        .unwrap();
    let manifest = engine.get_manifest();
    assert!(manifest.files.contains_key(&PathBuf::from("data.bin")));
    let meta = manifest.files.get(&PathBuf::from("data.bin")).unwrap();
    assert_eq!(meta.size, 7);
    assert!(!meta.is_dir);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_creates_parent_directories() {
    let dir = tmp_dir("parent_dirs");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("a/b/c/nested.txt", b"data"))
        .unwrap();
    assert!(dir.join("a/b/c/nested.txt").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_creates_directory_entry() {
    let dir = tmp_dir("dir_entry");
    let engine = make_engine(dir.clone());
    let n = engine.apply_bundle(&dir_bundle("mydir")).unwrap().written;
    assert_eq!(n, 1);
    assert!(dir.join("mydir").is_dir());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_rejects_path_traversal() {
    let dir = tmp_dir("path_traversal");
    let engine = make_engine(dir.clone());
    let evil_bundle = FileBundle {
        files: vec![FileData {
            metadata: FileMetadata {
                change_sequence: 0,
                rel_path: PathBuf::from("../escaped.txt"),
                size: 4,
                hash: [0u8; 32],
                modified_ms: 0,
                is_dir: false,
            },
            content: b"evil".to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 99,
    };
    let n = engine.apply_bundle(&evil_bundle).unwrap().written;
    assert_eq!(n, 0, "path traversal must be rejected");
    assert!(!dir.parent().unwrap().join("escaped.txt").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_rejects_absolute_path() {
    let dir = tmp_dir("abs_path");
    let engine = make_engine(dir.clone());
    let evil_bundle = FileBundle {
        files: vec![FileData {
            metadata: FileMetadata {
                change_sequence: 0,
                rel_path: PathBuf::from("/tmp/evil.txt"),
                size: 4,
                hash: [0u8; 32],
                modified_ms: 0,
                is_dir: false,
            },
            content: b"evil".to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 100,
    };
    let n = engine.apply_bundle(&evil_bundle).unwrap().written;
    assert_eq!(n, 0);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_suppresses_path_immediately() {
    let dir = tmp_dir("suppress");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("watchme.txt", b"data"))
        .unwrap();

    assert!(engine.is_suppressed(Path::new("watchme.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_handles_multiple_files_in_one_bundle() {
    let dir = tmp_dir("multi");
    let engine = make_engine(dir.clone());
    let bundle = FileBundle {
        files: vec![
            FileData {
                metadata: FileMetadata {
                change_sequence: 0,
                    rel_path: PathBuf::from("a.txt"),
                    size: 1,
                    hash: blake3::hash(b"a").into(),
                    modified_ms: 0,
                    is_dir: false,
                },
                content: b"a".to_vec(),
                action_ms: None,

                base_hash: None,
            },
            FileData {
                metadata: FileMetadata {
                change_sequence: 0,
                    rel_path: PathBuf::from("b.txt"),
                    size: 1,
                    hash: blake3::hash(b"b").into(),
                    modified_ms: 0,
                    is_dir: false,
                },
                content: b"b".to_vec(),
                action_ms: None,

                base_hash: None,
            },
        ],
        bundle_id: 5,
    };
    let n = engine.apply_bundle(&bundle).unwrap().written;
    assert_eq!(n, 2);
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"a");
    assert_eq!(fs::read(dir.join("b.txt")).unwrap(), b"b");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_removes_file() {
    let dir = tmp_dir("delete_file");
    let engine = make_engine(dir.clone());

    engine
        .apply_bundle(&file_bundle("victim.txt", b"delete me"))
        .unwrap();
    assert!(dir.join("victim.txt").exists());

    let n = engine
        .apply_deletes(&[PathBuf::from("victim.txt")], now_ms(), "test-node")
        .unwrap();
    assert_eq!(n, 1);
    assert!(!dir.join("victim.txt").exists());
    let manifest = engine.get_manifest();
    assert!(!manifest.files.contains_key(&PathBuf::from("victim.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_nonexistent_file_still_counts() {
    let dir = tmp_dir("delete_nonexistent");
    let engine = make_engine(dir.clone());

    let n = engine
        .apply_deletes(&[PathBuf::from("ghost.txt")], now_ms(), "test-node")
        .unwrap();
    assert_eq!(n, 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_rejects_path_traversal() {
    let dir = tmp_dir("delete_traversal");
    let engine = make_engine(dir.clone());
    let n = engine
        .apply_deletes(&[PathBuf::from("../not_here")], now_ms(), "test-node")
        .unwrap();
    assert_eq!(n, 0, "path traversal in delete must be silently skipped");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_removes_directory_recursively() {
    let dir = tmp_dir("delete_dir");
    let engine = make_engine(dir.clone());
    engine.apply_bundle(&dir_bundle("mydir")).unwrap();
    fs::write(dir.join("mydir/file.txt"), b"data").unwrap();
    engine
        .apply_deletes(&[PathBuf::from("mydir")], now_ms(), "test-node")
        .unwrap();
    assert!(!dir.join("mydir").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn is_excluded_matches_glob_rule() {
    let dir = tmp_dir("excl");
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig {
        exclude_patterns: vec!["*.log".to_string()],
        exclude_regex: vec![],
    }));
    let engine = SyncEngine::new(dir.clone(), "n".to_string(), ex);
    assert!(engine.is_excluded(Path::new("server.log")));
    assert!(!engine.is_excluded(Path::new("server.rs")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn is_excluded_returns_false_with_no_rules() {
    let dir = tmp_dir("no_excl");
    let engine = make_engine(dir.clone());
    assert!(!engine.is_excluded(Path::new("anything.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn large_file_flow_happy_path() {
    let dir = tmp_dir("lf_happy");
    let engine = make_engine(dir.clone());
    let content = b"large file content for testing hash verification";
    let hash: [u8; 32] = blake3::hash(content).into();
    let rel = PathBuf::from("large.bin");
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: rel.clone(),
        size: content.len() as u64,
        hash,
        modified_ms: 1,
        is_dir: false,
    };

    engine.begin_large_file(meta, 1).unwrap();
    engine.receive_large_file_chunk(&rel, 0, content).unwrap();
    engine.finish_large_file(&rel, hash).unwrap();

    assert!(dir.join("large.bin").exists());
    assert_eq!(fs::read(dir.join("large.bin")).unwrap(), content);
    assert!(engine.get_manifest().files.contains_key(&rel));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn large_file_finish_rejects_hash_mismatch() {
    let dir = tmp_dir("lf_hash_fail");
    let engine = make_engine(dir.clone());
    let content = b"some data";
    let wrong_hash = [0xFFu8; 32];
    let rel = PathBuf::from("bad.bin");
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: rel.clone(),
        size: content.len() as u64,
        hash: wrong_hash,
        modified_ms: 0,
        is_dir: false,
    };

    engine.begin_large_file(meta, 1).unwrap();
    engine.receive_large_file_chunk(&rel, 0, content).unwrap();

    let result = engine.finish_large_file(&rel, wrong_hash);
    assert!(result.is_err(), "hash mismatch must return an error");
    let err = result.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn large_file_rejects_unsafe_path() {
    let dir = tmp_dir("lf_unsafe");
    let engine = make_engine(dir.clone());
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: PathBuf::from("../outside.bin"),
        size: 0,
        hash: [0u8; 32],
        modified_ms: 0,
        is_dir: false,
    };

    let result = engine.begin_large_file(meta, 1);
    assert!(
        result.is_ok(),
        "begin_large_file should not error on unsafe path, just ignore"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn scan_populates_manifest_from_disk() {
    let dir = tmp_dir("scan");
    fs::write(dir.join("scan_me.txt"), b"content").unwrap();
    let engine = make_engine(dir.clone());
    let manifest = engine.scan().unwrap();
    assert!(manifest.files.contains_key(&PathBuf::from("scan_me.txt")));
    let meta = manifest.files.get(&PathBuf::from("scan_me.txt")).unwrap();
    let expected: [u8; 32] = blake3::hash(b"content").into();
    assert_eq!(meta.hash, expected);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_rename_moves_file_on_disk() {
    let dir = tmp_dir("rename_move");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("src.txt", b"content"))
        .unwrap();
    engine
        .apply_rename(&PathBuf::from("src.txt"), &PathBuf::from("dst.txt"))
        .unwrap();
    assert!(!dir.join("src.txt").exists());
    assert!(dir.join("dst.txt").exists());
    assert_eq!(fs::read(dir.join("dst.txt")).unwrap(), b"content");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_rename_updates_manifest() {
    let dir = tmp_dir("rename_manifest");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("before.txt", b"data"))
        .unwrap();
    engine
        .apply_rename(&PathBuf::from("before.txt"), &PathBuf::from("after.txt"))
        .unwrap();
    let manifest = engine.get_manifest();
    assert!(!manifest.files.contains_key(&PathBuf::from("before.txt")));
    assert!(manifest.files.contains_key(&PathBuf::from("after.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_rename_rejects_unsafe_src() {
    let dir = tmp_dir("rename_unsafe_src");
    let engine = make_engine(dir.clone());
    engine
        .apply_rename(&PathBuf::from("../escape.txt"), &PathBuf::from("safe.txt"))
        .unwrap();
    assert!(!dir.join("safe.txt").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_rename_rejects_unsafe_dst() {
    let dir = tmp_dir("rename_unsafe_dst");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("real.txt", b"data"))
        .unwrap();
    engine
        .apply_rename(&PathBuf::from("real.txt"), &PathBuf::from("../outside.txt"))
        .unwrap();
    assert!(
        dir.join("real.txt").exists(),
        "source must remain untouched when dst is unsafe"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_rename_no_op_for_missing_source() {
    let dir = tmp_dir("rename_no_src");
    let engine = make_engine(dir.clone());
    engine
        .apply_rename(&PathBuf::from("ghost.txt"), &PathBuf::from("dst.txt"))
        .unwrap();
    assert!(!dir.join("dst.txt").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn get_manifest_initially_empty() {
    let dir = tmp_dir("manifest_init_empty");
    let engine = make_engine(dir.clone());
    let manifest = engine.get_manifest();
    assert!(
        manifest.files.is_empty(),
        "manifest must be empty before any apply or scan"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn scan_updates_in_engine_manifest() {
    let dir = tmp_dir("scan_engine_update");
    fs::write(dir.join("file.txt"), b"hello").unwrap();
    let engine = make_engine(dir.clone());
    assert!(
        engine.get_manifest().files.is_empty(),
        "manifest starts empty"
    );
    engine.scan().unwrap();
    assert!(engine
        .get_manifest()
        .files
        .contains_key(&PathBuf::from("file.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn create_bundles_returns_bundles_for_paths() {
    let dir = tmp_dir("create_bundles_paths");
    fs::write(dir.join("a.txt"), b"aaa").unwrap();
    fs::write(dir.join("b.txt"), b"bbb").unwrap();
    let engine = make_engine(dir.clone());
    let bundles = engine.create_bundles(&[PathBuf::from("a.txt"), PathBuf::from("b.txt")]);
    let total_files: usize = bundles.iter().map(|b| b.files.len()).sum();
    assert_eq!(total_files, 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn create_bundles_empty_input_returns_empty() {
    let dir = tmp_dir("create_bundles_empty");
    let engine = make_engine(dir.clone());
    let bundles = engine.create_bundles(&[]);
    assert!(bundles.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn large_file_finish_detects_missing_chunks() {
    use bytehive_filesync::sync_engine::FinishResult;

    let dir = tmp_dir("lf_missing_chunks");
    let engine = make_engine(dir.clone());
    let chunk0 = vec![1u8; 1024];
    let chunk1 = vec![2u8; 1024];
    let mut all_content = chunk0.clone();
    all_content.extend_from_slice(&chunk1);
    let hash: [u8; 32] = blake3::hash(&all_content).into();
    let rel = PathBuf::from("partial.bin");
    // Declared size spans two FILE_CHUNK_SIZE chunks (geometry validation).
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: rel.clone(),
        size: (FILE_CHUNK_SIZE as u64) + 1024,
        hash,
        modified_ms: 0,
        is_dir: false,
    };
    engine.begin_large_file(meta, 2).unwrap();
    engine.receive_large_file_chunk(&rel, 0, &chunk0).unwrap();
    let result = engine.finish_large_file(&rel, hash).unwrap();
    match result {
        FinishResult::MissingChunks(missing) => {
            assert_eq!(missing, vec![1], "chunk 1 must be reported missing");
        }
        FinishResult::Committed => panic!("must not commit when a chunk is missing"),
        FinishResult::CommittedWithConflict(_) => panic!("must not commit when a chunk is missing"),
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn is_file_stable_returns_false_for_nonexistent() {
    let dir = tmp_dir("stable_nonexistent");
    let engine = make_engine(dir.clone());
    assert!(!engine.is_file_stable(Path::new("does_not_exist.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn is_file_stable_returns_true_for_directory() {
    let dir = tmp_dir("stable_dir");
    fs::create_dir_all(dir.join("subdir")).unwrap();
    let engine = make_engine(dir.clone());
    assert!(engine.is_file_stable(Path::new("subdir")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_bundle_overwrites_existing_file_and_updates_manifest() {
    let dir = tmp_dir("overwrite_existing");
    let engine = make_engine(dir.clone());
    engine
        .apply_bundle(&file_bundle("data.txt", b"old"))
        .unwrap();
    engine
        .apply_bundle(&file_bundle("data.txt", b"new and longer"))
        .unwrap();
    assert_eq!(fs::read(dir.join("data.txt")).unwrap(), b"new and longer");
    let meta = engine
        .get_manifest()
        .files
        .get(&PathBuf::from("data.txt"))
        .unwrap()
        .clone();
    assert_eq!(meta.size, b"new and longer".len() as u64);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_directory_clears_manifest_entries() {
    let dir = tmp_dir("delete_dir_clears_manifest");
    let engine = make_engine(dir.clone());
    engine.apply_bundle(&dir_bundle("mydir")).unwrap();
    engine
        .apply_bundle(&file_bundle("mydir/child.txt", b"child"))
        .unwrap();
    let before = engine.get_manifest();
    assert!(before.files.contains_key(&PathBuf::from("mydir")));
    assert!(before.files.contains_key(&PathBuf::from("mydir/child.txt")));
    engine
        .apply_deletes(&[PathBuf::from("mydir")], now_ms(), "test-node")
        .unwrap();
    let after = engine.get_manifest();
    assert!(!after.files.contains_key(&PathBuf::from("mydir")));
    assert!(!after.files.contains_key(&PathBuf::from("mydir/child.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn is_suppressed_initially_false() {
    let dir = tmp_dir("suppress_init_false");
    let engine = make_engine(dir.clone());
    assert!(!engine.is_suppressed(Path::new("any_file.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn is_delete_suppressed_initially_false() {
    let dir = tmp_dir("del_suppress_init_false");
    let engine = make_engine(dir.clone());
    assert!(!engine.is_delete_suppressed(Path::new("any_file.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn send_paths_empty_slice_is_ok() {
    let dir = tmp_dir("send_paths_empty");
    let engine = make_engine(dir.clone());
    // A mock connection is hard to construct directly, so we test via create_bundles instead
    // which internally calls the same bundler logic. Empty input must return empty.
    let bundles = engine.create_bundles(&[]);
    assert!(bundles.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn begin_large_file_rejects_path_traversal() {
    use bytehive_filesync::protocol::FileMetadata;
    let dir = tmp_dir("lf_unsafe_path");
    let engine = make_engine(dir.clone());
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: PathBuf::from("../escape.bin"),
        size: 100,
        hash: [0u8; 32],
        modified_ms: 0,
        is_dir: false,
    };
    // Must succeed (no-op, not an error) but must not create anything outside the root
    engine.begin_large_file(meta, 1).unwrap();
    assert!(!dir.join("../escape.bin").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn receive_large_file_chunk_unknown_path_returns_pending() {
    use bytehive_filesync::sync_engine::ChunkResult;
    let dir = tmp_dir("chunk_unknown");
    let engine = make_engine(dir.clone());
    // There's no in-progress large file for this path
    let result = engine
        .receive_large_file_chunk(&PathBuf::from("unknown.bin"), 0, b"data")
        .unwrap();
    assert!(matches!(result, ChunkResult::Pending));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn commit_large_file_unknown_path_returns_committed() {
    use bytehive_filesync::sync_engine::FinishResult;
    let dir = tmp_dir("commit_unknown");
    let engine = make_engine(dir.clone());
    // Committing a file that was never begun
    let result = engine
        .commit_large_file(&PathBuf::from("ghost.bin"), [0u8; 32])
        .unwrap();
    assert!(matches!(result, FinishResult::Committed));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn clear_in_progress_removes_assembly() {
    use bytehive_filesync::protocol::FileMetadata;
    let dir = tmp_dir("clear_in_progress");
    let engine = make_engine(dir.clone());
    // Begin a large file assembly
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: PathBuf::from("bigfile.bin"),
        size: (FILE_CHUNK_SIZE as u64) + 1,
        hash: [0u8; 32],
        modified_ms: 0,
        is_dir: false,
    };
    engine.begin_large_file(meta, 2).unwrap();
    // clear_in_progress should not panic and should clean up
    engine.clear_in_progress();
    // After clearing, committing the path should be a no-op (unknown path)
    use bytehive_filesync::sync_engine::FinishResult;
    let result = engine
        .commit_large_file(&PathBuf::from("bigfile.bin"), [0u8; 32])
        .unwrap();
    assert!(matches!(result, FinishResult::Committed));
    fs::remove_dir_all(&dir).unwrap();
}

// ---- Deletion-ledger engine tests (public API + disk reload) ----

#[test]
fn apply_deletes_records_tombstone_with_prev_info() {
    let dir = tmp_dir("ledger_prev_info");
    let engine = make_engine(dir.clone());
    fs::write(dir.join("victim.txt"), b"data").unwrap();
    engine.scan().unwrap();
    let before = engine
        .get_manifest()
        .files
        .get(&PathBuf::from("victim.txt"))
        .cloned();
    assert!(before.is_some());
    let before = before.unwrap();

    let n = engine
        .apply_deletes(&[PathBuf::from("victim.txt")], 1_700_000_000_000, "node-peer")
        .unwrap();
    assert_eq!(n, 1);
    assert!(!dir.join("victim.txt").exists());

    // Read back through the persisted ledger (public API only).
    let tomb = DeletionLedger::load(&dir).unwrap()
        .get(&PathBuf::from("victim.txt"))
        .cloned()
        .expect("tombstone must be recorded");
    assert_eq!(tomb.deleted_at_ms, 1_700_000_000_000);
    assert_eq!(tomb.deleter_node, "node-peer");
    assert_eq!(tomb.prev_hash.as_deref(), Some(hex(&before.hash).as_str()));
    assert_eq!(tomb.prev_mtime_ms, Some(before.modified_ms));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_absent_path_still_records_tombstone() {
    let dir = tmp_dir("ledger_absent");
    let engine = make_engine(dir.clone());
    let n = engine
        .apply_deletes(&[PathBuf::from("ghost.txt")], 42, "node-peer")
        .unwrap();
    assert_eq!(n, 1);
    let tomb = DeletionLedger::load(&dir).unwrap()
        .get(&PathBuf::from("ghost.txt"))
        .cloned()
        .expect("absent path must still get a tombstone");
    assert_eq!(tomb.deleted_at_ms, 42);
    assert!(tomb.prev_hash.is_none());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_deletes_preserves_sender_timestamp_lww() {
    let dir = tmp_dir("ledger_lww");
    let engine = make_engine(dir.clone());
    engine
        .apply_deletes(&[PathBuf::from("a.txt")], 200, "n1")
        .unwrap();
    // Older sender timestamp must not clobber the newer tombstone.
    engine
        .apply_deletes(&[PathBuf::from("a.txt")], 100, "n2")
        .unwrap();
    assert_eq!(
        DeletionLedger::load(&dir).unwrap()
            .get(&PathBuf::from("a.txt"))
            .unwrap()
            .deleter_node,
        "n1"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn merge_and_export_ledger_entries_roundtrip() {
    let dir = tmp_dir("ledger_merge");
    let engine = make_engine(dir.clone());
    let dtos = vec![TombstoneDto {
        path: PathBuf::from("r.txt"),
        deleted_at_ms: 777,
        deleter_node: "node-remote".to_string(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: false,
    }];
    assert_eq!(engine.merge_ledger(dtos), 1);
    let entries = engine.ledger_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, PathBuf::from("r.txt"));
    assert_eq!(entries[0].deleted_at_ms, 777);
    assert!(engine.has_tombstone_newer_than(&PathBuf::from("r.txt"), 776));
    assert!(!engine.has_tombstone_newer_than(&PathBuf::from("r.txt"), 777));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn prune_ledger_drops_expired_only() {
    let dir = tmp_dir("ledger_prune");
    let engine = make_engine(dir.clone());
    engine.merge_ledger(vec![TombstoneDto {
        path: PathBuf::from("old.txt"),
        deleted_at_ms: 1, // ancient
        deleter_node: "n".to_string(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: false,
    }]);
    engine.record_delete(PathBuf::from("fresh.txt"), now_ms(), "n", None, None);
    assert_eq!(engine.prune_ledger(), 1);
    let loaded = DeletionLedger::load(&dir).unwrap();
    assert!(!loaded.contains(&PathBuf::from("old.txt")));
    assert!(loaded.contains(&PathBuf::from("fresh.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn clear_tombstones_removes_on_recreate_win() {
    let dir = tmp_dir("ledger_clear");
    let engine = make_engine(dir.clone());
    engine.record_delete(PathBuf::from("back.txt"), 100, "n", None, None);
    engine.clear_tombstones(&[PathBuf::from("back.txt")]);
    assert!(!DeletionLedger::load(&dir).unwrap().contains(&PathBuf::from("back.txt")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn scan_missing_root_errors_and_keeps_old_manifest() {
    let root = tmp_dir("missing_root_guard");
    fs::write(root.join("keep.txt"), b"keep").unwrap();
    let eng = make_engine(root.clone());
    let m1 = eng.scan().unwrap();
    assert!(m1.files.contains_key(Path::new("keep.txt")));
    fs::remove_dir_all(&root).unwrap();
    let err = eng.scan().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    let m2 = eng.get_manifest();
    assert!(m2.files.contains_key(Path::new("keep.txt")));
    assert_eq!(m2.files.len(), m1.files.len());
}

#[test]
fn synced_hash_persists_restarts_and_falls_back_to_manifest_cache() {
    let dir = tmp_dir("synced_persist");
    let rel = PathBuf::from("a.txt");
    fs::write(dir.join(&rel), b"abc").unwrap();
    let h: [u8; 32] = blake3::hash(b"abc").into();
    {
        let engine = make_engine(dir.clone());
        assert_eq!(engine.synced_hash(&rel), None);
        engine.note_received(&rel, h);
        assert_eq!(engine.synced_hash(&rel), Some(h));
    }
    {
        let engine = make_engine(dir.clone());
        assert_eq!(
            engine.synced_hash(&rel),
            Some(h),
            "baseline must persist across restart"
        );
        // Clearing on delete persists too.
        engine.apply_deletes(&[rel.clone()], 1_000, "peer").unwrap();
        assert_eq!(engine.synced_hash(&rel), None);
    }
    {
        let engine = make_engine(dir.clone());
        assert_eq!(
            engine.synced_hash(&rel),
            None,
            "cleared baseline must stay cleared after restart"
        );
    }

    // Missing synced-hashes.json falls back to manifest cache hashes.
    let dir2 = tmp_dir("synced_cache_fallback");
    let rel2 = PathBuf::from("b.txt");
    fs::write(dir2.join(&rel2), b"xyz").unwrap();
    let h2: [u8; 32] = blake3::hash(b"xyz").into();
    {
        let engine = make_engine(dir2.clone());
        engine.scan().unwrap();
        assert_eq!(engine.synced_hash(&rel2), None);
    }
    let _ = fs::remove_file(dir2.join(".bh_filesync").join("synced-hashes.json"));
    let engine = make_engine(dir2.clone());
    assert_eq!(engine.synced_hash(&rel2), Some(h2));
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&dir2).unwrap();
}

#[test]
fn synced_hash_updates_on_bundle_large_file_and_clears_on_rename() {
    let dir = tmp_dir("synced_updates");
    let engine = make_engine(dir.clone());
    let rel = PathBuf::from("f.bin");
    let h1: [u8; 32] = blake3::hash(b"one").into();
    engine
        .apply_bundle(&file_bundle("f.bin", b"one"))
        .unwrap();
    assert_eq!(engine.synced_hash(&rel), Some(h1));

    let h2: [u8; 32] = blake3::hash(b"two").into();
    let meta = FileMetadata {
        change_sequence: 0,
        rel_path: rel.clone(),
        size: 3,
        hash: h2,
        modified_ms: 2_000,
        is_dir: false,
    };
    engine.begin_large_file(meta, 1).unwrap();
    engine.receive_large_file_chunk(&rel, 0, b"two").unwrap();
    engine.finish_large_file(&rel, h2).unwrap();
    assert_eq!(engine.synced_hash(&rel), Some(h2));

    engine
        .apply_rename(&rel, &PathBuf::from("g.bin"))
        .unwrap();
    assert_eq!(engine.synced_hash(&rel), None);
    assert_eq!(engine.synced_hash(&PathBuf::from("g.bin")), None);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn large_file_geometry_validation_rejects_untrusted_input() {
    use bytehive_filesync::sync_engine::MAX_LARGE_FILE_BYTES;
    let dir = tmp_dir("lf_validation");
    let engine = make_engine(dir.clone());
    let rel = PathBuf::from("big.bin");
    let mk = |size: u64| FileMetadata {
        change_sequence: 0,
        rel_path: rel.clone(),
        size,
        hash: [0u8; 32],
        modified_ms: 0,
        is_dir: false,
    };

    // u32::MAX chunks with a 1-byte file: rejected immediately, no huge
    // HashSet allocation / no staging file.
    let err = engine.begin_large_file(mk(1), u32::MAX).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!dir.join(".bh_filesync").join("transfers").exists());

    // Chunk count mismatch.
    let err = engine
        .begin_large_file(mk(FILE_CHUNK_SIZE as u64 + 1), 1)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // Oversized declared file.
    let too_big = MAX_LARGE_FILE_BYTES + 1;
    let chunks = (too_big.div_ceil(FILE_CHUNK_SIZE as u64)) as u32;
    let err = engine.begin_large_file(mk(too_big), chunks).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // Valid 1-byte/1-chunk transfer: out-of-range index, oversized chunk and
    // writes beyond declared size are rejected; valid flow still works.
    engine
        .begin_large_file(mk(1), 1)
        .unwrap();
    let err = match engine.receive_large_file_chunk(&rel, 1, b"x") {
        Err(e) => e,
        Ok(_) => panic!("out-of-range chunk index must be rejected"),
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let err = match engine.receive_large_file_chunk(&rel, 0, b"xy") {
        Err(e) => e,
        Ok(_) => panic!("chunk beyond declared size must be rejected"),
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    engine.receive_large_file_chunk(&rel, 0, b"z").unwrap();
    let hash: [u8; 32] = blake3::hash(b"z").into();
    engine.finish_large_file(&rel, hash).unwrap();
    assert_eq!(fs::read(dir.join(&rel)).unwrap(), b"z");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn concurrent_synced_hash_persists_keep_all_baselines() {
    let dir = tmp_dir("synced_persist_stress");
    let engine = Arc::new(make_engine(dir.clone()));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for t in 0..8usize {
        let engine = Arc::clone(&engine);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in 0..10usize {
                let path = PathBuf::from(format!("p-{t}-{i}.bin"));
                let mut hash = [0u8; 32];
                hash[0] = t as u8;
                hash[1] = i as u8;
                engine.note_synced_batch(vec![(path, hash)]);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let reloaded = make_engine(dir.clone());
    for t in 0..8usize {
        for i in 0..10usize {
            let path = PathBuf::from(format!("p-{t}-{i}.bin"));
            let mut hash = [0u8; 32];
            hash[0] = t as u8;
            hash[1] = i as u8;
            assert_eq!(
                reloaded.synced_hash(&path),
                Some(hash),
                "baseline for {path:?} must survive concurrent persists"
            );
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}
