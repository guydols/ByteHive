use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};
use std::path::Path;
use std::sync::Arc;

fn chunk_request_allowed(engine: &SyncEngine, path: &PathBuf) -> bool {
    chunk_request_open(engine, path).is_some()
}

fn engine_with_root(root: std::path::PathBuf) -> SyncEngine {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    SyncEngine::new(root, "n".into(), ex)
}

#[test]
fn chunk_request_rejects_traversal_absolute_and_unlisted() {
    let base = std::env::temp_dir().join(format!("bh_chunk_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(base.join("outside.txt"), b"secret").unwrap();
    std::fs::write(root.join("ok.txt"), b"ok").unwrap();
    let eng = engine_with_root(root.clone());
    eng.scan().unwrap();

    assert!(chunk_request_allowed(&eng, &PathBuf::from("ok.txt")));
    assert!(!chunk_request_allowed(
        &eng,
        &PathBuf::from("../outside.txt")
    ));
    assert!(!chunk_request_allowed(
        &eng,
        &PathBuf::from("../../etc/passwd")
    ));
    assert!(!chunk_request_allowed(&eng, &base.join("outside.txt")));
    assert!(!chunk_request_allowed(&eng, &PathBuf::from("unlisted.txt")));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(base.join("outside.txt"), root.join("link.txt")).unwrap();
        // Even if a symlink were somehow listed, the file-type check rejects it.
        let mut m = eng.get_manifest();
        m.files.insert(
            PathBuf::from("link.txt"),
            crate::protocol::FileMetadata {
                rel_path: PathBuf::from("link.txt"),
                size: 6,
                modified_ms: 0,
                hash: [0u8; 32],
                is_dir: false,
                change_sequence: 0,
            },
        );
        assert!(!chunk_request_allowed(&eng, &PathBuf::from("link.txt")));
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn compute_deletes_to_push_ignores_held_tombstones() {
    use crate::ledger::{TombstoneOrigin};
    use crate::protocol::{FileMetadata, Manifest};
    use std::collections::HashMap;

    let mut remote = Manifest {
        files: HashMap::new(),
        node_id: "client".into(),
    };
    remote.files.insert(
        PathBuf::from("f.txt"),
        FileMetadata {
            rel_path: PathBuf::from("f.txt"),
            size: 3,
            hash: [1u8; 32],
            modified_ms: 100,
            change_sequence: 0,
            is_dir: false,
        },
    );
    let local = Manifest {
        files: HashMap::new(),
        node_id: "server".into(),
    };
    let mut ledger = DeletionLedger::new();
    ledger.record_with_origin(
        PathBuf::from("f.txt"),
        500,
        "server".into(),
        None,
        None,
        TombstoneOrigin::Held,
    );
    assert!(
        compute_deletes_to_push(&local, &remote, &ledger).is_empty(),
        "held tombstone must not be pushed to peers"
    );
    // Still visible for admin/hold inspection.
    assert!(ledger.get_including_held(Path::new("f.txt")).is_some());

    // After Confirm releases Held -> Other, the delete propagates.
    ledger.set_origin(&[PathBuf::from("f.txt")], TombstoneOrigin::Other);
    let pushed = compute_deletes_to_push(&local, &remote, &ledger);
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0].0, PathBuf::from("f.txt"));
}
