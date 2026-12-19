use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};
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
