use bytehive_core::safefs::{
    read_marker, write_marker, MarkerState, RelPath, SafeRoot, ShareMarker,
};
use std::os::unix::fs::symlink;

#[test]
fn marker_roundtrip_and_states() {
    let d = tempfile::tempdir().unwrap();
    assert!(read_marker(d.path()).unwrap().is_none());
    let binding = ShareMarker {
        share_id: "share-123".into(),
        state: MarkerState::Binding,
    };
    write_marker(d.path(), &binding).unwrap();
    assert_eq!(read_marker(d.path()).unwrap(), Some(binding));
    let bound = ShareMarker {
        share_id: "share-123".into(),
        state: MarkerState::Bound,
    };
    write_marker(d.path(), &bound).unwrap();
    assert_eq!(read_marker(d.path()).unwrap(), Some(bound));
    // Marker lives at the documented path and is valid JSON with lowercase state.
    let raw = std::fs::read_to_string(d.path().join(".bh_filesync/share-id")).unwrap();
    assert!(raw.contains("\"state\": \"bound\""), "raw: {raw}");
}

#[test]
fn marker_rejects_symlinked_dir_and_file() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let marker = ShareMarker {
        share_id: "x".into(),
        state: MarkerState::Bound,
    };
    std::fs::write(
        outside.path().join("share-id"),
        serde_json::to_vec(&marker).unwrap(),
    )
    .unwrap();
    symlink(outside.path(), root.path().join(".bh_filesync")).unwrap();
    assert!(read_marker(root.path()).is_err());
    assert!(write_marker(root.path(), &marker).is_err());
    // Outside marker untouched.
    assert_eq!(read_marker(outside.path()).unwrap(), None);

    let root2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root2.path().join(".bh_filesync")).unwrap();
    symlink(
        outside.path().join("share-id"),
        root2.path().join(".bh_filesync/share-id"),
    )
    .unwrap();
    assert!(read_marker(root2.path()).is_err());
    assert!(write_marker(root2.path(), &marker).is_err());
}

#[test]
fn symlink_in_ancestor_rejected_by_metadata() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("x.txt"), b"x").unwrap();
    symlink(outside.path(), d.path().join("link")).unwrap();
    let root = SafeRoot::open(d.path()).unwrap();
    let rp = RelPath::parse("link/x.txt").unwrap();
    assert!(root.metadata(&rp).is_err());
    assert!(root.read(&rp).is_err());
    // Missing parent is a clean None, not an error (mkdir/upload targets).
    let missing = RelPath::parse("nope/deep/file.txt").unwrap();
    assert_eq!(root.kind(&missing).unwrap(), None);
}
