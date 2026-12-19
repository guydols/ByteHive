use super::*;

#[test]
fn defaults_are_sane() {
    let c = NotesConfig::default();
    assert!(c.target_share().is_none());
    assert_eq!(c.folder, "Notes");
    assert_eq!(c.max_bytes(), DEFAULT_MAX_NOTE_BYTES);
    assert_eq!(c.folder_rel().unwrap().unwrap().to_string_lossy(), "Notes");
}

#[test]
fn normalize_folder_rules() {
    assert_eq!(normalize_folder("").unwrap(), None);
    assert_eq!(normalize_folder("   ").unwrap(), None);
    assert!(normalize_folder(" / ").is_err());
    assert_eq!(
        normalize_folder("Notes/")
            .unwrap()
            .unwrap()
            .to_string_lossy(),
        "Notes"
    );
    assert_eq!(
        normalize_folder("a/./b//c")
            .unwrap()
            .unwrap()
            .to_string_lossy(),
        "a/b/c"
    );
    assert!(normalize_folder("/abs").is_err());
    assert!(normalize_folder("../up").is_err());
    assert!(normalize_folder("a/../b").is_err());
    assert!(normalize_folder(".bh_filesync").is_err());
    assert!(normalize_folder("a/.bh_filesync/b").is_err());
    assert!(normalize_folder("a\0b").is_err());
    assert!(normalize_folder("a\nb").is_err());
}
