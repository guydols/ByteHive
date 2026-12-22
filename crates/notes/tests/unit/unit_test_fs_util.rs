use super::*;

#[test]
fn note_file_names_and_parse() {
    assert!(is_note_file_name("a.md"));
    assert!(is_note_file_name("a\\b.md")); // backslash is a normal char
    assert!(!is_note_file_name(".md"));
    assert!(!is_note_file_name("a.txt"));
    assert!(!is_note_file_name("a.md.tmp"));
    assert!(!is_note_file_name(".~lock.a.md"));
    assert!(!is_excluded_entry_name("normal.md"));
    assert!(is_excluded_entry_name("x.md.tmp"));
    assert!(is_excluded_entry_name(".~lock.x.md"));

    assert_eq!(
        parse_note_rel("a/b.md").unwrap().to_string_lossy(),
        "a/b.md"
    );
    assert!(parse_note_rel("a.txt").is_err());
    assert!(parse_note_rel("../a.md").is_err());
    assert!(parse_note_rel("/a.md").is_err());
    assert!(parse_note_rel("a//b.md").is_err());
    assert!(parse_note_rel(".bh_filesync/a.md").is_err());
    assert!(parse_note_rel("a/.bh_filesync/b.md").is_err());
    assert!(parse_note_rel(".~lock.a.md").is_err());
    assert!(parse_note_rel("").is_err());
}

#[test]
fn note_rel_from_name_validates_and_normalizes() {
    let none: Option<&RelPath> = None;
    assert_eq!(
        note_rel_from_name(none, "My Note").unwrap().to_string_lossy(),
        "My Note.md"
    );
    assert_eq!(
        note_rel_from_name(none, "  My Note  ").unwrap().to_string_lossy(),
        "My Note.md"
    );
    // Single optional .md suffix is stripped case-insensitively and not doubled.
    assert_eq!(
        note_rel_from_name(none, "Ideas.md").unwrap().to_string_lossy(),
        "Ideas.md"
    );
    assert_eq!(
        note_rel_from_name(none, "Ideas.MD").unwrap().to_string_lossy(),
        "Ideas.md"
    );
    assert_eq!(
        note_rel_from_name(none, "a.md.md").unwrap().to_string_lossy(),
        "a.md.md"
    );
    assert_eq!(
        note_rel_from_name(none, "unicode ✓ note").unwrap().to_string_lossy(),
        "unicode ✓ note.md"
    );
    let sub = RelPath::parse("sub/deep").unwrap();
    assert_eq!(
        note_rel_from_name(Some(&sub), "  Renamed.md ").unwrap().to_string_lossy(),
        "sub/deep/Renamed.md"
    );

    for bad in [
        "",
        "   ",
        ".",
        "..",
        ".md",
        ".MD",
        "  .md  ",
        "a/b",
        "a/b/c.md",
        "a\0b",
        "a\nb",
        "a\u{0007}b",
        ".~lock.x",
    ] {
        assert!(
            note_rel_from_name(none, bad).is_err(),
            "expected reject for {bad:?}"
        );
    }
    let too_long = "a".repeat(253); // 253 + 3 = 256 bytes
    assert!(note_rel_from_name(none, &too_long).is_err());
    let max_len = "a".repeat(252); // 252 + 3 = 255 bytes
    assert_eq!(
        note_rel_from_name(none, &max_len).unwrap().to_string_lossy().len(),
        255
    );
}

#[test]
fn dir_prefix_validation() {
    assert!(parse_dir_rel("").unwrap().is_none());
    assert!(parse_dir_rel("  ").unwrap().is_none());
    assert_eq!(
        parse_dir_rel("sub/").unwrap().unwrap().to_string_lossy(),
        "sub"
    );
    assert_eq!(
        parse_dir_rel("a/./b//").unwrap().unwrap().to_string_lossy(),
        "a/b"
    );
    assert_eq!(
        parse_dir_rel("sub").unwrap().unwrap().to_string_lossy(),
        "sub"
    );
    assert!(parse_dir_rel("/abs").is_err());
    assert!(parse_dir_rel("../x").is_err());
    assert!(parse_dir_rel("a/../b").is_err());
    assert!(parse_dir_rel(".bh_filesync").is_err());
    assert!(parse_dir_rel("a/.bh_filesync").is_err());
    assert!(parse_dir_rel(".~lock.x").is_err());
}

#[test]
fn hash_matches_blake3() {
    let content = b"# hello\n";
    let expected = blake3::hash(content).to_hex().to_string();
    assert_eq!(hash_content(content), expected);
    assert_eq!(expected.len(), HASH_HEX_LEN);
}
