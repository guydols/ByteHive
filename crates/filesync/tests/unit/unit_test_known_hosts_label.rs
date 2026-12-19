use super::*;

#[test]
fn validate_trims_surrounding_whitespace() {
    assert_eq!(validate_label("  Alice laptop \t").unwrap(), "Alice laptop");
}

#[test]
fn validate_empty_clears_label() {
    assert_eq!(validate_label("").unwrap(), "");
}

#[test]
fn validate_whitespace_only_clears_label() {
    assert_eq!(validate_label("   ").unwrap(), "");
}

#[test]
fn validate_accepts_exactly_max_length() {
    let s = "a".repeat(MAX_LABEL_CHARS);
    assert_eq!(validate_label(&s).unwrap(), s);
}

#[test]
fn validate_rejects_one_over_max_length() {
    let s = "a".repeat(MAX_LABEL_CHARS + 1);
    assert!(validate_label(&s).is_err());
}

#[test]
fn validate_counts_characters_not_bytes() {
    // 64 two-byte chars: 128 bytes, but within the 64-character limit.
    let s = "é".repeat(MAX_LABEL_CHARS);
    assert_eq!(validate_label(&s).unwrap(), s);
    let too_long = "é".repeat(MAX_LABEL_CHARS + 1);
    assert!(validate_label(&too_long).is_err());
}

#[test]
fn validate_length_is_checked_after_trim() {
    let padded = format!("  {}  ", "a".repeat(MAX_LABEL_CHARS));
    assert_eq!(
        validate_label(&padded).unwrap(),
        "a".repeat(MAX_LABEL_CHARS)
    );
}

#[test]
fn validate_rejects_embedded_newline() {
    assert!(validate_label("Alice\nFAKE LOG LINE").is_err());
}

#[test]
fn validate_rejects_embedded_tab_and_nul() {
    assert!(validate_label("a\tb").is_err());
    assert!(validate_label("a\0b").is_err());
}

#[test]
fn validate_rejects_del_and_c1_controls() {
    assert!(validate_label("a\u{7f}b").is_err());
    assert!(validate_label("a\u{9b}b").is_err());
}

#[test]
fn validate_rejects_line_separators_and_bidi_overrides() {
    assert!(validate_label("a\u{2028}b").is_err());
    assert!(validate_label("a\u{2029}b").is_err());
    assert!(validate_label("evil\u{202E}txt.exe").is_err());
    assert!(validate_label("a\u{2066}b").is_err());
}

#[test]
fn validate_accepts_ordinary_unicode_and_punctuation() {
    assert_eq!(
        validate_label("Søren's “MacBook” #2").unwrap(),
        "Søren's “MacBook” #2"
    );
}

#[test]
fn client_ref_without_label_is_node_id() {
    assert_eq!(client_ref("gui-18dd", ""), "gui-18dd");
}

#[test]
fn client_ref_with_label_shows_both() {
    assert_eq!(
        client_ref("gui-18dd", "Alice laptop"),
        "\"Alice laptop\" (gui-18dd)"
    );
}
