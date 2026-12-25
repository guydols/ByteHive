use super::*;

#[test]
fn range_absent_or_malformed_is_full() {
    assert_eq!(parse_range_header("", 10), RangeResult::Full);
    assert_eq!(parse_range_header("items=0-1", 10), RangeResult::Full);
    assert_eq!(parse_range_header("bytes=", 10), RangeResult::Full);
    assert_eq!(parse_range_header("bytes=abc-def", 10), RangeResult::Full);
    assert_eq!(parse_range_header("bytes=0-1,2-3", 10), RangeResult::Full);
    assert_eq!(parse_range_header("bytes=5-2", 10), RangeResult::Full);
    assert_eq!(parse_range_header("bytes=-", 10), RangeResult::Full);
}

#[test]
fn range_single_forms() {
    assert_eq!(
        parse_range_header("bytes=0-0", 10),
        RangeResult::Partial { start: 0, length: 1 }
    );
    assert_eq!(
        parse_range_header("bytes=2-5", 10),
        RangeResult::Partial { start: 2, length: 4 }
    );
    assert_eq!(
        parse_range_header("bytes=4-99", 10),
        RangeResult::Partial { start: 4, length: 6 }
    );
    assert_eq!(
        parse_range_header("bytes=10-", 10),
        RangeResult::Unsatisfiable
    );
    assert_eq!(
        parse_range_header("bytes=7-", 10),
        RangeResult::Partial { start: 7, length: 3 }
    );
    assert_eq!(
        parse_range_header("bytes=0-", 0),
        RangeResult::Unsatisfiable
    );
}

#[test]
fn range_suffix_and_unsatisfiable() {
    assert_eq!(
        parse_range_header("bytes=-3", 10),
        RangeResult::Partial { start: 7, length: 3 }
    );
    assert_eq!(
        parse_range_header("bytes=-99", 10),
        RangeResult::Partial { start: 0, length: 10 }
    );
    assert_eq!(
        parse_range_header("bytes=-0", 10),
        RangeResult::Unsatisfiable
    );
    assert_eq!(
        parse_range_header("bytes=-5", 0),
        RangeResult::Unsatisfiable
    );
    assert_eq!(
        parse_range_header("bytes=11-12", 10),
        RangeResult::Unsatisfiable
    );
}

#[test]
fn active_mime_detection_ignores_parameters_and_case() {
    assert!(mime_is_active("text/html; charset=utf-8"));
    assert!(mime_is_active("image/svg+xml"));
    assert!(mime_is_active("APPLICATION/XML; charset=utf-8"));
    assert!(!mime_is_active("image/png"));
    assert!(!mime_is_active("text/plain; charset=utf-8"));
    assert!(!mime_is_active("application/pdf"));
}

#[test]
fn user_content_headers_set_nosniff_and_sandbox() {
    let h = user_content_headers();
    assert_eq!(h.get("x-content-type-options").map(String::as_str), Some("nosniff"));
    assert_eq!(
        h.get("content-security-policy").map(String::as_str),
        Some("sandbox")
    );
}
