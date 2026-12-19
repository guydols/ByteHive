use super::*;
use crate::fs_util::parse_note_rel;
use proptest::prelude::*;

const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

fn safe_char() -> impl Strategy<Value = char> {
    (0usize..SAFE_CHARS.len()).prop_map(|i| SAFE_CHARS[i] as char)
}

fn safe_word() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_char(), 1..=8).prop_map(|cs| cs.into_iter().collect())
}

/// A segment that may be empty or "." to exercise normalization, plus a safe
/// non-empty word. The safe word alphabet excludes '/', '\\', '.', control
/// characters and NUL, so only the explicit "." variant can be a dot segment
/// and `..` / `.bh_filesync` can never be generated.
fn folder_segment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just(".".to_string()),
        safe_word(),
    ]
}

fn folder_raw() -> impl Strategy<Value = String> {
    prop::collection::vec(folder_segment(), 0..=5).prop_map(|parts| parts.join("/"))
}

fn nonempty_segment() -> impl Strategy<Value = String> {
    prop_oneof![Just(".".to_string()), safe_word()]
}

fn dotdot_raw() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(nonempty_segment(), 0..=2),
        prop::collection::vec(folder_segment(), 0..=2),
    )
        .prop_map(|(mut before, after)| {
            before.push("..".to_string());
            before.extend(after);
            before.join("/")
        })
}

fn control_char() -> impl Strategy<Value = char> {
    prop_oneof![
        Just('\0'),
        Just('\n'),
        Just('\r'),
        Just('\t'),
        (0u8..=0x1f).prop_map(|b| b as char),
        Just('\u{7f}'),
    ]
}

fn note_name() -> impl Strategy<Value = String> {
    safe_word().prop_map(|stem| format!("{stem}.md"))
}

fn note_rel_path() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(safe_word(), 0..=4),
        note_name(),
    )
        .prop_map(|(mut dirs, name)| {
            dirs.push(name);
            dirs.join("/")
        })
}

proptest! {
    #[test]
    fn normalize_folder_is_idempotent_and_safe(raw in folder_raw()) {
        if let Ok(Some(rp)) = normalize_folder(&raw) {
            let normalized = rp.to_string_lossy();

            prop_assert!(!normalized.starts_with('/'));
            prop_assert!(!normalized.contains('\0'));
            for part in normalized.split('/') {
                prop_assert!(!part.is_empty(), "empty component in {:?}", normalized);
                prop_assert_ne!(part, "..", "parent component in {:?}", normalized);
                prop_assert_ne!(part, ".bh_filesync", "reserved component in {:?}", normalized);
            }

            let again = normalize_folder(&normalized);
            prop_assert!(again.is_ok(), "re-normalizing {:?} failed: {:?}", normalized, again.as_ref().err());
            prop_assert_eq!(again.unwrap(), Some(rp));
        }
    }

    #[test]
    fn normalize_folder_rejects_unsafe_paths(raw in prop_oneof![
        prop::collection::vec(folder_segment(), 0..=3).prop_map(|p| format!("/{}", p.join("/"))),
        dotdot_raw(),
        (
            safe_word(),
            control_char(),
            safe_word(),
        ).prop_map(|(before, c, after)| format!("{before}{c}{after}")),
    ]) {
        prop_assert!(
            normalize_folder(&raw).is_err(),
            "expected rejection for unsafe raw path {:?}",
            raw
        );
    }

    #[test]
    fn parse_note_rel_accepts_generated_markdown(raw in note_rel_path()) {
        let parsed = parse_note_rel(&raw);
        prop_assert!(parsed.is_ok(), "expected {:?} to parse: {:?}", raw, parsed.as_ref().err());
        let parsed = parsed.unwrap();
        prop_assert_eq!(parsed.to_string_lossy(), raw);
    }

    #[test]
    fn parse_note_rel_rejects_non_markdown(raw in any::<String>()) {
        prop_assume!(!raw.ends_with(".md"));
        prop_assert!(
            parse_note_rel(&raw).is_err(),
            "expected non-markdown path {:?} to be rejected",
            raw
        );
    }
}
