use super::*;
use proptest::prelude::*;

const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

fn safe_char() -> impl Strategy<Value = char> {
    (0usize..SAFE_CHARS.len()).prop_map(|i| SAFE_CHARS[i] as char)
}

fn component() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_char(), 1..=8).prop_map(|cs| cs.into_iter().collect())
}

fn components() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(component(), 1..=6)
}

fn dot_component(dot: &'static str) -> impl Strategy<Value = String> {
    (
        prop::collection::vec(component(), 0..=2),
        prop::collection::vec(component(), 0..=2),
    )
        .prop_map(move |(mut before, after)| {
            before.push(dot.to_string());
            before.extend(after);
            before.join("/")
        })
}

fn invalid_raw() -> impl Strategy<Value = String> {
    let leading = prop::collection::vec(component(), 1..=4)
        .prop_map(|p| format!("/{}", p.join("/")));
    let trailing = prop::collection::vec(component(), 1..=4)
        .prop_map(|p| format!("{}/", p.join("/")));
    let doubled = (
        prop::collection::vec(component(), 1..=3),
        prop::collection::vec(component(), 1..=3),
    )
        .prop_map(|(a, b)| format!("{}//{}", a.join("/"), b.join("/")));
    let nul = (component(), component()).prop_map(|(a, b)| format!("{a}\0{b}"));
    prop_oneof![
        Just(String::new()),
        leading,
        trailing,
        doubled,
        dot_component("."),
        dot_component(".."),
        nul,
    ]
}

proptest! {
    #[test]
    fn parse_accepts_joined_valid_components(parts in components()) {
        let joined = parts.join("/");
        let parsed = RelPath::parse(&joined);
        prop_assert!(parsed.is_ok(), "expected {:?} to parse: {:?}", joined, parsed.as_ref().err());
        let parsed = parsed.unwrap();
        prop_assert_eq!(parsed.to_string_lossy(), joined.clone());
        prop_assert_eq!(format!("{parsed}"), joined.clone());
        prop_assert_eq!(parsed.as_path().to_string_lossy(), joined);
    }

    #[test]
    fn push_matches_parsing_joined_path(base in components(), extra in component()) {
        let base_joined = base.join("/");
        let parsed_base = RelPath::parse(&base_joined);
        prop_assert!(parsed_base.is_ok(), "expected {:?} to parse: {:?}", base_joined, parsed_base.as_ref().err());
        let mut pushed = parsed_base.unwrap();

        let push_res = pushed.push(&extra);
        prop_assert!(push_res.is_ok(), "push({:?}) failed: {:?}", extra, push_res.as_ref().err());
        push_res.unwrap();

        let full_joined = format!("{base_joined}/{extra}");
        let parsed_full = RelPath::parse(&full_joined);
        prop_assert!(parsed_full.is_ok(), "expected {:?} to parse: {:?}", full_joined, parsed_full.as_ref().err());
        let parsed_full = parsed_full.unwrap();

        prop_assert_eq!(pushed.to_string_lossy(), full_joined);
        prop_assert_eq!(pushed, parsed_full);
    }

    #[test]
    fn parse_rejects_invalid_raw_paths(raw in invalid_raw()) {
        prop_assert!(
            RelPath::parse(&raw).is_err(),
            "expected rejection for invalid raw path {:?}",
            raw
        );
    }
}
