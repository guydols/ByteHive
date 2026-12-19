//! Proptest properties for `FileSyncConfig`, `ClientShareConfig` TOML
//! parsing/round-trips/defaults/malformed rejection, and the pure validation
//! branches of `validate_client_shares`.

use super::*;
use proptest::prelude::*;
use serde::Serialize;
use std::path::PathBuf;

const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

fn safe_char() -> impl Strategy<Value = char> {
    (0usize..SAFE_CHARS.len()).prop_map(|i| SAFE_CHARS[i] as char)
}

fn safe_word() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_char(), 1..=8).prop_map(|cs| cs.into_iter().collect())
}

fn maybe_word() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_char(), 0..=8).prop_map(|cs| cs.into_iter().collect())
}

fn small_u64() -> impl Strategy<Value = u64> {
    0u64..=10_000
}

fn abs_path_string() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_word(), 1..=3)
        .prop_map(|parts| format!("/{}", parts.join("/")))
}

fn client_share_strategy() -> impl Strategy<Value = ClientShareConfig> {
    (
        safe_word(),
        safe_word(),
        abs_path_string().prop_map(PathBuf::from),
        maybe_word(),
        any::<bool>(),
    )
        .prop_map(|(name, server_addr, local, share_id, adopt)| ClientShareConfig {
            name,
            server_addr,
            local,
            share_id,
            adopt,
        })
}

fn filesync_config_strategy() -> impl Strategy<Value = FileSyncConfig> {
    (
        safe_word(),
        prop::option::of(safe_word()),
        prop::collection::vec(client_share_strategy(), 0..=3),
        prop::collection::vec(safe_word(), 0..=3),
        prop::collection::vec(safe_word(), 0..=3),
        prop::option::of(small_u64()),
        prop::option::of(small_u64()),
    )
        .prop_map(
            |(
                mode,
                bind_addr,
                shares,
                exclude_patterns,
                exclude_regex,
                trash_expiry_days,
                full_scan_interval_secs,
            )| FileSyncConfig {
                mode,
                bind_addr,
                shares,
                exclude_patterns,
                exclude_regex,
                trash_expiry_days,
                full_scan_interval_secs,
            },
        )
}

#[derive(Serialize)]
struct FileSyncConfigMirror<'a> {
    mode: &'a str,
    bind_addr: &'a Option<String>,
    shares: &'a Vec<ClientShareConfig>,
    exclude_patterns: &'a Vec<String>,
    exclude_regex: &'a Vec<String>,
    trash_expiry_days: &'a Option<u64>,
    full_scan_interval_secs: &'a Option<u64>,
}

#[derive(Serialize)]
struct MinimalShare<'a> {
    name: &'a str,
    server_addr: &'a str,
    local: &'a PathBuf,
}

fn assert_filesync_config_eq(expected: &FileSyncConfig, actual: &FileSyncConfig) {
    assert_eq!(expected.mode, actual.mode);
    assert_eq!(expected.bind_addr, actual.bind_addr);
    assert_eq!(expected.shares, actual.shares);
    assert_eq!(expected.exclude_patterns, actual.exclude_patterns);
    assert_eq!(expected.exclude_regex, actual.exclude_regex);
    assert_eq!(expected.trash_expiry_days, actual.trash_expiry_days);
    assert_eq!(
        expected.full_scan_interval_secs,
        actual.full_scan_interval_secs
    );
}

fn malformed_filesync_config() -> impl Strategy<Value = String> {
    prop_oneof![
        safe_word().prop_map(|w| format!("bind_addr = \"{w}\"\n")),
        safe_word().prop_map(|w| format!("mode = 42\nbind_addr = \"{w}\"\n")),
        safe_word().prop_map(|w| format!("mode = \"{w}\"\nbind_addr = 42\n")),
        safe_word().prop_map(|w| format!("mode = \"{w}\"\nshares = \"{w}\"\n")),
        safe_word().prop_map(|w| format!("mode = \"{w}\"\nexclude_patterns = \"{w}\"\n")),
        safe_word().prop_map(|w| format!("mode = \"{w}\"\ntrash_expiry_days = -1\n")),
        safe_word().prop_map(|w| format!("mode = \"{w}\n")),
        safe_word().prop_map(|w| format!(
            "mode = \"{w}\"\n[[shares]]\nname = \"{w}\"\nserver_addr = \"{w}\"\n"
        )),
    ]
}

fn malformed_client_share_config() -> impl Strategy<Value = String> {
    prop_oneof![
        safe_word().prop_map(|w| format!("server_addr = \"{w}\"\nlocal = \"/data/{w}\"\n")),
        safe_word().prop_map(|w| format!("name = \"{w}\"\nlocal = \"/data/{w}\"\n")),
        safe_word().prop_map(|w| format!("name = \"{w}\"\nserver_addr = \"{w}\"\n")),
        safe_word().prop_map(|w| format!(
            "name = \"{w}\"\nserver_addr = \"{w}\"\nlocal = \"/data/{w}\"\nadopt = \"{w}\"\n"
        )),
        safe_word().prop_map(|w| format!(
            "name = \"{w}\"\nserver_addr = \"{w}\"\nlocal = \"/data/{w}\"\nshare_id = 5\n"
        )),
        safe_word().prop_map(|w| format!(
            "name = \"{w}\nserver_addr = \"{w}\"\nlocal = \"/data/{w}\"\n"
        )),
    ]
}

fn invalid_share_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just(" \t ".to_string()),
        (safe_word(), safe_word()).prop_map(|(a, b)| format!("{a}/{b}")),
        (safe_word(), safe_word()).prop_map(|(a, b)| format!("{a}\\{b}")),
        (safe_word(), safe_word()).prop_map(|(a, b)| format!("{a}..{b}")),
        safe_word().prop_map(|w| format!(".{w}")),
        (safe_word(), safe_word()).prop_map(|(a, b)| format!("{a}\n{b}")),
        (safe_word(), safe_word()).prop_map(|(a, b)| format!("{a}\u{202E}{b}")),
        safe_word().prop_map(|w| w.repeat(65)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn filesync_config_toml_roundtrip(cfg in filesync_config_strategy()) {
        let mirror = FileSyncConfigMirror {
            mode: &cfg.mode,
            bind_addr: &cfg.bind_addr,
            shares: &cfg.shares,
            exclude_patterns: &cfg.exclude_patterns,
            exclude_regex: &cfg.exclude_regex,
            trash_expiry_days: &cfg.trash_expiry_days,
            full_scan_interval_secs: &cfg.full_scan_interval_secs,
        };
        let encoded = toml::to_string_pretty(&mirror).expect("encode FileSyncConfig");
        let decoded: FileSyncConfig =
            toml::from_str(&encoded).expect("decode FileSyncConfig");
        assert_filesync_config_eq(&cfg, &decoded);
    }

    #[test]
    fn filesync_config_missing_optional_fields_use_defaults(mode in safe_word()) {
        let raw = format!("mode = \"{mode}\"\n");
        let cfg: FileSyncConfig = toml::from_str(&raw).expect("minimal FileSyncConfig");
        prop_assert_eq!(&cfg.mode, &mode);
        prop_assert!(cfg.bind_addr.is_none());
        prop_assert!(cfg.shares.is_empty());
        prop_assert!(cfg.exclude_patterns.is_empty());
        prop_assert!(cfg.exclude_regex.is_empty());
        prop_assert!(cfg.trash_expiry_days.is_none());
        prop_assert!(cfg.full_scan_interval_secs.is_none());
    }

    #[test]
    fn malformed_filesync_config_is_rejected(raw in malformed_filesync_config()) {
        let parsed = toml::from_str::<FileSyncConfig>(&raw);
        prop_assert!(parsed.is_err(), "expected malformed config {:?} to fail", raw);
    }

    #[test]
    fn client_share_config_toml_roundtrip(share in client_share_strategy()) {
        let encoded = toml::to_string_pretty(&share).expect("encode ClientShareConfig");
        let decoded: ClientShareConfig =
            toml::from_str(&encoded).expect("decode ClientShareConfig");
        prop_assert_eq!(decoded, share);
    }

    #[test]
    fn client_share_config_missing_optional_fields_use_defaults(
        name in safe_word(),
        server_addr in safe_word(),
        local in abs_path_string().prop_map(PathBuf::from),
    ) {
        let encoded = toml::to_string_pretty(&MinimalShare {
            name: &name,
            server_addr: &server_addr,
            local: &local,
        })
        .expect("encode minimal share");
        let decoded: ClientShareConfig =
            toml::from_str(&encoded).expect("decode minimal share");
        prop_assert_eq!(&decoded.name, &name);
        prop_assert_eq!(&decoded.server_addr, &server_addr);
        prop_assert_eq!(&decoded.local, &local);
        prop_assert!(decoded.share_id.is_empty());
        prop_assert!(!decoded.adopt);
    }

    #[test]
    fn malformed_client_share_config_is_rejected(raw in malformed_client_share_config()) {
        let parsed = toml::from_str::<ClientShareConfig>(&raw);
        prop_assert!(parsed.is_err(), "expected malformed share {:?} to fail", raw);
    }

    #[test]
    fn legacy_and_unknown_filesync_fields_are_ignored(
        mode in safe_word(),
        bind in safe_word(),
        share_name in safe_word(),
        key in safe_word(),
        extra in safe_word(),
    ) {
        let raw = format!(
            "mode = \"{mode}\"\n\
             bind_addr = \"{bind}\"\n\
             root = \"/legacy/should/be/ignored\"\n\
             server_addr = \"legacy:1\"\n\
             auth_token = \"{extra}\"\n\
             unknown_{key} = true\n\
             exclude_patterns = [\"*.log\"]\n\
             \n\
             [[shares]]\n\
             name = \"{share_name}\"\n\
             server_addr = \"legacy:2\"\n\
             local = \"/data/{share_name}\"\n\
             root = \"/legacy/share\"\n\
             unknown_{key} = true\n"
        );
        let cfg: FileSyncConfig = toml::from_str(&raw).expect("legacy fields ignored");
        prop_assert_eq!(&cfg.mode, &mode);
        prop_assert_eq!(cfg.bind_addr.as_deref(), Some(bind.as_str()));
        prop_assert_eq!(cfg.exclude_patterns, vec!["*.log".to_string()]);
        prop_assert_eq!(cfg.shares.len(), 1);
        prop_assert_eq!(&cfg.shares[0].name, &share_name);
        prop_assert_eq!(&cfg.shares[0].server_addr, "legacy:2");
        prop_assert_eq!(&cfg.shares[0].local, &PathBuf::from(format!("/data/{share_name}")));
        prop_assert!(cfg.shares[0].share_id.is_empty());
        prop_assert!(!cfg.shares[0].adopt);
    }

    #[test]
    fn validate_client_shares_rejects_invalid_names(bad in invalid_share_name()) {
        let share = ClientShareConfig {
            name: bad,
            server_addr: "host:1".to_string(),
            local: PathBuf::from("/nonexistent/bytehive/share"),
            share_id: String::new(),
            adopt: false,
        };
        let result = validate_client_shares(&[share]);
        prop_assert!(result.is_err());
    }

    #[test]
    fn validate_client_shares_rejects_blank_server_addr(
        name in safe_word(),
        blank in prop_oneof![
            Just(String::new()),
            Just("   ".to_string()),
            Just("\t".to_string()),
        ],
    ) {
        let share = ClientShareConfig {
            name,
            server_addr: blank,
            local: PathBuf::from("/nonexistent/bytehive/share"),
            share_id: String::new(),
            adopt: false,
        };
        let err = validate_client_shares(&[share]).unwrap_err();
        prop_assert!(err.contains("server_addr"), "unexpected error: {err}");
    }

    #[test]
    fn validate_client_shares_rejects_relative_and_reserved_locals(
        name in safe_word(),
        server_addr in safe_word(),
        word in safe_word(),
        relative in any::<bool>(),
    ) {
        let local = if relative {
            PathBuf::from(format!("relative/{word}"))
        } else {
            PathBuf::from(format!("/reserved/{word}/.bh_filesync"))
        };
        let share = ClientShareConfig {
            name,
            server_addr,
            local,
            share_id: String::new(),
            adopt: false,
        };
        let result = validate_client_shares(&[share]);
        prop_assert!(result.is_err());
    }

    #[test]
    fn validate_client_shares_rejects_case_insensitive_duplicates(word in safe_word()) {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_a = dir.path().join("a");
        std::fs::create_dir_all(&local_a).expect("create local_a");
        let share_a = ClientShareConfig {
            name: word.clone(),
            server_addr: "host:1".to_string(),
            local: local_a,
            share_id: String::new(),
            adopt: false,
        };
        let share_b = ClientShareConfig {
            name: word.to_ascii_uppercase(),
            server_addr: "host:1".to_string(),
            local: dir.path().join("b"),
            share_id: String::new(),
            adopt: false,
        };
        let err = validate_client_shares(&[share_a, share_b]).unwrap_err();
        prop_assert!(err.contains("duplicate"), "unexpected error: {err}");
    }

    #[test]
    fn validate_client_shares_accepts_distinct_existing_dirs(
        name_a in safe_word(),
        name_b in safe_word(),
        server_addr in safe_word(),
        share_id in maybe_word(),
        adopt in any::<bool>(),
    ) {
        prop_assume!(name_a.to_ascii_lowercase() != name_b.to_ascii_lowercase());
        let dir = tempfile::tempdir().expect("tempdir");
        let local_a = dir.path().join("a");
        let local_b = dir.path().join("b");
        std::fs::create_dir_all(&local_a).expect("create local_a");
        std::fs::create_dir_all(&local_b).expect("create local_b");

        let share_a = ClientShareConfig {
            name: format!("  {name_a}  "),
            server_addr: server_addr.clone(),
            local: local_a.clone(),
            share_id: share_id.clone(),
            adopt,
        };
        let share_b = ClientShareConfig {
            name: name_b.clone(),
            server_addr,
            local: local_b.clone(),
            share_id: String::new(),
            adopt: false,
        };

        let out = validate_client_shares(&[share_a, share_b]).expect("valid shares");
        prop_assert_eq!(out.len(), 2);
        prop_assert_eq!(&out[0].cfg.name, &name_a);
        prop_assert_eq!(&out[0].cfg.share_id, &share_id);
        prop_assert_eq!(out[0].cfg.adopt, adopt);
        prop_assert_eq!(&out[0].local, &local_a);
        prop_assert_eq!(&out[0].cfg.server_addr, &out[1].cfg.server_addr);
        prop_assert_eq!(&out[1].cfg.name, &name_b);
        prop_assert_eq!(&out[1].local, &local_b);
    }
}

#[test]
fn validate_client_shares_rejects_empty_list() {
    assert!(validate_client_shares(&[]).is_err());
}
