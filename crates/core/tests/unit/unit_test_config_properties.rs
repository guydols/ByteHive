//! Proptest properties for `FrameworkConfig` and its section types:
//! TOML round-trips, missing/partial section defaults, malformed input
//! rejection, and unknown/legacy field semantics.

use super::*;
use crate::users::{ApiKey, Group, UserEntry};
use proptest::prelude::*;
use serde::Serialize;
use std::collections::HashMap;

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

fn framework_section() -> impl Strategy<Value = FrameworkSection> {
    (
        safe_word(),
        maybe_word(),
        maybe_word(),
        safe_word(),
    )
        .prop_map(|(http_addr, http_token, web_root, log_level)| FrameworkSection {
            http_addr,
            http_token,
            web_root,
            log_level,
        })
}

fn logging_config() -> impl Strategy<Value = LoggingConfig> {
    (
        prop::option::of(safe_word()),
        small_u64(),
        0u32..=100,
        small_u64(),
        small_u64(),
        small_u64(),
    )
        .prop_map(
            |(dir, max_file_mb, max_files, retention_days, max_total_mb, cleanup_interval_secs)| {
                LoggingConfig {
                    dir,
                    max_file_mb,
                    max_files,
                    retention_days,
                    max_total_mb,
                    cleanup_interval_secs,
                }
            },
        )
}

fn spaces_config() -> impl Strategy<Value = SpacesConfig> {
    prop::collection::vec(safe_word(), 0..=3).prop_map(|base_dirs| SpacesConfig { base_dirs })
}

fn share_def() -> impl Strategy<Value = ShareDef> {
    (safe_word(), safe_word(), safe_word(), safe_word()).prop_map(|(id, name, path, owner)| {
        ShareDef {
            id,
            name,
            path,
            owner,
        }
    })
}

fn grant_def() -> impl Strategy<Value = GrantDef> {
    (
        safe_word(),
        safe_word(),
        safe_word(),
        safe_word(),
        prop_oneof![Just(String::new()), safe_word()],
    )
        .prop_map(
            |(share_id, principal_type, principal, role, prefix)| GrantDef {
                share_id,
                principal_type,
                principal,
                role,
                prefix,
            },
        )
}

fn users() -> impl Strategy<Value = Vec<UserEntry>> {
    prop::collection::vec(
        (
            safe_word(),
            safe_word(),
            maybe_word(),
        )
            .prop_map(|(username, password_hash, display_name)| UserEntry {
                username,
                password_hash,
                display_name,
            }),
        0..=3,
    )
}

fn groups() -> impl Strategy<Value = Vec<Group>> {
    prop::collection::vec(
        (
            safe_word(),
            maybe_word(),
            prop::collection::vec(safe_word(), 0..=3),
        )
            .prop_map(|(name, description, members)| Group {
                name,
                description,
                members,
            }),
        0..=3,
    )
}

fn api_keys() -> impl Strategy<Value = Vec<ApiKey>> {
    prop::collection::vec(
        (
            safe_word(),
            safe_word(),
            safe_word(),
            prop::option::of(small_u64()),
            small_u64(),
        )
            .prop_map(
                |(name, key, as_user, expires_ms, created_at)| ApiKey {
                    name,
                    key,
                    as_user,
                    expires_ms,
                    created_at,
                },
            ),
        0..=3,
    )
}

fn apps() -> impl Strategy<Value = HashMap<String, toml::Value>> {
    prop::collection::hash_map(
        safe_word(),
        safe_word().prop_map(toml::Value::String),
        1..=2,
    )
}

fn shares() -> impl Strategy<Value = Vec<ShareDef>> {
    prop::collection::vec(share_def(), 0..=3)
}

fn grants() -> impl Strategy<Value = Vec<GrantDef>> {
    prop::collection::vec(grant_def(), 0..=3)
}

fn config_strategy() -> impl Strategy<Value = FrameworkConfig> {
    (
        framework_section(),
        logging_config(),
        spaces_config(),
        (users(), groups(), api_keys()),
        (apps(), shares(), grants()),
    )
        .prop_map(
            |(
                framework,
                logging,
                spaces,
                (users, groups, api_keys),
                (apps, shares, grants),
            )| FrameworkConfig {
                framework,
                users,
                groups,
                api_keys,
                apps,
                logging,
                spaces,
                shares,
                grants,
            },
        )
}

fn assert_framework_section_eq(a: &FrameworkSection, b: &FrameworkSection) {
    assert_eq!(a.http_addr, b.http_addr);
    assert_eq!(a.http_token, b.http_token);
    assert_eq!(a.web_root, b.web_root);
    assert_eq!(a.log_level, b.log_level);
}

fn assert_users_eq(a: &[UserEntry], b: &[UserEntry]) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b) {
        assert_eq!(a.username, b.username);
        assert_eq!(a.password_hash, b.password_hash);
        assert_eq!(a.display_name, b.display_name);
    }
}

fn assert_groups_eq(a: &[Group], b: &[Group]) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b) {
        assert_eq!(a.name, b.name);
        assert_eq!(a.description, b.description);
        assert_eq!(a.members, b.members);
    }
}

fn assert_api_keys_eq(a: &[ApiKey], b: &[ApiKey]) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b) {
        assert_eq!(a.name, b.name);
        assert_eq!(a.key, b.key);
        assert_eq!(a.as_user, b.as_user);
        assert_eq!(a.expires_ms, b.expires_ms);
        assert_eq!(a.created_at, b.created_at);
    }
}

fn assert_config_eq(expected: &FrameworkConfig, actual: &FrameworkConfig) {
    assert_framework_section_eq(&expected.framework, &actual.framework);
    assert_users_eq(&expected.users, &actual.users);
    assert_groups_eq(&expected.groups, &actual.groups);
    assert_api_keys_eq(&expected.api_keys, &actual.api_keys);
    assert_eq!(expected.apps, actual.apps);
    assert_eq!(expected.logging, actual.logging);
    assert_eq!(expected.spaces, actual.spaces);
    assert_eq!(expected.shares, actual.shares);
    assert_eq!(expected.grants, actual.grants);
}

fn to_value<T: Serialize>(value: &T) -> toml::Value {
    toml::Value::try_from(value).expect("serialize config section to toml::Value")
}

fn malformed_toml() -> impl Strategy<Value = String> {
    let unclosed_header = safe_word().prop_map(|w| format!("[framework\nhttp_addr = \"{w}\"\n"));
    let unclosed_array =
        safe_word().prop_map(|w| format!("[framework]\nlog_level = [\"{w}\"\n"));
    let unclosed_string = safe_word().prop_map(|w| format!("[framework]\nhttp_addr = \"{w}\n"));
    let duplicate_key =
        safe_word().prop_map(|w| format!("[framework]\nhttp_addr = \"{w}\"\nhttp_addr = \"{w}\"\n"));
    let bare_value = safe_word().prop_map(|w| format!("[framework]\nhttp_addr = {w}\n"));
    let wrong_type = safe_word().prop_map(|w| format!("shares = \"{w}\"\n"));
    prop_oneof![
        unclosed_header,
        unclosed_array,
        unclosed_string,
        duplicate_key,
        bare_value,
        wrong_type,
    ]
}

fn raw_prefix() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just(String::new()),
            Just(".".to_string()),
            Just(" ".to_string()),
            safe_word(),
        ],
        0..=4,
    )
    .prop_map(|parts| parts.join("/"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn framework_config_toml_roundtrip(cfg in config_strategy()) {
        let encoded = toml::to_string_pretty(&cfg).expect("encode FrameworkConfig");
        let parsed: FrameworkConfig =
            toml::from_str(&encoded).expect("decode FrameworkConfig");
        assert_config_eq(&cfg, &parsed);

        let validated = FrameworkConfig::from_toml(&encoded).expect("from_toml");
        assert_config_eq(&cfg, &validated);
    }

    #[test]
    fn partial_config_preserves_present_sections_and_defaults_missing_ones(
        cfg in config_strategy(),
        flags in prop::collection::vec(any::<bool>(), 9..=9),
    ) {
        let mut table = toml::map::Map::new();
        if flags[0] {
            table.insert("framework".into(), to_value(&cfg.framework));
        }
        if flags[1] {
            table.insert("logging".into(), to_value(&cfg.logging));
        }
        if flags[2] {
            table.insert("spaces".into(), to_value(&cfg.spaces));
        }
        if flags[3] {
            table.insert("users".into(), to_value(&cfg.users));
        }
        if flags[4] {
            table.insert("groups".into(), to_value(&cfg.groups));
        }
        if flags[5] {
            table.insert("api_keys".into(), to_value(&cfg.api_keys));
        }
        if flags[6] {
            table.insert("apps".into(), to_value(&cfg.apps));
        }
        if flags[7] {
            table.insert("shares".into(), to_value(&cfg.shares));
        }
        if flags[8] {
            table.insert("grants".into(), to_value(&cfg.grants));
        }

        let raw = if table.is_empty() {
            String::new()
        } else {
            toml::to_string_pretty(&toml::Value::Table(table)).expect("encode partial config")
        };
        let parsed = FrameworkConfig::from_toml(&raw).expect("parse partial config");
        let defaults = FrameworkConfig::default();

        if flags[0] {
            assert_framework_section_eq(&parsed.framework, &cfg.framework);
        } else {
            assert_framework_section_eq(&parsed.framework, &defaults.framework);
        }
        if flags[1] {
            assert_eq!(parsed.logging, cfg.logging);
        } else {
            assert_eq!(parsed.logging, LoggingConfig::default());
        }
        if flags[2] {
            assert_eq!(parsed.spaces, cfg.spaces);
        } else {
            assert_eq!(parsed.spaces, SpacesConfig::default());
        }
        if flags[3] {
            assert_users_eq(&parsed.users, &cfg.users);
        } else {
            assert!(parsed.users.is_empty());
        }
        if flags[4] {
            assert_groups_eq(&parsed.groups, &cfg.groups);
        } else {
            assert!(parsed.groups.is_empty());
        }
        if flags[5] {
            assert_api_keys_eq(&parsed.api_keys, &cfg.api_keys);
        } else {
            assert!(parsed.api_keys.is_empty());
        }
        if flags[6] {
            assert_eq!(parsed.apps, cfg.apps);
        } else {
            assert!(parsed.apps.is_empty());
        }
        if flags[7] {
            assert_eq!(parsed.shares, cfg.shares);
        } else {
            assert!(parsed.shares.is_empty());
        }
        if flags[8] {
            assert_eq!(parsed.grants, cfg.grants);
        } else {
            assert!(parsed.grants.is_empty());
        }
    }

    #[test]
    fn malformed_toml_is_rejected(raw in malformed_toml()) {
        let direct = toml::from_str::<FrameworkConfig>(&raw);
        prop_assert!(direct.is_err(), "expected malformed TOML {:?} to fail", raw);
        let via_parser = FrameworkConfig::from_toml(&raw);
        prop_assert!(via_parser.is_err(), "expected malformed TOML {:?} to fail", raw);
    }

    #[test]
    fn unknown_and_legacy_fields_are_ignored(
        addr in safe_word(),
        key in safe_word(),
        extra in safe_word(),
    ) {
        let unknown_key = format!("legacy_{key}");
        let raw = format!(
            "legacy_root = \"{extra}\"\n\
             [framework]\n\
             http_addr = \"{addr}\"\n\
             {unknown_key} = \"{extra}\"\n\
             [logging]\n\
             max_files = 2\n\
             {unknown_key} = true\n"
        );
        let cfg = FrameworkConfig::from_toml(&raw).expect("unknown fields should be ignored");
        prop_assert_eq!(cfg.framework.http_addr, addr);
        prop_assert_eq!(
            cfg.framework.log_level,
            FrameworkConfig::default().framework.log_level
        );
        prop_assert_eq!(cfg.logging.max_files, 2);
        prop_assert_eq!(
            cfg.logging.max_file_mb,
            LoggingConfig::default().max_file_mb
        );
    }

    #[test]
    fn shares_settings_alias_populates_spaces(
        base_dirs in prop::collection::vec(safe_word(), 0..=3),
    ) {
        let spaces = SpacesConfig {
            base_dirs: base_dirs.clone(),
        };
        let mut table = toml::map::Map::new();
        table.insert("shares_settings".into(), to_value(&spaces));
        let raw = toml::to_string_pretty(&toml::Value::Table(table)).expect("encode alias");
        let parsed: FrameworkConfig = toml::from_str(&raw).expect("parse alias");
        prop_assert_eq!(parsed.spaces, spaces);
    }

    #[test]
    fn grant_prefix_normalization_is_idempotent_and_component_safe(raw in raw_prefix()) {
        let normalized = GrantDef {
            prefix: raw,
            ..Default::default()
        }
        .normalized_prefix();

        prop_assert!(!normalized.starts_with('/'), "leading slash in {:?}", normalized);
        prop_assert!(!normalized.ends_with('/'), "trailing slash in {:?}", normalized);
        if !normalized.is_empty() {
            for part in normalized.split('/') {
                prop_assert!(!part.is_empty(), "empty component in {:?}", normalized);
                prop_assert_ne!(part, ".", "dot component in {:?}", normalized);
            }
        }

        let again = GrantDef {
            prefix: normalized.clone(),
            ..Default::default()
        }
        .normalized_prefix();
        prop_assert_eq!(again, normalized);
    }
}

#[test]
fn empty_document_matches_framework_config_defaults() {
    let parsed = FrameworkConfig::from_toml("").expect("empty config");
    assert_config_eq(&FrameworkConfig::default(), &parsed);
}
