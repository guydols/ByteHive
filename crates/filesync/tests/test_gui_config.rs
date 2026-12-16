use bytehive_filesync::gui::config::{GuiConfig, GuiShareConfig};
use std::path::PathBuf;

fn sample_share(name: &str, server: &str, local: &str) -> GuiShareConfig {
    GuiShareConfig {
        name: name.into(),
        server_addr: server.into(),
        local: PathBuf::from(local),
        share_id: String::new(),
        adopt: false,
    }
}

#[test]
fn is_complete_requires_at_least_one_share() {
    let cfg = GuiConfig::default();
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_empty_server_addr_returns_false() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "", "/home/user/sync")],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_empty_local_returns_false() {
    let cfg = GuiConfig {
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "localhost:9000".into(),
            local: PathBuf::new(),
            share_id: String::new(),
            adopt: false,
        }],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_empty_name_returns_false() {
    let cfg = GuiConfig {
        shares: vec![sample_share("", "localhost:9000", "/sync")],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_with_valid_share_returns_true() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "localhost:9000", "/sync")],
        ..Default::default()
    };
    assert!(cfg.is_complete());
}

#[test]
fn is_complete_requires_all_shares_complete() {
    let cfg = GuiConfig {
        shares: vec![
            sample_share("A", "host:1", "/a"),
            sample_share("B", "", "/b"),
        ],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn default_has_no_shares() {
    let cfg = GuiConfig::default();
    assert!(cfg.shares.is_empty());
    assert!(cfg.exclude_patterns.is_empty());
    assert!(cfg.exclude_regex.is_empty());
    assert!(cfg.log_level.is_none());
}

#[test]
fn toml_round_trip_preserves_shares() {
    let original = GuiConfig {
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "192.168.1.100:9000".into(),
            local: PathBuf::from("/data/sync"),
            share_id: "share-123".into(),
            adopt: true,
        }],
        exclude_patterns: vec!["*.tmp".into()],
        exclude_regex: vec![r".*\.bak$".into()],
        log_level: Some("debug".into()),
    };
    let text = toml::to_string_pretty(&original).unwrap();
    let loaded: GuiConfig = toml::from_str(&text).unwrap();
    assert_eq!(loaded, original);
    assert_eq!(loaded.shares[0].name, "Docs");
    assert_eq!(loaded.shares[0].server_addr, "192.168.1.100:9000");
    assert_eq!(loaded.shares[0].local, PathBuf::from("/data/sync"));
    assert_eq!(loaded.shares[0].share_id, "share-123");
    assert!(loaded.shares[0].adopt);
}

#[test]
fn multiple_shares_round_trip() {
    let original = GuiConfig {
        shares: vec![
            sample_share("Alpha", "host:1", "/alpha"),
            sample_share("Beta", "host:2", "/beta"),
        ],
        ..Default::default()
    };
    let text = toml::to_string_pretty(&original).unwrap();
    let loaded: GuiConfig = toml::from_str(&text).unwrap();
    assert_eq!(loaded.shares.len(), 2);
    assert_eq!(loaded.shares[1].name, "Beta");
}

#[test]
fn parses_shares_array_of_tables_with_defaults() {
    let toml_str = r#"
[[shares]]
name = "Docs"
server_addr = "localhost:9000"
local = "/sync"
"#;
    let cfg: GuiConfig = toml::from_str(toml_str).unwrap();
    assert!(cfg.is_complete());
    assert_eq!(cfg.shares[0].share_id, "");
    assert!(!cfg.shares[0].adopt);
}

#[test]
fn serialized_toml_contains_shares_and_no_auth_token_or_sync_root() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "myserver:1234", "/s")],
        ..Default::default()
    };
    let text = toml::to_string_pretty(&cfg).unwrap();
    assert!(text.contains("[[shares]]"), "toml: {text}");
    assert!(text.contains("name"));
    assert!(text.contains("server_addr"));
    assert!(text.contains("local"));
    assert!(text.contains("share_id"));
    assert!(text.contains("adopt"));
    assert!(!text.contains("auth_token"), "auth_token must be removed");
    assert!(!text.contains("sync_root"), "sync_root must be removed");
    assert!(!text.contains("root ="), "single root must be removed");
}

#[test]
fn primary_local_returns_first_share_local() {
    let cfg = GuiConfig {
        shares: vec![
            sample_share("A", "h:1", "/first"),
            sample_share("B", "h:2", "/second"),
        ],
        ..Default::default()
    };
    assert_eq!(cfg.primary_local(), Some(&PathBuf::from("/first")));
    assert_eq!(GuiConfig::default().primary_local(), None);
}

#[test]
fn gui_share_converts_to_app_share_config() {
    let g = GuiShareConfig {
        name: "Docs".into(),
        server_addr: "h:1".into(),
        local: PathBuf::from("/x"),
        share_id: "s1".into(),
        adopt: true,
    };
    let a = g.to_app_config();
    assert_eq!(a.name, "Docs");
    assert_eq!(a.server_addr, "h:1");
    assert_eq!(a.local, PathBuf::from("/x"));
    assert_eq!(a.share_id, "s1");
    assert!(a.adopt);
    assert_eq!(GuiShareConfig::from(&a), g);
}
