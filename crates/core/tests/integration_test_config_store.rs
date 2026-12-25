use bytehive_core::config::{GrantDef, ShareDef, SpacesConfig};
use bytehive_core::config_store::{splice_app_sections, splice_shares_grants, ConfigStore};
use bytehive_core::error::CoreError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn v1() -> &'static str {
    "[framework]\nhttp_addr = \"127.0.0.1:9001\"\n"
}

fn v2() -> &'static str {
    "[framework]\nhttp_addr = \"127.0.0.1:9002\"\n"
}

#[test]
fn atomic_write_never_exposes_partial_content() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);
    store.write_raw(v1()).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let path = path.clone();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut reads = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let s = std::fs::read_to_string(&path).expect("config always present");
                let parsed: toml::Value =
                    toml::from_str(&s).expect("readers never see partial/invalid TOML");
                assert!(parsed.get("framework").is_some());
                reads += 1;
            }
            reads
        })
    };

    let big_comment = "x".repeat(64 * 1024);
    for i in 0..60 {
        let body = if i % 2 == 0 {
            format!("{}\n# {big_comment}\n", v1())
        } else {
            format!("{}\n# {big_comment}\n", v2())
        };
        store.write_raw(&body).unwrap();
    }

    stop.store(true, Ordering::Relaxed);
    let reads = reader.join().unwrap();
    assert!(reads > 0, "reader should have observed the file");

    // No temp files left behind.
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".tmp"),
            "leftover temp file in config dir: {name}"
        );
    }

    // Last write is the complete expected file.
    let final_raw = std::fs::read_to_string(&path).unwrap();
    assert!(final_raw.starts_with(v2()));
    assert!(final_raw.contains(&big_comment));
}

#[test]
fn failed_validation_leaves_original_and_backup_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);

    store.write_raw(v1()).unwrap();
    store.write_raw(v2()).unwrap();
    let bak = store.backup_path();
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), v1());

    let err = store
        .write_raw("[[api_keys]]\nname = \"k\"\nkey = \"x\"\nas_user = \"\"\n")
        .unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), v2());
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), v1());

    // A closure producing invalid TOML is rejected before any disk write.
    let err = store
        .with_locked_mut(|_| Ok(("not [[[ toml".to_string(), ())))
        .unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), v2());
}

#[test]
fn corrupt_config_fails_closed_and_backup_can_be_restored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);

    store.write_raw(v1()).unwrap();
    store.write_raw(v2()).unwrap();
    assert_eq!(store.backup_path(), dir.path().join("config.toml.bak"));
    assert_eq!(std::fs::read_to_string(store.backup_path()).unwrap(), v1());

    std::fs::write(&path, "[framework\nbroken").unwrap();
    let err = store.load().unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));

    // Explicit restore from `.bak` brings back the last good config.
    let restored = store.restore_backup().unwrap();
    assert_eq!(restored.framework.http_addr, "127.0.0.1:9001");
    let loaded = store.load().unwrap();
    assert_eq!(loaded.framework.http_addr, "127.0.0.1:9001");
}

#[test]
fn restore_backup_rejects_corrupt_backup_and_keeps_main() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);
    store.write_raw(v1()).unwrap();
    store.write_raw(v2()).unwrap();

    std::fs::write(store.backup_path(), "broken [[[").unwrap();
    assert!(store.restore_backup().is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), v2());
}

#[test]
fn load_normalizes_as_user_and_rejects_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);

    store
        .write_raw("[[api_keys]]\nname = \"k\"\nkey = \"secret\"\nas_user = \"  bob  \"\n")
        .unwrap();
    let cfg = store.load().unwrap();
    assert_eq!(cfg.api_keys[0].as_user, "bob");

    std::fs::write(
        &path,
        "[[api_keys]]\nname = \"k\"\nkey = \"secret\"\nas_user = \"   \"\n",
    )
    .unwrap();
    let err = store.load().unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    assert!(err.to_string().contains("as_user"));
}

#[test]
fn splice_preserves_comments_and_unrelated_sections() {
    let original = r#"# top-level comment
[framework]
http_addr = "127.0.0.1:9000" # inline comment

# users comment
[[users]]
username = "admin"
password_hash = "hash"

# old spaces section
[spaces]
base_dirs = ["/old"]

# old share
[[shares]]
id = "old"
name = "Old"
path = "/old/path"
owner = "admin"

# unrelated app section
[apps.filebrowser]
root = "/tmp/fb"

[[filesync_known_clients]]
node_id = "n1"
fingerprint = "fp1"
status = "allowed"
first_seen_ms = 1
last_seen_ms = 2

# trailing comment
"#;
    let shares = vec![ShareDef {
        id: "s1".into(),
        name: "Docs".into(),
        path: "/srv/data/docs".into(),
        owner: "admin".into(),
    }];
    let grants = vec![GrantDef {
        share_id: "s1".into(),
        principal_type: "user".into(),
        principal: "alice".into(),
        role: "editor".into(),
        prefix: "team/".into(),
    }];
    let spaces = SpacesConfig {
        base_dirs: vec!["/srv/data".into()],
    };

    let out = splice_shares_grants(original, &shares, &grants, &spaces);
    assert!(out.contains("# top-level comment"));
    assert!(out.contains("# inline comment"));
    assert!(out.contains("# users comment"));
    assert!(out.contains("# unrelated app section"));
    assert!(out.contains("[apps.filebrowser]"));
    assert!(out.contains("[[filesync_known_clients]]"));
    assert!(out.contains("node_id = \"n1\""));
    assert!(out.contains("# trailing comment"));
    assert!(!out.contains("id = \"old\""));
    assert!(!out.contains("/old/path"));

    let parsed = bytehive_core::FrameworkConfig::from_toml(&out).unwrap();
    assert_eq!(parsed.framework.http_addr, "127.0.0.1:9000");
    assert_eq!(parsed.users[0].username, "admin");
    assert_eq!(parsed.shares, shares);
    assert_eq!(parsed.grants, grants);
    assert_eq!(parsed.spaces, spaces);

    // No-op-safe roundtrip: splicing the same values back preserves them and
    // still keeps the comments/foreign sections.
    let roundtrip = splice_shares_grants(
        &out,
        &parsed.shares,
        &parsed.grants,
        &parsed.spaces,
    );
    let reparsed = bytehive_core::FrameworkConfig::from_toml(&roundtrip).unwrap();
    assert_eq!(reparsed.shares, shares);
    assert_eq!(reparsed.grants, grants);
    assert_eq!(reparsed.spaces, spaces);
    assert_eq!(reparsed.users[0].username, "admin");
    assert!(roundtrip.contains("# top-level comment"));
    assert!(roundtrip.contains("[[filesync_known_clients]]"));
}

#[test]
fn store_splice_shares_grants_persists_and_roundtrips() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);
    std::fs::write(
        &path,
        "# keep me\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n",
    )
    .unwrap();

    let shares = vec![ShareDef {
        id: "s1".into(),
        name: "Docs".into(),
        path: "/srv/docs".into(),
        owner: "admin".into(),
    }];
    let grants = vec![GrantDef {
        share_id: "s1".into(),
        principal_type: "group".into(),
        principal: "family".into(),
        role: "viewer".into(),
        prefix: String::new(),
    }];
    let spaces = SpacesConfig {
        base_dirs: vec!["/srv".into()],
    };
    store
        .splice_shares_grants(&shares, &grants, &spaces)
        .unwrap();

    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains("# keep me"));
    let cfg = store.load().unwrap();
    assert_eq!(cfg.shares, shares);
    assert_eq!(cfg.grants, grants);
    assert_eq!(cfg.spaces, spaces);

    // Second call with same data is a semantic no-op.
    store
        .splice_shares_grants(&cfg.shares, &cfg.grants, &cfg.spaces)
        .unwrap();
    let cfg2 = store.load().unwrap();
    assert_eq!(cfg2.shares, shares);
    assert_eq!(cfg2.grants, grants);
    assert_eq!(cfg2.spaces, spaces);
    assert!(std::fs::read_to_string(&path).unwrap().contains("# keep me"));
}

#[test]
fn save_app_config_replaces_nested_sections_and_preserves_other_content() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);
    std::fs::write(
        &path,
        r#"# header comment
[framework]
http_addr = "127.0.0.1:9000"

# alpha old config
[apps.alpha]
mode = "old"

[[apps.alpha.shares]]
id = "old-share"
name = "Old"

# beta stays put
[apps.beta]
root = "/srv/beta"

[[users]]
username = "admin"
password_hash = "hash"

# footer comment
"#,
    )
    .unwrap();

    let value: toml::Value = toml::from_str(
        "mode = \"new\"\n\n[[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = \"/srv/docs\"\nowner = \"admin\"\n",
    )
    .unwrap();
    store.save_app_config("alpha", &value).unwrap();

    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains("# header comment"), "{raw}");
    assert!(raw.contains("# alpha old config"), "{raw}");
    assert!(raw.contains("# beta stays put"), "{raw}");
    assert!(raw.contains("# footer comment"), "{raw}");
    assert!(raw.contains("[framework]"), "{raw}");
    assert!(raw.contains("[apps.beta]"), "{raw}");
    assert!(raw.contains("root = \"/srv/beta\""), "{raw}");
    assert!(raw.contains("[[users]]"), "{raw}");
    assert!(!raw.contains("mode = \"old\""), "{raw}");
    assert!(!raw.contains("old-share"), "{raw}");
    assert!(raw.contains("[apps.alpha]"), "{raw}");
    assert!(raw.contains("mode = \"new\""), "{raw}");
    assert!(raw.contains("[[apps.alpha.shares]]"), "{raw}");
    assert!(raw.contains("id = \"s1\""), "{raw}");

    let cfg = store.load().unwrap();
    assert_eq!(cfg.apps["alpha"], value);
    assert_eq!(cfg.apps["beta"]["root"].as_str(), Some("/srv/beta"));
    assert_eq!(cfg.framework.http_addr, "127.0.0.1:9000");
    assert_eq!(cfg.users[0].username, "admin");

    // Saving a simpler value removes all previously nested sections.
    let simple: toml::Value = toml::from_str("mode = \"plain\"").unwrap();
    store.save_app_config("alpha", &simple).unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("[[apps.alpha.shares]]"), "{raw}");
    assert!(!raw.contains("id = \"s1\""), "{raw}");
    assert!(raw.contains("mode = \"plain\""), "{raw}");
    assert!(raw.contains("# footer comment"), "{raw}");
    assert_eq!(store.load().unwrap().apps["alpha"], simple);
}

#[test]
fn save_app_config_appends_absent_app_and_handles_quoted_names() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);
    std::fs::write(
        &path,
        "# existing\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n",
    )
    .unwrap();

    let value: toml::Value = toml::from_str("enabled = true").unwrap();
    store.save_app_config("gamma", &value).unwrap();

    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.starts_with("# existing"), "{raw}");
    assert!(raw.contains("[apps.gamma]"), "{raw}");
    assert!(raw.contains("enabled = true"), "{raw}");
    assert_eq!(store.load().unwrap().apps["gamma"], value);

    // Quoted app names round-trip through serialization and splicing.
    let quoted_name = "my app";
    store.save_app_config(quoted_name, &value).unwrap();
    let updated: toml::Value = toml::from_str("enabled = false").unwrap();
    store.save_app_config(quoted_name, &updated).unwrap();
    let cfg = store.load().unwrap();
    assert_eq!(cfg.apps[quoted_name], updated);
    assert_eq!(cfg.apps["gamma"], value);
}

#[test]
fn splice_app_sections_matches_path_components_not_name_prefixes() {
    let original = r#"[apps.notes]
a = 1

[apps.notes_extra]
keep = true

[[apps.notes.files]]
path = "old"
"#;
    let fresh = "[apps.notes]\na = 2\n";
    let out = splice_app_sections(original, "notes", fresh);
    assert!(out.contains("[apps.notes_extra]"), "{out}");
    assert!(out.contains("keep = true"), "{out}");
    assert!(!out.contains("[[apps.notes.files]]"), "{out}");
    assert!(!out.contains("path = \"old\""), "{out}");
    assert!(out.contains("a = 2"), "{out}");
    let parsed: toml::Value = toml::from_str(&out).expect("spliced TOML is valid");
    assert_eq!(parsed["apps"]["notes"]["a"].as_integer(), Some(2));
    assert_eq!(parsed["apps"]["notes_extra"]["keep"].as_bool(), Some(true));
}

#[test]
fn remove_app_config_removes_target_sections_preserving_others() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let original = r#"# top comment
[framework]
http_addr = "127.0.0.1:9000"

# mock comment
[apps.mock]
theme = "dark"

[[apps.mock.shares]]
id = "old"

# keep other
[apps.other]
root = "/tmp/other"

# trailing comment
"#;
    std::fs::write(&path, original).unwrap();
    let store = ConfigStore::new(&path);

    store.remove_app_config("mock").unwrap();

    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains("# top comment"), "{raw}");
    assert!(raw.contains("[framework]"), "{raw}");
    assert!(raw.contains("http_addr = \"127.0.0.1:9000\""), "{raw}");
    assert!(raw.contains("# keep other"), "{raw}");
    assert!(raw.contains("[apps.other]"), "{raw}");
    assert!(raw.contains("root = \"/tmp/other\""), "{raw}");
    assert!(raw.contains("# trailing comment"), "{raw}");
    assert!(!raw.contains("[apps.mock]"), "{raw}");
    assert!(!raw.contains("theme = \"dark\""), "{raw}");
    assert!(!raw.contains("id = \"old\""), "{raw}");

    let cfg = store.load().unwrap();
    assert!(!cfg.apps.contains_key("mock"));
    assert_eq!(cfg.apps["other"]["root"].as_str(), Some("/tmp/other"));
}

#[test]
fn config_and_backup_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let store = ConfigStore::new(&path);
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

    // New config is created with mode 0600.
    store.write_raw(v1()).unwrap();
    assert_eq!(mode(&path), 0o600);

    // Backup created on the next write is also 0600.
    store.write_raw(v2()).unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&store.backup_path()), 0o600);

    // Pre-existing broader config/backup permissions are tightened on write.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(
        store.backup_path(),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    store.write_raw(v1()).unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&store.backup_path()), 0o600);

    // Even an unchanged backup with broad permissions is tightened on write.
    std::fs::write(store.backup_path(), v1()).unwrap();
    std::fs::set_permissions(
        store.backup_path(),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    store.write_raw(v1()).unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&store.backup_path()), 0o600);
}

#[test]
fn concurrent_writers_are_serialized() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n").unwrap();

    let mut handles = Vec::new();
    for i in 0..8 {
        let path = path.clone();
        handles.push(std::thread::spawn(move || {
            let store = ConfigStore::new(path);
            for j in 0..5 {
                store
                    .with_locked_mut(|base| {
                        let out = format!("{base}# writer-{i}-{j}\n");
                        Ok((out, ()))
                    })
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let raw = std::fs::read_to_string(&path).unwrap();
    let parsed: toml::Value = toml::from_str(&raw).expect("file remains valid TOML");
    assert_eq!(
        parsed["framework"]["http_addr"].as_str(),
        Some("127.0.0.1:9000")
    );
    for i in 0..8 {
        for j in 0..5 {
            assert!(
                raw.contains(&format!("# writer-{i}-{j}")),
                "lost update writer-{i}-{j}"
            );
        }
    }
}
