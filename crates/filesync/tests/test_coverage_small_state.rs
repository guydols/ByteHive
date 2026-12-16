//! Coverage for small uncovered branches in ledger.rs, manifest_cache.rs,
//! exclusions.rs and policy.rs.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use bytehive_core::shares::Role;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{
    DeletionLedger, TombstoneOrigin, DELETION_LEDGER_TTL_MS, LEDGER_DIR_NAME, LEDGER_FILE_NAME,
};
use bytehive_filesync::manifest_cache::{
    CachedEntry, ManifestCache, CACHE_DIR_NAME, CACHE_FILE_NAME,
};
use bytehive_filesync::policy::PathPolicy;

fn entry(hash: &str) -> CachedEntry {
    CachedEntry {
        size: 1,
        mtime_s: 1_000,
        mtime_ns: 0,
        inode: 7,
        hash: hash.to_string(),
    }
}

#[test]
fn ledger_load_non_notfound_read_error_and_bare_map_fallback() {
    // Invalid UTF-8 makes read_to_string fail with a non-NotFound error.
    let d = tempfile::tempdir().unwrap();
    let bh = d.path().join(LEDGER_DIR_NAME);
    std::fs::create_dir_all(&bh).unwrap();
    std::fs::write(bh.join(LEDGER_FILE_NAME), [0xffu8, 0xfe]).unwrap();
    assert!(DeletionLedger::load(d.path()).is_empty());

    // Bare map format (legacy/forward-compat) loads entries with empty alive.
    let d2 = tempfile::tempdir().unwrap();
    let bh2 = d2.path().join(LEDGER_DIR_NAME);
    std::fs::create_dir_all(&bh2).unwrap();
    // The "entries" key forces the DeletionLedger shape to fail while the
    // bare-map shape still parses, exercising the legacy fallback branch.
    let raw = r#"{
        "entries": {
            "path": "a.txt",
            "deleted_at_ms": 42,
            "deleter_node": "node-x",
            "prev_hash": null,
            "prev_mtime_ms": null
        }
    }"#;
    std::fs::write(bh2.join(LEDGER_FILE_NAME), raw).unwrap();
    let l = DeletionLedger::load(d2.path());
    let t = l
        .get(Path::new("entries"))
        .expect("bare-map entry loaded");
    assert_eq!(t.path, PathBuf::from("a.txt"));
    assert_eq!(t.deleted_at_ms, 42);
    assert_eq!(t.deleter_node, "node-x");
    assert!(l.alive_iter().next().is_none());
}

#[test]
fn ledger_record_alive_zero_future_prune_and_prune_expired() {
    let mut l = DeletionLedger::new();
    assert!(!l.record_alive(Path::new("zero.txt"), 0));
    assert_eq!(l.alive_since(Path::new("zero.txt")), 0);

    assert!(l.record_alive(Path::new("future.txt"), 1_000));
    assert!(l.record_alive(Path::new("old-live.txt"), 100));
    l.record(
        PathBuf::from("old-tomb.txt"),
        100,
        "n".to_string(),
        None,
        None,
    );
    // now=500, ttl=100: old entries removed (400 > 100), future alive kept.
    let removed = l.prune(500, 100);
    assert_eq!(removed, 2);
    assert_eq!(l.alive_since(Path::new("future.txt")), 1_000);
    assert_eq!(l.alive_since(Path::new("old-live.txt")), 0);
    assert!(!l.contains(Path::new("old-tomb.txt")));

    // prune_expired uses the 90-day default TTL.
    let mut l2 = DeletionLedger::new();
    let now = DELETION_LEDGER_TTL_MS + 10_000;
    l2.record(
        PathBuf::from("ancient.txt"),
        1,
        "n".to_string(),
        None,
        None,
    );
    assert!(l2.record_alive(Path::new("ancient-live.txt"), 1));
    l2.record(
        PathBuf::from("recent.txt"),
        now - 1_000,
        "n".to_string(),
        None,
        None,
    );
    let removed2 = l2.prune_expired(now);
    assert_eq!(removed2, 2);
    assert!(l2.contains(Path::new("recent.txt")));
    assert_eq!(l2.alive_since(Path::new("ancient-live.txt")), 0);
}

#[test]
fn ledger_origin_helpers_still_work_after_fallback() {
    let mut l = DeletionLedger::new();
    l.record_with_origin(
        PathBuf::from("held.txt"),
        10,
        "n".to_string(),
        None,
        None,
        TombstoneOrigin::Held,
    );
    assert_eq!(l.paths_with_origin(TombstoneOrigin::Held), vec![PathBuf::from("held.txt")]);
    assert_eq!(
        l.set_origin(&[PathBuf::from("held.txt")], TombstoneOrigin::Rescan),
        1
    );
    assert!(l.paths_with_origin(TombstoneOrigin::Held).is_empty());
}

#[test]
fn manifest_cache_unopenable_root_and_non_notfound_load_error() {
    // Relative path is rejected by SafeRoot::open => empty cache.
    let c = ManifestCache::load(Path::new("relative/path/not-absolute"));
    assert!(c.is_empty());

    // Invalid UTF-8 in cache file => non-NotFound read error => empty cache.
    let d = tempfile::tempdir().unwrap();
    let bh = d.path().join(CACHE_DIR_NAME);
    std::fs::create_dir_all(&bh).unwrap();
    std::fs::write(bh.join(CACHE_FILE_NAME), [0xffu8, 0xfe]).unwrap();
    let c = ManifestCache::load(d.path());
    assert!(c.is_empty());
}

#[test]
fn manifest_cache_remove_under_marks_dirty_only_when_changed() {
    let d = tempfile::tempdir().unwrap();
    let mut c = ManifestCache::load(d.path());
    c.upsert(PathBuf::from("a/x.txt"), entry(&"aa".repeat(32)));
    c.upsert(PathBuf::from("a/y.txt"), entry(&"bb".repeat(32)));
    c.upsert(PathBuf::from("b/z.txt"), entry(&"cc".repeat(32)));
    c.save_atomic(d.path()).unwrap();
    assert!(!c.is_dirty());

    assert_eq!(c.remove_under(Path::new("nope")), 0);
    assert!(!c.is_dirty(), "no-op removal must not mark dirty");
    assert_eq!(c.remove_under(Path::new("a")), 2);
    assert!(c.is_dirty());
    assert_eq!(c.len(), 1);
    assert!(c.entries.contains_key(Path::new("b/z.txt")));

    // prune_missing also tracks dirtiness.
    c.save_atomic(d.path()).unwrap();
    assert!(!c.is_dirty());
    let mut existing = HashSet::new();
    existing.insert(PathBuf::from("b/z.txt"));
    assert_eq!(c.prune_missing(&existing), 0);
    assert!(!c.is_dirty());
    existing.clear();
    assert_eq!(c.prune_missing(&existing), 1);
    assert!(c.is_dirty());
}

#[test]
fn exclusions_invalid_glob_and_matching_helpers() {
    // Builtin rules are always compiled, so the empty-compiled fast paths are
    // not reachable via public construction; verify helper behaviour instead.
    let e = Exclusions::compile(&ExclusionConfig::default());
    assert!(e.is_excluded(Path::new(".bh_filesync/share-id")));
    assert_eq!(
        e.matching_rule(Path::new(".bh_filesync/transfers/x")),
        Some("builtin:.bh_filesync/**")
    );
    assert!(e.matching_rule(Path::new("normal.txt")).is_none());
}

#[test]
fn policy_full_editor_detached_and_read_only_helpers() {
    let full = PathPolicy::full_editor();
    assert!(full.is_full());
    assert!(full.has_editor());
    assert!(!full.is_read_only());
    assert!(full.can_write(Path::new("a/b.txt")));
    assert_eq!(full.regions().len(), 1);
    assert!(full.detached().is_empty());
    assert!(!full.is_detached());
    assert_eq!(full.role_of_prefix(""), Role::Editor);

    // Viewer-only share has no editor.
    let ro = PathPolicy::from_regions(vec![(String::new(), Role::Viewer)]);
    assert!(!ro.is_full());
    assert!(!ro.has_editor());
    assert!(ro.is_read_only());

    // Non-root editor region counts as having an editor.
    let mut mixed = PathPolicy::from_regions(vec![("sub".into(), Role::Editor)]);
    assert!(mixed.has_editor());
    mixed.mark_detached("sub");
    mixed.mark_detached("");
    assert!(mixed.detached().contains("sub"));
    assert!(mixed.detached().contains("/"));
    assert!(mixed.is_detached());

    // Non-readable old regions are skipped; empty root lost maps to "/".
    let none_old = PathPolicy::from_regions(vec![
        ("hidden".into(), Role::None),
        ("ok".into(), Role::Editor),
    ]);
    let mut none_old = none_old;
    let lost = none_old.apply_changed(vec![("ok".into(), Role::Viewer)]);
    assert!(lost.is_empty());
    assert!(!none_old.is_detached());

    let mut root_full = PathPolicy::from_regions(vec![(String::new(), Role::Editor)]);
    let lost_root = root_full.apply_changed(vec![]);
    assert_eq!(lost_root, vec![String::new()]);
    assert!(root_full.detached().contains("/"));
    assert!(!root_full.can_read(Path::new("anything")));
}
