use super::*;

fn tomb(path: &str, at: u64) -> (PathBuf, u64, String, Option<String>, Option<u64>) {
    (PathBuf::from(path), at, "peer".to_string(), None, None)
}

#[test]
fn covering_tombstone_finds_parent_prefix() {
    let mut l = DeletionLedger::new();
    let (p, at, node, ph, pm) = tomb("docs", 100);
    l.record(p, at, node, ph, pm);
    let cover = l
        .covering_tombstone(Path::new("docs/a.txt"))
        .expect("child must be covered by parent tombstone");
    assert_eq!(cover.path, PathBuf::from("docs"));
    assert!(l.has_newer_than_prefix(Path::new("docs/a.txt"), 50));
    assert!(!l.has_newer_than_prefix(Path::new("docs/a.txt"), 150));
}

#[test]
fn covering_tombstone_prefers_nearest_ancestor() {
    let mut l = DeletionLedger::new();
    let (p, at, node, ph, pm) = tomb("docs", 100);
    l.record(p, at, node, ph, pm);
    let (p2, at2, node2, ph2, pm2) = tomb("docs/sub", 200);
    l.record(p2, at2, node2, ph2, pm2);
    let cover = l
        .covering_tombstone(Path::new("docs/sub/a.txt"))
        .expect("must find nearest cover");
    assert_eq!(cover.path, PathBuf::from("docs/sub"));
    assert_eq!(cover.deleted_at_ms, 200);
}

#[test]
fn covering_tombstone_exact_wins_and_miss_returns_none() {
    let mut l = DeletionLedger::new();
    let (p, at, node, ph, pm) = tomb("docs/a.txt", 100);
    l.record(p, at, node, ph, pm);
    let exact = l
        .covering_tombstone(Path::new("docs/a.txt"))
        .expect("exact match must be returned");
    assert_eq!(exact.path, PathBuf::from("docs/a.txt"));
    assert!(l.covering_tombstone(Path::new("other/b.txt")).is_none());
    assert!(!l.has_newer_than_prefix(Path::new("other/b.txt"), 0));
}


// ---- ledger load/save and live-action record tests ----

fn ledger_tomb(path: &str, at: u64) -> Tombstone {
    Tombstone::new(PathBuf::from(path), at, "node-a".to_string(), None, None)
}

#[test]
fn record_keeps_newest() {
    let mut l = DeletionLedger::new();
    l.record(PathBuf::from("a.txt"), 100, "n1".to_string(), None, None);
    l.record(PathBuf::from("a.txt"), 50, "n2".to_string(), None, None);
    assert_eq!(l.get(Path::new("a.txt")).unwrap().deleted_at_ms, 100);
    l.record(PathBuf::from("a.txt"), 200, "n2".to_string(), None, None);
    assert_eq!(l.get(Path::new("a.txt")).unwrap().deleted_at_ms, 200);
}

#[test]
fn has_newer_than_strict() {
    let mut l = DeletionLedger::new();
    assert!(!l.has_newer_than(Path::new("a.txt"), 10));
    l.record(PathBuf::from("a.txt"), 100, "n1".to_string(), None, None);
    assert!(l.has_newer_than(Path::new("a.txt"), 99));
    assert!(!l.has_newer_than(Path::new("a.txt"), 100));
    assert!(!l.has_newer_than(Path::new("a.txt"), 101));
}

#[test]
fn merge_remote_lww() {
    let mut local = DeletionLedger::new();
    local.record(PathBuf::from("a.txt"), 100, "n1".to_string(), None, None);
    let mut remote = HashMap::new();
    remote.insert(PathBuf::from("a.txt"), ledger_tomb("a.txt", 50));
    remote.insert(PathBuf::from("b.txt"), ledger_tomb("b.txt", 300));
    local.merge_remote(remote);
    assert_eq!(local.get(Path::new("a.txt")).unwrap().deleted_at_ms, 100);
    assert_eq!(local.get(Path::new("b.txt")).unwrap().deleted_at_ms, 300);
}

#[test]
fn prune_ttl() {
    let mut l = DeletionLedger::new();
    l.record(PathBuf::from("old.txt"), 0, "n".to_string(), None, None);
    l.record(
        PathBuf::from("new.txt"),
        1_000,
        "n".to_string(),
        None,
        None,
    );
    let removed = l.prune(1_000 + 10, 100);
    assert_eq!(removed, 1);
    assert!(l.get(Path::new("old.txt")).is_none());
    assert!(l.get(Path::new("new.txt")).is_some());
}

#[test]
fn remove_clears_tombstone() {
    let mut l = DeletionLedger::new();
    l.record(PathBuf::from("a.txt"), 5, "n".to_string(), None, None);
    assert!(l.remove(Path::new("a.txt")).is_some());
    assert!(!l.has_newer_than(Path::new("a.txt"), 0));
}

#[test]
fn save_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let mut l = DeletionLedger::new();
    l.record(
        PathBuf::from("a.txt"),
        123,
        "node-x".to_string(),
        Some("abc".to_string()),
        Some(100),
    );
    l.save_atomic(dir.path()).unwrap();
    let loaded = DeletionLedger::load(dir.path());
    let t = loaded.get(Path::new("a.txt")).unwrap();
    assert_eq!(t.deleted_at_ms, 123);
    assert_eq!(t.deleter_node, "node-x");
    assert_eq!(t.prev_hash.as_deref(), Some("abc"));
    assert_eq!(t.prev_mtime_ms, Some(100));
}

#[test]
fn load_missing_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let l = DeletionLedger::load(dir.path());
    assert!(l.is_empty());
}

#[test]
fn load_corrupt_backs_up_and_returns_empty() {
    let dir = tempfile::tempdir().unwrap();
    let bh = dir.path().join(LEDGER_DIR_NAME);
    std::fs::create_dir_all(&bh).unwrap();
    std::fs::write(bh.join(LEDGER_FILE_NAME), "{ not json").unwrap();
    let l = DeletionLedger::load(dir.path());
    assert!(l.is_empty());
    let backups: Vec<_> = std::fs::read_dir(&bh)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("deletion-ledger.corrupt-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
}

#[test]
fn now_ms_is_sane() {
    // Smoke-cover the clock helper (also guards against future removal).
    let t = now_ms();
    assert!(t > 1_700_000_000_000, "wall clock must be post-2023");
}


// ---- live-action (alive) record tests ----

fn p(s: &str) -> PathBuf {
    PathBuf::from(s)
}

#[test]
fn live_action_supersedes_older_tombstone() {
    let mut l = DeletionLedger::new();
    l.record(p("a.txt"), 100, "n".into(), None, None);
    assert!(l.record_alive(Path::new("a.txt"), 200));
    assert!(l.get(Path::new("a.txt")).is_none(), "tombstone at 100 is superseded by live 200");
    assert_eq!(l.alive_since(Path::new("a.txt")), 200);
}

#[test]
fn stale_tombstone_is_rejected_below_live_action() {
    let mut l = DeletionLedger::new();
    l.record_alive(Path::new("a.txt"), 200);
    l.record(p("a.txt"), 150, "n".into(), None, None);
    assert!(l.get(Path::new("a.txt")).is_none());
    l.record(p("a.txt"), 250, "n".into(), None, None);
    assert_eq!(l.get(Path::new("a.txt")).unwrap().deleted_at_ms, 250);
}

#[test]
fn stale_tombstone_is_rejected_when_merged_from_a_peer() {
    let mut l = DeletionLedger::new();
    l.record_alive(Path::new("a.txt"), 200);
    let mut remote = HashMap::new();
    remote.insert(
        p("a.txt"),
        Tombstone::new(p("a.txt"), 150, "peer".into(), None, None),
    );
    l.merge_remote(remote);
    assert!(l.get(Path::new("a.txt")).is_none());
}

#[test]
fn newer_ancestor_tombstone_still_covers_alive_child() {
    let mut l = DeletionLedger::new();
    l.record(p("docs"), 300, "n".into(), None, None);
    l.record_alive(Path::new("docs/a.txt"), 200);
    let cover = l
        .covering_tombstone(Path::new("docs/a.txt"))
        .expect("dir deleted after the child was recreated still covers it");
    assert_eq!(cover.path, p("docs"));
}

#[test]
fn older_ancestor_tombstone_does_not_cover_alive_child() {
    let mut l = DeletionLedger::new();
    l.record(p("docs"), 100, "n".into(), None, None);
    l.record_alive(Path::new("docs/a.txt"), 200);
    assert!(l.covering_tombstone(Path::new("docs/a.txt")).is_none());
    assert!(!l.has_newer_than_prefix(Path::new("docs/a.txt"), 150));
    // A sibling that was never recreated remains covered.
    assert!(l.covering_tombstone(Path::new("docs/b.txt")).is_some());
}

#[test]
fn record_alive_reports_change_only_when_state_changes() {
    let mut l = DeletionLedger::new();
    assert!(l.record_alive(Path::new("a.txt"), 10));
    assert!(!l.record_alive(Path::new("a.txt"), 5), "older action changes nothing");
    assert!(!l.record_alive(Path::new("a.txt"), 10), "same action changes nothing");
    assert!(l.record_alive(Path::new("a.txt"), 11));
    assert_eq!(l.alive_since(Path::new("a.txt")), 11);
}

#[test]
fn equal_stamp_tombstone_is_lifted_by_live_action() {
    let mut l = DeletionLedger::new();
    l.record(p("a.txt"), 300, "n".into(), None, None);
    l.record_alive(Path::new("a.txt"), 300);
    assert!(l.get(Path::new("a.txt")).is_none());
}

#[test]
fn alive_roundtrips_through_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let mut l = DeletionLedger::new();
    l.record_alive(Path::new("live.txt"), 777);
    l.record(p("gone.txt"), 500, "n".into(), None, None);
    l.save_atomic(dir.path()).unwrap();
    let loaded = DeletionLedger::load(dir.path());
    assert_eq!(loaded.alive_since(Path::new("live.txt")), 777);
    assert_eq!(loaded.get(Path::new("gone.txt")).unwrap().deleted_at_ms, 500);
}

#[test]
fn ledger_file_without_alive_key_loads() {
    let dir = tempfile::tempdir().unwrap();
    let bh = dir.path().join(".bh_filesync");
    std::fs::create_dir_all(&bh).unwrap();
    std::fs::write(
        bh.join("deletion-ledger.json"),
        r#"{"entries":{"old.txt":{"path":"old.txt","deleted_at_ms":42,"deleter_node":"n","prev_hash":null,"prev_mtime_ms":null}}}"#,
    )
    .unwrap();
    let loaded = DeletionLedger::load(dir.path());
    assert_eq!(loaded.get(Path::new("old.txt")).unwrap().deleted_at_ms, 42);
    assert_eq!(loaded.alive_since(Path::new("old.txt")), 0);
}

#[test]
fn prune_drops_expired_live_records_only() {
    let now = now_ms();
    let mut l = DeletionLedger::new();
    l.record_alive(Path::new("expired.txt"), now - DELETION_LEDGER_TTL_MS - 1_000);
    l.record_alive(Path::new("fresh.txt"), now - 1_000);
    let removed = l.prune(now, DELETION_LEDGER_TTL_MS);
    assert_eq!(removed, 1);
    assert_eq!(l.alive_since(Path::new("expired.txt")), 0);
    assert_eq!(l.alive_since(Path::new("fresh.txt")), now - 1_000);
}


// ---- ledger load fallbacks, prune TTL and origin helpers ----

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
