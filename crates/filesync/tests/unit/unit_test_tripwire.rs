//! Tests for tripwire helpers: origin/decision parsing and Display,
//! server-generated hold ids, validation, dedup/delivery helpers, persistence,
//! active path queries, and inbound delete absorption.

use super::*;
use std::path::{Path, PathBuf};

fn paths(items: &[&str]) -> Vec<PathBuf> {
    items.iter().map(PathBuf::from).collect()
}

#[test]
fn hold_origin_parse_display_and_as_str() {
    let cases = [
        (HoldOrigin::ServerRescan, "server-rescan"),
        (HoldOrigin::ClientRescan, "client-rescan"),
        (HoldOrigin::InboundLedger, "inbound-ledger"),
        (HoldOrigin::LiveDelete, "live-delete"),
    ];
    for (origin, s) in cases {
        assert_eq!(origin.as_str(), s);
        assert_eq!(format!("{origin}"), s);
        assert_eq!(HoldOrigin::parse(s), Some(origin));
        // Serde uses the same kebab-case string.
        let json = serde_json::to_string(&origin).unwrap();
        assert_eq!(json, format!("\"{s}\""));
        let back: HoldOrigin = serde_json::from_str(&json).unwrap();
        assert_eq!(back, origin);
    }
    assert_eq!(HoldOrigin::parse("not-an-origin"), None);
    assert_eq!(HoldDecision::parse("confirm"), Some(HoldDecision::Confirm));
    assert_eq!(HoldDecision::parse("discard"), Some(HoldDecision::Discard));
    assert_eq!(HoldDecision::parse("maybe"), None);
}

#[test]
fn client_ref_is_deterministic_and_hold_ids_are_unique() {
    let a = paths(&["b", "a", "a"]);
    let b = paths(&["a", "b"]);
    assert_eq!(client_ref("s1", &a), client_ref("s1", &b));
    assert_ne!(client_ref("s1", &a), client_ref("s2", &a));
    assert_ne!(
        client_ref("s1", &a),
        client_ref("s1", &paths(&["a"]))
    );

    let h1 = new_hold_id("s1", HoldOrigin::ClientRescan, Some("fp"), 100);
    let h2 = new_hold_id("s1", HoldOrigin::ClientRescan, Some("fp"), 100);
    assert_ne!(h1, h2, "same timestamp must still get unique incident ids");
    assert!(h1.starts_with("client-rescan-"));
    assert_ne!(
        new_hold_id("s1", HoldOrigin::ClientRescan, Some("fp"), 101),
        h1
    );
    assert_ne!(
        new_hold_id("s1", HoldOrigin::ClientRescan, Some("fp2"), 100),
        h1
    );
}

#[test]
fn validate_client_report_rejects_bad_inputs() {
    let sample = paths(&["a", "b"]);
    assert!(validate_client_report("", 2, &sample).is_err());
    assert!(validate_client_report("   ", 2, &sample).is_err());
    assert!(validate_client_report(&"x".repeat(MAX_CLIENT_REF_CHARS + 1), 2, &sample).is_err());
    assert!(validate_client_report("bad\nref", 2, &sample).is_err());
    assert!(validate_client_report("ok", 0, &sample).is_err());
    assert!(validate_client_report("ok", MAX_REPORT_COUNT + 1, &sample).is_err());
    assert!(validate_client_report("ok", 1, &sample).is_err(), "count < sample");
    let too_many: Vec<PathBuf> = (0..=SAMPLE_MAX)
        .map(|i| PathBuf::from(format!("p{i}")))
        .collect();
    assert!(validate_client_report("ok", 100, &too_many).is_err());
    // Dedup/sort accepted as long as count covers the raw sample length.
    assert!(validate_client_report("ok", 2, &paths(&["b", "a", "a"])).is_err());
    let ok = validate_client_report("ok", 3, &paths(&["b", "a", "a"])).unwrap();
    assert_eq!(ok, paths(&["a", "b"]));
}

#[test]
fn hold_registry_registration_queries_and_resolution() {
    let mut reg = HoldRegistry::new();
    let p = paths(&["b", "a", "a"]);

    // Inbound registration with empty sample derives a sorted sample.
    let inbound = reg.register_inbound_hold(
        "s1",
        "fp",
        Some("node".into()),
        Some("user".into()),
        p.clone(),
        p.len() as u64,
        vec![],
        10,
    );
    assert_eq!(inbound.sample, paths(&["a", "b"]));
    assert_eq!(inbound.fingerprint.as_deref(), Some("fp"));
    assert_eq!(inbound.node_id.as_deref(), Some("node"));
    assert_eq!(inbound.bound_user.as_deref(), Some("user"));
    assert!(inbound.is_active());

    // Same share+fingerprint+paths re-detection reuses the active id.
    let again = reg.register_inbound_hold(
        "s1",
        "fp",
        None,
        None,
        p.clone(),
        5,
        vec![],
        11,
    );
    assert_eq!(again.hold_id, inbound.hold_id);
    assert_eq!(again.count, 5);
    assert_eq!(again.paths.len(), 2);

    // Another device gets a separate inbound hold.
    let other = reg.register_inbound_hold(
        "s1",
        "fp2",
        None,
        None,
        p.clone(),
        2,
        vec![],
        12,
    );
    assert_ne!(other.hold_id, inbound.hold_id);

    let active = reg.active_paths("s1");
    assert_eq!(active, paths(&["a", "b"]));
    assert_eq!(
        reg.active_paths_for_origin("s1", HoldOrigin::InboundLedger),
        paths(&["a", "b"])
    );
    assert!(reg
        .active_paths_for_origin("s1", HoldOrigin::ClientRescan)
        .is_empty());
    assert_eq!(reg.active_inbound_paths("s1"), paths(&["a", "b"]));
    assert!(reg.active_paths("s2").is_empty());

    // Resolving removes from active queries but keeps resolved-undelivered.
    assert!(reg.set_resolution(&other.hold_id, HoldDecision::Discard).is_some());
    let rec = reg.get(&other.hold_id).unwrap();
    assert!(!rec.is_active());
    assert!(rec.is_resolved_undelivered());
    assert!(rec.resolved_ms.is_some());
    assert!(reg.active_inbound_paths("s1").contains(&PathBuf::from("a")));
    assert_eq!(
        reg.resolved_undelivered("s1", "fp2").len(),
        1,
        "resolved undelivered listed for target device"
    );
    assert!(reg.resolved_undelivered("s1", "fp").is_empty());
    assert_eq!(reg.list_all("s1").len(), 2);
    assert_eq!(reg.list("s1").len(), 1, "only unresolved holds are active");

    // Marking delivered removes/expires it; delivered never listed.
    assert!(reg
        .mark_delivered_and_remove(&other.hold_id, 99)
        .is_some());
    assert!(reg.get(&other.hold_id).is_none());
    assert!(reg.resolved_undelivered("s1", "fp2").is_empty());
}

#[test]
fn register_client_report_dedup_cap_and_isolation() {
    let mut reg = HoldRegistry::new();
    let sample = paths(&["a", "b"]);
    let r1 = reg
        .register_client_report(
            "s1",
            "fp",
            Some("node".into()),
            Some("alice".into()),
            "pref",
            sample.clone(),
            10,
            1,
        )
        .unwrap();
    assert!(r1.hold_id.starts_with("client-rescan-"));
    assert_eq!(r1.client_ref.as_deref(), Some("pref"));
    assert_eq!(r1.count, 10);

    // Same device/share/client_ref reuses the active id and updates metadata.
    let r2 = reg
        .register_client_report(
            "s1",
            "fp",
            Some("node2".into()),
            Some("alice".into()),
            "pref",
            paths(&["a", "c"]),
            12,
            2,
        )
        .unwrap();
    assert_eq!(r2.hold_id, r1.hold_id);
    assert_eq!(r2.count, 12);
    assert_eq!(r2.paths, paths(&["a", "b", "c"]));
    assert_eq!(r2.node_id.as_deref(), Some("node2"));

    // Another device or share gets a different hold, never overwrites.
    let other_dev = reg
        .register_client_report("s1", "fp2", None, None, "pref", sample.clone(), 2, 3)
        .unwrap();
    assert_ne!(other_dev.hold_id, r1.hold_id);
    assert_eq!(other_dev.fingerprint.as_deref(), Some("fp2"));
    let other_share = reg
        .register_client_report("s2", "fp", None, None, "pref", sample.clone(), 2, 4)
        .unwrap();
    assert_ne!(other_share.hold_id, r1.hold_id);
    assert_eq!(reg.get(&r1.hold_id).unwrap().fingerprint.as_deref(), Some("fp"));

    // Per-device open cap across shares (r1 + other_share already count for
    // `fp`); re-report of an existing active hold still succeeds at the cap.
    for i in 0..(MAX_OPEN_HOLDS_PER_DEVICE - 2) {
        reg.register_client_report(
            "s1",
            "fp",
            None,
            None,
            &format!("cap-{i}"),
            sample.clone(),
            2,
            10 + i as u64,
        )
        .unwrap();
    }
    assert_eq!(
        reg.open_count_for_device("fp"),
        MAX_OPEN_HOLDS_PER_DEVICE
    );
    let err = reg
        .register_client_report("s1", "fp", None, None, "over-cap", sample.clone(), 2, 99)
        .unwrap_err();
    assert!(err.contains("limit"));
    // Existing active re-report is allowed at cap.
    reg.register_client_report("s1", "fp", None, None, "pref", sample.clone(), 2, 100)
        .unwrap();
    // Resolved+delivered frees the cap.
    reg.mark_delivered_and_remove(&r1.hold_id, 101);
    reg.register_client_report("s1", "fp", None, None, "over-cap", sample, 2, 102)
        .unwrap();
}

#[test]
fn server_hold_dedup_and_later_incident_gets_new_id() {
    let mut reg = HoldRegistry::new();
    let p = paths(&["a", "b"]);
    let r1 = reg.register_server_hold("s1", p.clone(), 2, vec![], 10);
    let r2 = reg.register_server_hold("s1", paths(&["b", "a"]), 2, vec![], 11);
    assert_eq!(r1.hold_id, r2.hold_id, "active same-paths re-detection reuses id");
    reg.set_resolution(&r1.hold_id, HoldDecision::Confirm);
    // Undelivered target still has no fingerprint; mark delivered/remove.
    reg.mark_delivered_and_remove(&r1.hold_id, 12);
    let r3 = reg.register_server_hold("s1", p, 2, vec![], 13);
    assert_ne!(r3.hold_id, r1.hold_id, "later incident gets a fresh id");
    let other = reg.register_server_hold("s2", paths(&["a"]), 1, vec![], 14);
    assert_ne!(other.hold_id, r3.hold_id);
}

#[test]
fn absorb_inbound_delete_matches_children_and_ancestors() {
    let mut reg = HoldRegistry::new();
    let h1 = reg.register_inbound_hold(
        "s1",
        "fp",
        None,
        None,
        paths(&["dir", "group/sub"]),
        2,
        vec![],
        1,
    );
    let h_other_share = reg.register_inbound_hold(
        "s2",
        "fp",
        None,
        None,
        paths(&["dir"]),
        1,
        vec![],
        2,
    );
    let h_server = reg.register_server_hold("s1", paths(&["dir"]), 1, vec![], 3);

    let absorbed = reg.absorb_inbound_delete(
        "s1",
        &[
            PathBuf::from("dir/a.txt"),     // child of held "dir"
            PathBuf::from("group"),         // ancestor of held "group/sub"
            PathBuf::from("unrelated.txt"), // no match
        ],
        1234,
        "deleter-node",
    );
    assert_eq!(
        absorbed,
        vec![PathBuf::from("dir/a.txt"), PathBuf::from("group")]
    );

    let rec = reg.get(&h1.hold_id).unwrap();
    assert_eq!(rec.held_deletes.len(), 1);
    assert_eq!(
        rec.held_deletes[0],
        (
            vec![PathBuf::from("dir/a.txt"), PathBuf::from("group")],
            1234,
            "deleter-node".to_string()
        )
    );
    assert!(rec.paths.contains(&PathBuf::from("dir/a.txt")));
    assert!(rec.paths.contains(&PathBuf::from("group")));
    assert_eq!(rec.count, 4);
    assert_eq!(rec.paths.len(), 4);
    // Other share / other origin untouched.
    assert!(reg.get(&h_other_share.hold_id).unwrap().held_deletes.is_empty());
    assert!(reg.get(&h_server.hold_id).unwrap().held_deletes.is_empty());

    // A batch with no matching paths absorbs nothing.
    let none = reg.absorb_inbound_delete("s1", &[PathBuf::from("elsewhere")], 1, "d");
    assert!(none.is_empty());

    // Resolved holds no longer absorb deletes.
    reg.set_resolution(&h1.hold_id, HoldDecision::Confirm);
    let after = reg.absorb_inbound_delete("s1", &[PathBuf::from("dir/a.txt")], 2, "d");
    assert!(after.is_empty());
}

fn make_root(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bh_holds_{label}_{:x}",
        crate::timestamp_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn holds_persistence_roundtrip_filters_and_corrupt_backup() {
    let root = make_root("roundtrip");
    assert!(load_share(&root, "s1").unwrap().is_empty(), "missing => empty");

    let mut reg = HoldRegistry::new();
    let active = reg.register_server_hold("s1", paths(&["a"]), 1, vec![], 1);
    let resolved = reg
        .register_client_report("s1", "fp", None, None, "cref", paths(&["b"]), 1, 2)
        .unwrap();
    reg.set_resolution(&resolved.hold_id, HoldDecision::Discard);
    let delivered = reg
        .register_client_report("s1", "fp2", None, None, "cref2", paths(&["c"]), 1, 3)
        .unwrap();
    reg.mark_delivered(&delivered.hold_id, 4);
    let other_share = reg.register_server_hold("s2", paths(&["d"]), 1, vec![], 5);

    let records = reg.persist_records("s1");
    assert_eq!(records.len(), 2, "delivered filtered from snapshot");
    save_share(&root, "s1", &records).unwrap();

    let loaded = load_share(&root, "s1").unwrap();
    assert_eq!(loaded.len(), 2);
    assert!(loaded.iter().any(|h| h.hold_id == active.hold_id && h.is_active()));
    let loaded_res = loaded
        .iter()
        .find(|h| h.hold_id == resolved.hold_id)
        .unwrap();
    assert!(loaded_res.is_resolved_undelivered());
    assert_eq!(loaded_res.client_ref.as_deref(), Some("cref"));
    assert!(loaded_res.resolved_ms.is_some());
    // Delivered record is not restored.
    assert!(!loaded.iter().any(|h| h.hold_id == delivered.hold_id));
    // Other share filter.
    assert!(load_share(&root, "s2").unwrap().is_empty());

    // Restore into a fresh registry.
    let mut restored = HoldRegistry::new();
    restored.restore_share("s1", loaded);
    assert_eq!(restored.list("s1").len(), 1);
    assert_eq!(restored.resolved_undelivered("s1", "fp").len(), 1);
    let _ = other_share;

    // Corrupt file: error returned, primary untouched, backup copy created.
    let bad_root = make_root("corrupt");
    let safe = bytehive_core::safefs::SafeRoot::open(&bad_root).unwrap();
    let bh = bytehive_core::safefs::RelPath::parse(".bh_filesync").unwrap();
    safe.create_dir_all(&bh).unwrap();
    let bad_rel = bytehive_core::safefs::RelPath::parse(".bh_filesync/holds.json").unwrap();
    safe.write_atomic(&bad_rel, b"{not json").unwrap();
    let err = load_share(&bad_root, "s1").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    // Original bytes still present.
    let original = std::fs::read(bad_root.join(".bh_filesync/holds.json")).unwrap();
    assert_eq!(original, b"{not json");
    // Forensic backup exists.
    let backups: Vec<_> = std::fs::read_dir(bad_root.join(".bh_filesync"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("holds.json.corrupt-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(std::fs::read(backups[0].path()).unwrap(), b"{not json");
}

#[test]
fn delete_window_distinct_counting_expiry_and_isolation() {
    let mut windows = DeleteWindowTable::new();
    let p = |s: &str| PathBuf::from(s);
    // Distinct counting: duplicates within the window count once.
    assert_eq!(
        windows.record_paths("s1", "fp1", &[p("a"), p("b"), p("a")], 1_000),
        2
    );
    assert_eq!(
        windows.record_paths("s1", "fp1", &[p("b")], 2_000),
        2
    );
    assert_eq!(
        windows.count_with("s1", "fp1", &[p("b"), p("c"), p("c")]),
        3
    );
    assert_eq!(
        windows.record_paths("s1", "fp1", &[p("c")], 3_000),
        3
    );

    // Per-share / per-device isolation: same path elsewhere is distinct.
    assert_eq!(windows.record_paths("s1", "fp2", &[p("a")], 1_000), 1);
    assert_eq!(windows.record_paths("s2", "fp1", &[p("a")], 1_000), 1);
    assert_eq!(windows.distinct_count("s1", "fp1"), 3);
    assert_eq!(windows.distinct_count("s1", "fp2"), 1);
    assert_eq!(windows.distinct_count("s2", "fp1"), 1);

    // Expiry: entries older than LIVE_DELETE_WINDOW_MS are pruned, fresh kept.
    // At exactly one window old entries are not yet "older than"; +1ms drops.
    windows.prune(1_000 + LIVE_DELETE_WINDOW_MS);
    assert_eq!(windows.distinct_count("s1", "fp2"), 1, "exactly window old kept");
    assert_eq!(windows.distinct_count("s1", "fp1"), 3);
    windows.prune(1_001 + LIVE_DELETE_WINDOW_MS);
    assert_eq!(windows.distinct_count("s1", "fp2"), 0, "older than window expired");
    assert_eq!(windows.distinct_count("s1", "fp1"), 1, "only c (3_000) remains");
    assert_eq!(windows.distinct_count("s2", "fp1"), 0);
    // Re-recording an expired path counts again.
    assert_eq!(
        windows.record_paths("s1", "fp1", &[p("a")], 1_001 + LIVE_DELETE_WINDOW_MS),
        2
    );

    // take_paths returns sorted paths and clears only that key.
    let taken = windows.take_paths("s1", "fp1");
    assert_eq!(taken, vec![p("a"), p("c")]);
    assert_eq!(windows.distinct_count("s1", "fp1"), 0);
    assert!(windows.take_paths("s1", "fp1").is_empty());

    // clear / prune / clear_share cleanup.
    windows.record_paths("s1", "fp2", &[p("x")], 5_000);
    windows.record_paths("s2", "fp1", &[p("y")], 5_000);
    windows.clear("s1", "fp2");
    assert_eq!(windows.distinct_count("s1", "fp2"), 0);
    windows.clear_share("s2");
    assert!(windows.is_empty() || windows.distinct_count("s2", "fp1") == 0);
    windows.prune(u64::MAX / 2);
    assert!(windows.is_empty());
}

#[test]
fn delete_window_prune_all_expired_drops_idle_device_windows() {
    let mut windows = DeleteWindowTable::new();
    let p = |s: &str| PathBuf::from(s);
    windows.record_paths("s1", "fp1", &[p("old")], 100);
    // s2 recorded later; prune at 100+WINDOW+1 drops s1 and keeps s2.
    windows.record_paths("s2", "fp2", &[p("fresh")], 200);
    let removed = windows.prune_all_expired(100 + LIVE_DELETE_WINDOW_MS + 1);
    assert_eq!(removed, 1, "only the idle device's stale entry removed");
    assert_eq!(windows.distinct_count("s1", "fp1"), 0);
    assert_eq!(windows.distinct_count("s2", "fp2"), 1);
    // Pruning all expired later drops the remaining device window key.
    assert_eq!(windows.prune_all_expired(200 + LIVE_DELETE_WINDOW_MS + 1), 1);
    assert!(windows.is_empty(), "empty idle windows must be dropped");
}

#[test]
fn delete_window_cap_evicts_oldest_and_never_exceeds_cap() {
    let mut windows = DeleteWindowTable::new();
    // Seed an oldest entry that must be evicted first once the cap is hit.
    windows.record_paths("s1", "fp", &[PathBuf::from("old")], 100);
    let many: Vec<PathBuf> = (0..MAX_WINDOW_PATHS_PER_DEVICE)
        .map(|i| PathBuf::from(format!("p{i:05}")))
        .collect();
    let count = windows.record_paths("s1", "fp", &many, 200);
    assert_eq!(count, MAX_WINDOW_PATHS_PER_DEVICE);
    let paths = windows.take_paths("s1", "fp");
    assert_eq!(paths.len(), MAX_WINDOW_PATHS_PER_DEVICE);
    assert!(!paths.contains(&PathBuf::from("old")), "oldest evicted");
    assert!(paths.contains(&PathBuf::from("p00000")));
    // Another new path evicts the oldest remaining (all timestamp 200; path
    // tie-break picks p00000) and keeps the length capped.
    windows.record_paths("s1", "fp", &many, 200);
    assert_eq!(
        windows.record_paths("s1", "fp", &[PathBuf::from("newest")], 300),
        MAX_WINDOW_PATHS_PER_DEVICE
    );
    let paths = windows.take_paths("s1", "fp");
    assert!(paths.contains(&PathBuf::from("newest")));
    assert!(!paths.contains(&PathBuf::from("p00000")));
    assert_eq!(paths.len(), MAX_WINDOW_PATHS_PER_DEVICE);
}

#[test]
fn live_delete_hold_registration_absorb_and_resolution_helpers() {
    let mut reg = HoldRegistry::new();
    let p = |s: &str| PathBuf::from(s);
    let batch = vec![p("a"), p("b")];
    let rec = reg.register_live_delete_hold(
        "s1",
        "fp",
        Some("node".into()),
        Some("alice".into()),
        batch.clone(),
        2,
        vec![],
        vec![(batch.clone(), 100, "node".into())],
        500,
    );
    assert_eq!(rec.origin, HoldOrigin::LiveDelete);
    assert!(rec.hold_id.starts_with("live-delete-"));
    assert_eq!(rec.fingerprint.as_deref(), Some("fp"));
    assert_eq!(rec.bound_user.as_deref(), Some("alice"));
    assert_eq!(rec.count, 2);
    assert_eq!(rec.paths, vec![p("a"), p("b")]);
    assert_eq!(rec.sample, vec![p("a"), p("b")]);
    assert_eq!(rec.held_deletes.len(), 1);
    assert!(rec.is_active());

    // Same device active lookup finds it.
    assert_eq!(
        reg.find_active_live_delete_hold("s1", "fp")
            .map(|h| h.hold_id.clone()),
        Some(rec.hold_id.clone())
    );
    assert!(reg.find_active_live_delete_hold("s1", "fp2").is_none());

    // Subsequent new paths extend paths/count/sample and append held_deletes.
    let updated = reg
        .absorb_live_delete(&rec.hold_id, &[p("c")], 200, "node")
        .unwrap();
    assert_eq!(updated.paths, vec![p("a"), p("b"), p("c")]);
    assert_eq!(updated.count, 3);
    assert_eq!(updated.sample, vec![p("a"), p("b"), p("c")]);
    assert_eq!(updated.held_deletes.len(), 2);
    assert_eq!(updated.held_deletes[1], (vec![p("c")], 200, "node".to_string()));

    // Resent/duplicate paths are deduped (no growth / no duplicate batch).
    let dup = reg
        .absorb_live_delete(&rec.hold_id, &[p("a"), p("b")], 300, "node")
        .unwrap();
    assert_eq!(dup.paths.len(), 3);
    assert_eq!(dup.count, 3);
    assert_eq!(dup.held_deletes.len(), 2);

    // Different device gets its own hold with generated id.
    let other = reg.register_live_delete_hold(
        "s1",
        "fp2",
        None,
        None,
        vec![p("a")],
        1,
        vec![],
        vec![(vec![p("a")], 100, "node".into())],
        600,
    );
    assert_ne!(other.hold_id, rec.hold_id);
    assert_eq!(other.count, 1);

    // Persistence roundtrip keeps active LiveDelete holds + held_deletes.
    let root = make_root("livedelete_roundtrip");
    let records = reg.persist_records("s1");
    save_share(&root, "s1", &records).unwrap();
    let loaded = load_share(&root, "s1").unwrap();
    let l = loaded
        .iter()
        .find(|h| h.hold_id == rec.hold_id)
        .expect("live delete hold persisted");
    assert_eq!(l.origin, HoldOrigin::LiveDelete);
    assert_eq!(l.held_deletes.len(), 2);
    assert_eq!(l.held_deletes[0].1, 100);
    let mut restored = HoldRegistry::new();
    restored.restore_share("s1", loaded);
    let absorbed = restored
        .absorb_live_delete(&rec.hold_id, &[p("d")], 400, "node")
        .unwrap();
    assert_eq!(absorbed.held_deletes.len(), 3);
    assert!(absorbed.paths.contains(&p("d")));
}

#[test]
fn persisted_holds_missing_fields_default() {
    let json = br#"{"holds":[]}"#;
    let p: PersistedHolds = serde_json::from_slice(json).unwrap();
    assert_eq!(p.version, HOLDS_FILE_VERSION);
    assert!(p.share_id.is_empty());
    assert!(p.holds.is_empty());
    // Record additive fields default when omitted (older files / forward compat).
    let rec_json = r#"{
        "hold_id":"h", "share_id":"s1", "origin":"server-rescan",
        "count":1, "paths":["a"], "sample":["a"],
        "fingerprint":null, "node_id":null, "bound_user":null,
        "created_ms":1, "resolution":null,
        "ledger_entries":[], "held_deletes":[]
    }"#;
    let rec: HoldRecord = serde_json::from_str(rec_json).unwrap();
    assert!(rec.client_ref.is_none());
    assert!(rec.resolved_ms.is_none());
    assert!(rec.delivered_ms.is_none());
    assert!(rec.is_active());
    let _ = Path::new("");
}
