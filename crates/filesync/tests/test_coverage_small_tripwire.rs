//! Coverage for tripwire helpers: origin/decision parsing and Display,
//! hold-id fallbacks on re-detection, active path queries, and inbound
//! delete absorption (including resolution and matching directions).

use std::path::PathBuf;

use bytehive_filesync::tripwire::{
    HoldDecision, HoldOrigin, HoldRegistry,
};

#[test]
fn hold_origin_parse_display_and_as_str() {
    let cases = [
        (HoldOrigin::ServerRescan, "server-rescan"),
        (HoldOrigin::ClientRescan, "client-rescan"),
        (HoldOrigin::InboundLedger, "inbound-ledger"),
    ];
    for (origin, s) in cases {
        assert_eq!(origin.as_str(), s);
        assert_eq!(format!("{origin}"), s);
        assert_eq!(HoldOrigin::parse(s), Some(origin));
    }
    assert_eq!(HoldOrigin::parse("not-an-origin"), None);
    assert_eq!(HoldDecision::parse("confirm"), Some(HoldDecision::Confirm));
    assert_eq!(HoldDecision::parse("discard"), Some(HoldDecision::Discard));
    assert_eq!(HoldDecision::parse("maybe"), None);
}

#[test]
fn hold_registry_sample_fallbacks_and_queries() {
    let mut reg = HoldRegistry::new();
    let paths = vec![
        PathBuf::from("b"),
        PathBuf::from("a"),
        PathBuf::from("a"),
    ];

    // Empty paths/sample on first registration, then re-registering the same
    // id fills in missing paths and derives a sample from them.
    let first = reg
        .register_with_id(
            "h-empty",
            "s1",
            HoldOrigin::ServerRescan,
            vec![],
            10,
            vec![],
            None,
            None,
            None,
        )
        .clone();
    assert!(first.paths.is_empty());
    assert!(first.sample.is_empty());

    let second = reg
        .register_with_id(
            "h-empty",
            "s1",
            HoldOrigin::ServerRescan,
            paths.clone(),
            20,
            vec![],
            None,
            None,
            None,
        )
        .clone();
    assert_eq!(
        second.paths,
        vec![PathBuf::from("a"), PathBuf::from("b")]
    );
    assert_eq!(
        second.sample,
        vec![PathBuf::from("a"), PathBuf::from("b")]
    );
    assert_eq!(second.count, 20);
    assert_eq!(second.active_paths(), second.paths);

    // New id with empty sample derives sample from sorted paths.
    let inbound = reg
        .register_with_id(
            "h-in",
            "s1",
            HoldOrigin::InboundLedger,
            paths.clone(),
            2,
            vec![],
            Some("fp".into()),
            Some("node".into()),
            Some("user".into()),
        )
        .clone();
    assert_eq!(
        inbound.sample,
        vec![PathBuf::from("a"), PathBuf::from("b")]
    );
    assert_eq!(inbound.fingerprint.as_deref(), Some("fp"));
    assert_eq!(inbound.node_id.as_deref(), Some("node"));
    assert_eq!(inbound.bound_user.as_deref(), Some("user"));
    assert!(inbound.is_active());

    // Active paths union all active holds for the share (sorted/deduped).
    let active = reg.active_paths("s1");
    assert_eq!(active, vec![PathBuf::from("a"), PathBuf::from("b")]);
    let other_share = reg.active_paths("s2");
    assert!(other_share.is_empty());

    // Origin-specific query matches only that origin.
    assert_eq!(
        reg.active_paths_for_origin("s1", HoldOrigin::InboundLedger),
        vec![PathBuf::from("a"), PathBuf::from("b")]
    );
    assert!(reg
        .active_paths_for_origin("s1", HoldOrigin::ClientRescan)
        .is_empty());
    assert_eq!(
        reg.active_inbound_paths("s1"),
        vec![PathBuf::from("a"), PathBuf::from("b")]
    );

    // Resolving removes from active queries but keeps in list_all.
    assert!(reg
        .set_resolution("h-in", HoldDecision::Discard)
        .is_some());
    assert!(reg.active_inbound_paths("s1").is_empty());
    assert_eq!(reg.list_all("s1").len(), 2);
    assert_eq!(reg.list("s1").len(), 1, "only unresolved holds are active");
}

#[test]
fn absorb_inbound_delete_matches_children_and_ancestors() {
    let mut reg = HoldRegistry::new();
    reg.register_with_id(
        "h1",
        "s1",
        HoldOrigin::InboundLedger,
        vec![PathBuf::from("dir"), PathBuf::from("group/sub")],
        2,
        vec![],
        None,
        None,
        None,
    );
    // Different share and different origin must be ignored.
    reg.register_with_id(
        "h-other-share",
        "s2",
        HoldOrigin::InboundLedger,
        vec![PathBuf::from("dir")],
        1,
        vec![],
        None,
        None,
        None,
    );
    reg.register_with_id(
        "h-server",
        "s1",
        HoldOrigin::ServerRescan,
        vec![PathBuf::from("dir")],
        1,
        vec![],
        None,
        None,
        None,
    );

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

    let rec = reg.get("h1").unwrap();
    assert_eq!(rec.held_deletes.len(), 1);
    assert_eq!(
        rec.held_deletes[0],
        (
            vec![PathBuf::from("dir/a.txt"), PathBuf::from("group")],
            1234,
            "deleter-node".to_string()
        )
    );

    // A batch with no matching paths absorbs nothing.
    let none = reg.absorb_inbound_delete("s1", &[PathBuf::from("elsewhere")], 1, "d");
    assert!(none.is_empty());

    // Resolved holds no longer absorb deletes.
    reg.set_resolution("h1", HoldDecision::Confirm);
    let after = reg.absorb_inbound_delete("s1", &[PathBuf::from("dir/a.txt")], 2, "d");
    assert!(after.is_empty());
}
