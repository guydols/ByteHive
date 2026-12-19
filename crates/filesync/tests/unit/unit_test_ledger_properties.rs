//! Proptest sequence properties for the deletion ledger.
//!
//! Exercises arbitrary operation sequences over a small fixed path universe
//! to check the documented `DeletionLedger` invariants, plus the
//! `merge_remote` idempotence and `forget_under` prefix semantics.

use super::*;
use proptest::prelude::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const PATHS: &[&str] = &["a", "a/b", "a/b/c", "x", "x/y", "z.txt"];
const QUERY_PATHS: &[&str] = &[
    "a",
    "a/b",
    "a/b/c",
    "a/b/c/d",
    "x",
    "x/y",
    "x/y/z",
    "z.txt",
    "unrelated/q",
];
const MAX_STAMP: u64 = 1_000;

fn path_strategy() -> impl Strategy<Value = PathBuf> {
    (0..PATHS.len()).prop_map(|i| PathBuf::from(PATHS[i]))
}

fn query_strategy() -> impl Strategy<Value = PathBuf> {
    (0..QUERY_PATHS.len()).prop_map(|i| PathBuf::from(QUERY_PATHS[i]))
}

#[derive(Debug, Clone)]
enum Op {
    Record {
        path: PathBuf,
        stamp: u64,
        deleter: String,
    },
    RecordAlive {
        path: PathBuf,
        stamp: u64,
    },
    MergeRemote {
        path: PathBuf,
        stamp: u64,
    },
    Prune {
        now: u64,
        ttl: u64,
    },
    ForgetUnder {
        prefix: PathBuf,
    },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        // Tombstone stamps start at 1: a stamp of 0 cannot satisfy the
        // documented strict invariant (deleted_at_ms > alive_since) when no
        // live record exists.
        (path_strategy(), 1u64..=MAX_STAMP, 0u8..3).prop_map(|(path, stamp, deleter)| {
            Op::Record {
                path,
                stamp,
                deleter: format!("peer-{deleter}"),
            }
        }),
        (path_strategy(), 0u64..=MAX_STAMP)
            .prop_map(|(path, stamp)| Op::RecordAlive { path, stamp }),
        (path_strategy(), 1u64..=MAX_STAMP)
            .prop_map(|(path, stamp)| Op::MergeRemote { path, stamp }),
        (0u64..=MAX_STAMP, 0u64..=MAX_STAMP)
            .prop_map(|(now, ttl)| Op::Prune { now, ttl }),
        path_strategy().prop_map(|prefix| Op::ForgetUnder { prefix }),
    ]
}

fn apply_op(ledger: &mut DeletionLedger, op: &Op) {
    match op {
        Op::Record {
            path,
            stamp,
            deleter,
        } => {
            ledger.record(path.clone(), *stamp, deleter.clone(), None, None);
        }
        Op::RecordAlive { path, stamp } => {
            ledger.record_alive(path, *stamp);
        }
        Op::MergeRemote { path, stamp } => {
            let tomb = Tombstone::new(
                path.clone(),
                *stamp,
                "remote-peer".to_string(),
                None,
                None,
            );
            let mut remote = HashMap::new();
            remote.insert(path.clone(), tomb);
            ledger.merge_remote(remote);
        }
        Op::Prune { now, ttl } => {
            ledger.prune(*now, *ttl);
        }
        Op::ForgetUnder { prefix } => {
            ledger.forget_under(prefix);
        }
    }
}

fn is_at_or_under(path: &Path, prefix: &Path) -> bool {
    path == prefix || path.starts_with(prefix)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn operation_sequences_preserve_invariants(
        ops in prop::collection::vec(op_strategy(), 0..=30)
    ) {
        let mut ledger = DeletionLedger::new();
        for op in &ops {
            if let Op::RecordAlive { path, stamp } = op {
                let before = ledger.clone();
                let changed = ledger.record_alive(path, *stamp);
                if *stamp == 0 {
                    prop_assert!(!changed, "record_alive(_, 0) must report no change");
                    prop_assert_eq!(&ledger.entries, &before.entries);
                    prop_assert_eq!(&ledger.alive, &before.alive);
                } else if changed {
                    prop_assert!(
                        ledger.alive_since(path) >= *stamp,
                        "record_alive({:?}, {}) returned true but alive_since = {}",
                        path,
                        *stamp,
                        ledger.alive_since(path)
                    );
                }
            } else {
                apply_op(&mut ledger, op);
            }

            for (path, tomb) in &ledger.entries {
                prop_assert!(
                    tomb.deleted_at_ms > ledger.alive_since(path),
                    "tombstone at {:?} with stamp {} is not newer than alive record {}",
                    path,
                    tomb.deleted_at_ms,
                    ledger.alive_since(path)
                );
            }
        }
    }

    #[test]
    fn covering_tombstone_respects_alive_floor_and_prefix(
        ops in prop::collection::vec(op_strategy(), 0..=20),
        query in query_strategy(),
    ) {
        let mut ledger = DeletionLedger::new();
        for op in &ops {
            apply_op(&mut ledger, op);
        }

        if let Some(tomb) = ledger.covering_tombstone(&query) {
            prop_assert!(
                tomb.deleted_at_ms > ledger.alive_since(&query),
                "covering tombstone at {:?} stamp {} is not newer than alive record {} for query {:?}",
                tomb.path,
                tomb.deleted_at_ms,
                ledger.alive_since(&query),
                query
            );
            prop_assert!(
                query.starts_with(&tomb.path),
                "covering tombstone path {:?} is not an ancestor of query {:?}",
                tomb.path,
                query
            );
        }
    }

    #[test]
    fn merge_remote_is_idempotent(
        ops in prop::collection::vec(op_strategy(), 0..=20),
        remote_stamps in prop::collection::hash_map(path_strategy(), 1u64..=MAX_STAMP, 0..=6),
    ) {
        let mut ledger = DeletionLedger::new();
        for op in &ops {
            apply_op(&mut ledger, op);
        }
        let remote: HashMap<PathBuf, Tombstone> = remote_stamps
            .into_iter()
            .map(|(path, stamp)| {
                let tomb = Tombstone::new(
                    path.clone(),
                    stamp,
                    "remote-peer".to_string(),
                    None,
                    None,
                );
                (path, tomb)
            })
            .collect();

        ledger.merge_remote(remote.clone());
        let entries_after_first = ledger.entries.clone();
        let alive_after_first = ledger.alive.clone();

        ledger.merge_remote(remote);

        prop_assert_eq!(&ledger.entries, &entries_after_first);
        prop_assert_eq!(&ledger.alive, &alive_after_first);
    }

    #[test]
    fn forget_under_removes_prefix_and_is_idempotent(
        ops in prop::collection::vec(op_strategy(), 0..=20),
        prefix in path_strategy(),
    ) {
        let mut ledger = DeletionLedger::new();
        for op in &ops {
            apply_op(&mut ledger, op);
        }
        let entries_before = ledger.entries.clone();
        let alive_before = ledger.alive.clone();

        let expected_removed = entries_before
            .keys()
            .filter(|p| is_at_or_under(p.as_path(), &prefix))
            .count()
            + alive_before
                .keys()
                .filter(|p| is_at_or_under(p.as_path(), &prefix))
                .count();

        let removed = ledger.forget_under(&prefix);
        prop_assert_eq!(removed, expected_removed);

        for (path, tomb) in &entries_before {
            if is_at_or_under(path.as_path(), &prefix) {
                prop_assert!(
                    !ledger.entries.contains_key(path),
                    "forget_under({:?}) left tombstone at {:?}",
                    prefix,
                    path
                );
            } else {
                prop_assert_eq!(
                    ledger.entries.get(path),
                    Some(tomb),
                    "forget_under({:?}) changed tombstone outside prefix at {:?}",
                    prefix,
                    path
                );
            }
        }
        for (path, alive) in &alive_before {
            if is_at_or_under(path.as_path(), &prefix) {
                prop_assert!(
                    !ledger.alive.contains_key(path),
                    "forget_under({:?}) left alive record at {:?}",
                    prefix,
                    path
                );
            } else {
                prop_assert_eq!(
                    ledger.alive.get(path),
                    Some(alive),
                    "forget_under({:?}) changed alive record outside prefix at {:?}",
                    prefix,
                    path
                );
            }
        }

        let entries_after = ledger.entries.clone();
        let alive_after = ledger.alive.clone();
        prop_assert_eq!(ledger.forget_under(&prefix), 0);
        prop_assert_eq!(&ledger.entries, &entries_after);
        prop_assert_eq!(&ledger.alive, &alive_after);
    }
}
