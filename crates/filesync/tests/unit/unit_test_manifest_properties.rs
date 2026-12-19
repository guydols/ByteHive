//! Proptest properties for manifest/protocol serialization round-trips and
//! the pure manifest-diff/send/hash semantics in `manifest.rs`.

use super::*;
use crate::protocol::{FileMetadata, Manifest};
use proptest::array::uniform32;
use proptest::prelude::*;
use std::collections::HashSet;
use std::path::PathBuf;

const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

fn safe_char() -> impl Strategy<Value = char> {
    (0usize..SAFE_CHARS.len()).prop_map(|i| SAFE_CHARS[i] as char)
}

fn safe_word() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_char(), 1..=10).prop_map(|cs| cs.into_iter().collect())
}

fn path_strategy() -> impl Strategy<Value = PathBuf> {
    prop::collection::vec(safe_word(), 1..=3).prop_map(|parts| PathBuf::from(parts.join("/")))
}

fn metadata_strategy() -> impl Strategy<Value = FileMetadata> {
    (
        path_strategy(),
        0u64..=1_000_000,
        uniform32(any::<u8>()),
        any::<u64>(),
        any::<u64>(),
        any::<bool>(),
    )
        .prop_map(
            |(rel_path, size, hash, modified_ms, change_sequence, is_dir)| FileMetadata {
                rel_path,
                size,
                hash,
                modified_ms,
                change_sequence,
                is_dir,
            },
        )
}

fn manifest_strategy() -> impl Strategy<Value = Manifest> {
    (
        prop::collection::hash_map(
            path_strategy(),
            (
                0u64..=1_000_000,
                uniform32(any::<u8>()),
                any::<u64>(),
                any::<u64>(),
                any::<bool>(),
            ),
            0..=4,
        ),
        safe_word(),
    )
        .prop_map(|(entries, node_id)| {
            let files = entries
                .into_iter()
                .map(|(path, (size, hash, modified_ms, change_sequence, is_dir))| {
                    let meta = FileMetadata {
                        rel_path: path.clone(),
                        size,
                        hash,
                        modified_ms,
                        change_sequence,
                        is_dir,
                    };
                    (path, meta)
                })
                .collect();
            Manifest { files, node_id }
        })
}

fn assert_metadata_eq(a: &FileMetadata, b: &FileMetadata) {
    assert_eq!(a.rel_path, b.rel_path);
    assert_eq!(a.size, b.size);
    assert_eq!(a.hash, b.hash);
    assert_eq!(a.modified_ms, b.modified_ms);
    assert_eq!(a.change_sequence, b.change_sequence);
    assert_eq!(a.is_dir, b.is_dir);
}

fn assert_manifest_eq(a: &Manifest, b: &Manifest) {
    assert_eq!(a.node_id, b.node_id);
    assert_eq!(a.files.len(), b.files.len());
    for (path, a_meta) in &a.files {
        let b_meta = b.files.get(path).expect("manifest round-trip lost an entry");
        assert_metadata_eq(a_meta, b_meta);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn file_metadata_json_roundtrip(meta in metadata_strategy()) {
        let encoded = serde_json::to_string(&meta).expect("encode FileMetadata");
        let decoded: FileMetadata = serde_json::from_str(&encoded).expect("decode FileMetadata");
        assert_metadata_eq(&meta, &decoded);
    }

    #[test]
    fn manifest_json_roundtrip(manifest in manifest_strategy()) {
        let encoded = serde_json::to_string(&manifest).expect("encode Manifest");
        let decoded: Manifest = serde_json::from_str(&encoded).expect("decode Manifest");
        assert_manifest_eq(&manifest, &decoded);

        let original_value: serde_json::Value =
            serde_json::from_str(&encoded).expect("parse encoded manifest");
        let decoded_value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&decoded).expect("re-encode Manifest"))
                .expect("parse re-encoded manifest");
        prop_assert_eq!(original_value, decoded_value);
    }

    #[test]
    fn hash_file_tiered_matches_blake3_and_is_deterministic(
        content in prop::collection::vec(any::<u8>(), 0..=4096),
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("blob.bin");
        std::fs::write(&path, &content).expect("write temp file");

        let (size, hash) = hash_file_tiered(&path).expect("hash_file_tiered");
        let (size_again, hash_again) = hash_file_tiered(&path).expect("hash_file_tiered again");
        let expected: [u8; 32] = blake3::hash(&content).into();

        prop_assert_eq!(size, content.len() as u64);
        prop_assert_eq!(hash, expected);
        prop_assert_eq!((size, hash), (size_again, hash_again));
    }

    #[test]
    fn compute_send_list_is_subset_of_local_and_hash_driven(
        local in manifest_strategy(),
        remote in manifest_strategy(),
        is_server in any::<bool>(),
    ) {
        let send = compute_send_list(&local, &remote, is_server);
        let unique: HashSet<_> = send.iter().cloned().collect();
        prop_assert_eq!(unique.len(), send.len(), "send list must not contain duplicates");

        for path in &send {
            let lm = local
                .files
                .get(path)
                .expect("send list entry must exist in local manifest");
            if let Some(rm) = remote.files.get(path) {
                prop_assert_ne!(lm.hash, rm.hash, "equal hashes must not be sent");
                let wins_tie = lm.modified_ms == rm.modified_ms && is_server;
                prop_assert!(
                    lm.modified_ms > rm.modified_ms || wins_tie,
                    "send entry must be strictly newer or a server tie-break"
                );
            }
        }

        for (path, lm) in &local.files {
            let eligible = match remote.files.get(path) {
                None => true,
                Some(rm) => {
                    lm.hash != rm.hash
                        && (lm.modified_ms > rm.modified_ms
                            || (lm.modified_ms == rm.modified_ms && is_server))
                }
            };
            prop_assert_eq!(send.contains(path), eligible);
        }

        prop_assert!(compute_send_list(&local, &local, is_server).is_empty());
    }

    #[test]
    fn diff_manifests_partitions_changes(
        old in manifest_strategy(),
        new in manifest_strategy(),
    ) {
        let (changed, deleted) = diff_manifests(&old, &new);
        let changed_set: HashSet<_> = changed.iter().cloned().collect();
        let deleted_set: HashSet<_> = deleted.iter().cloned().collect();

        prop_assert_eq!(changed_set.len(), changed.len());
        prop_assert_eq!(deleted_set.len(), deleted.len());

        for path in &changed {
            let nm = new
                .files
                .get(path)
                .expect("changed path must exist in new manifest");
            match old.files.get(path) {
                None => {}
                Some(om) => prop_assert_ne!(om.hash, nm.hash),
            }
        }
        for path in &deleted {
            prop_assert!(old.files.contains_key(path));
            prop_assert!(!new.files.contains_key(path));
        }
        for (path, nm) in &new.files {
            let is_changed = match old.files.get(path) {
                None => true,
                Some(om) => om.hash != nm.hash,
            };
            prop_assert_eq!(changed_set.contains(path), is_changed);
        }

        let (same_changed, same_deleted) = diff_manifests(&old, &old);
        prop_assert!(same_changed.is_empty());
        prop_assert!(same_deleted.is_empty());
    }

    #[test]
    fn filter_resurrected_without_ledger_passes_through(
        manifest in manifest_strategy(),
        extra in path_strategy(),
    ) {
        let mut list: Vec<PathBuf> = manifest.files.keys().cloned().collect();
        list.push(extra);
        let (to_send, resurrected) = filter_resurrected(list.clone(), &manifest, None);
        prop_assert_eq!(to_send, list);
        prop_assert!(resurrected.is_empty());
    }

    #[test]
    fn filter_resurrected_outputs_are_order_preserving_subsets(
        manifest in manifest_strategy(),
        stamp in 0u64..=1_000_000,
    ) {
        let mut ledger = DeletionLedger::new();
        for path in manifest.files.keys() {
            ledger.record(path.clone(), stamp, "peer".to_string(), None, None);
        }
        let list: Vec<PathBuf> = manifest.files.keys().cloned().collect();
        let (to_send, resurrected) = filter_resurrected(list.clone(), &manifest, Some(&ledger));

        let mut cursor = 0usize;
        for path in &to_send {
            while cursor < list.len() && &list[cursor] != path {
                cursor += 1;
            }
            prop_assert!(cursor < list.len(), "to_send path was not in input list");
            cursor += 1;
        }

        let to_send_set: HashSet<_> = to_send.iter().cloned().collect();
        let resurrected_set: HashSet<_> = resurrected.iter().cloned().collect();
        prop_assert_eq!(resurrected_set.len(), resurrected.len());
        for path in &resurrected {
            prop_assert!(to_send_set.contains(path));
        }
    }
}
