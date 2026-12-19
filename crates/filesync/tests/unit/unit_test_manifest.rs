use super::*;
use crate::protocol::FileMetadata;

fn meta(path: &str, byte: u8, mtime: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(path),
        size: 1,
        hash: [byte; 32],
        modified_ms: mtime,
        change_sequence: 0,
        is_dir: false,
    }
}

fn dir_meta(path: &str, mtime: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(path),
        size: 0,
        hash: [0; 32],
        modified_ms: mtime,
        change_sequence: 0,
        is_dir: true,
    }
}

fn manifest_with(entries: Vec<FileMetadata>) -> Manifest {
    Manifest {
        files: entries
            .into_iter()
            .map(|m| (m.rel_path.clone(), m))
            .collect(),
        node_id: "test".to_string(),
    }
}

fn ledger_with(path: &str, deleted_at: u64) -> DeletionLedger {
    let mut l = DeletionLedger::new();
    l.record(
        PathBuf::from(path),
        deleted_at,
        "peer".to_string(),
        None,
        None,
    );
    l
}

#[test]
fn child_file_vetoed_by_parent_tombstone() {
    // Dir delete tombstones only the top path; the stale child must veto.
    let local = manifest_with(vec![meta("docs/a.txt", 0xAA, 50)]);
    let ledger = ledger_with("docs", 100);
    let (to_send, resurrected) =
        filter_resurrected(vec![PathBuf::from("docs/a.txt")], &local, Some(&ledger));
    assert!(to_send.is_empty(), "stale child must be vetoed");
    assert!(resurrected.is_empty());
}

#[test]
fn child_recreate_with_newer_mtime_allowed() {
    // Legitimate recreate wins: child mtime newer than parent delete.
    let local = manifest_with(vec![meta("docs/a.txt", 0xBB, 150)]);
    let ledger = ledger_with("docs", 100);
    let (to_send, resurrected) =
        filter_resurrected(vec![PathBuf::from("docs/a.txt")], &local, Some(&ledger));
    assert_eq!(to_send, vec![PathBuf::from("docs/a.txt")]);
    assert_eq!(resurrected, vec![PathBuf::from("docs/a.txt")]);
}

#[test]
fn stale_dir_entry_vetoed_by_parent_tombstone() {
    // Directory entries carry hash == [0; 32]; a stale subdir must veto.
    let local = manifest_with(vec![dir_meta("docs/sub", 50)]);
    let ledger = ledger_with("docs", 100);
    let (to_send, resurrected) =
        filter_resurrected(vec![PathBuf::from("docs/sub")], &local, Some(&ledger));
    assert!(to_send.is_empty(), "stale dir child must be vetoed");
    assert!(resurrected.is_empty());
}

#[test]
fn parse_hex32_accepts_valid_and_rejects_invalid() {
    let raw: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(7)).collect();
    let expected: [u8; 32] = raw.as_slice().try_into().unwrap();
    let hex = crate::hex(&expected);
    assert_eq!(parse_hex32(&hex).unwrap(), expected);
    assert_eq!(parse_hex32(&hex.to_ascii_uppercase()).unwrap(), expected);

    // Invalid length branch.
    assert!(parse_hex32("").is_err());
    assert!(parse_hex32(&hex[..63]).is_err());
    assert!(parse_hex32(&format!("{hex}0")).is_err());

    // Invalid hex-digit branch (same length, non-hex byte).
    let bad_low = format!("{}g{}", &hex[..1], &hex[2..]);
    assert_eq!(bad_low.len(), 64);
    assert!(parse_hex32(&bad_low).is_err());
    let bad_high = format!("g{}", &hex[1..]);
    assert_eq!(bad_high.len(), 64);
    assert!(parse_hex32(&bad_high).is_err());
}

#[test]
fn hash_file_tiered_hashes_large_file_like_streaming_blake3() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.bin");
    let len = TIER_MMAP_MIN_BYTES as usize + 12_345;
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();

    let (size, hash) = hash_file_tiered(&path).unwrap();
    assert_eq!(size, data.len() as u64);

    let mut hasher = blake3::Hasher::new();
    hasher.update(&data);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(hash, expected);

    // Missing path propagates an IO error instead of panicking.
    assert!(hash_file_tiered(&dir.path().join("missing")).is_err());
}
