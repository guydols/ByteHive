use super::*;
use std::fs;
use std::time::Duration;

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, contents).unwrap();
}

#[test]
fn cache_hit_avoids_rewalk_until_invalidated() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let sub = root.join("sub");
    write_file(&sub.join("file.txt"), b"hello");

    let cache = new_dir_size_cache();
    let (b1, c1) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((b1, c1), (5, 1));
    assert!(cache.read().contains_key(&root));

    // Mutate nested content out-of-band. The top-level fingerprint
    // (immediate child dir mtime + child count) is unchanged, so the
    // second call must be a hit returning stale totals without rewalking.
    write_file(
        &sub.join("file.txt"),
        b"hello world, much longer content here",
    );
    let (b2, c2) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((b2, c2), (5, 1), "expected stale hit before invalidation");

    // Explicit invalidation (as mutation handlers do) purges the root
    // entry via the ancestor rule, so the next call rewalks.
    invalidate_dir_cache(&cache, &sub.join("file.txt"));
    assert!(!cache.read().contains_key(&root));
    let (b3, c3) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!(c3, 1);
    assert!(b3 > b1, "expected rewalk after invalidation: {b3} > {b1}");
    let _ = c2;
}

#[test]
fn new_file_changes_fingerprint_and_misses() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");

    let cache = new_dir_size_cache();
    let (b1, c1) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((b1, c1), (5, 1));

    // New immediate child changes child_count => automatic miss, no
    // explicit invalidation needed.
    write_file(&root.join("b.txt"), b"abcdef");
    let (b2, c2) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!(c2, 2);
    assert_eq!(b2, 11);
}

#[test]
fn subtree_purge_removes_descendants_and_ancestors() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let sub = root.join("sub");
    let nested = sub.join("nested");
    write_file(&nested.join("f.txt"), b"data");

    let cache = new_dir_size_cache();
    let _ = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    let _ = cached_dir_size(&sub, DIR_SIZE_MAX_ENTRIES, &cache);
    let _ = cached_dir_size(&nested, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!(cache.read().len(), 3);

    // Invalidating the middle dir must purge its subtree (nested) and
    // its ancestors (root) via the bidirectional prefix rule.
    invalidate_dir_cache(&cache, &sub);
    assert!(cache.read().is_empty());

    // Repopulate, then invalidating a leaf file purges ancestors too.
    let _ = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    let _ = cached_dir_size(&sub, DIR_SIZE_MAX_ENTRIES, &cache);
    invalidate_dir_cache(&cache, &nested.join("f.txt"));
    assert!(!cache.read().contains_key(&root));
    assert!(!cache.read().contains_key(&sub));
}

#[test]
fn stale_after_ttl_still_hits_and_queues_refresh() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");

    let cache = new_dir_size_cache();
    let (b1, _) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!(b1, 5);
    assert!(!dir_size_cache_is_stale(&root, &cache));

    // Age the entry past the TTL; fingerprint still matches so both the
    // blocking and fast paths must still hit (never size_pending).
    {
        let mut guard = cache.write();
        if let Some(e) = guard.get_mut(&root) {
            e.computed_at = Instant::now() - DIR_SIZE_CACHE_TTL - Duration::from_secs(1);
        }
    }
    assert!(dir_size_cache_is_stale(&root, &cache));
    // Fast path still hits despite age.
    assert_eq!(cached_dir_size_fast(&root, &cache), Some((5, 1)));
    assert!(!dir_size_pending(&root, &cache));
    // Blocking path still hits without rewalking (same totals).
    write_file(&root.join("a.txt"), b"12345");
    let (b2, c2) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((b2, c2), (5, 1));
    // Entry stays stale-aged until a background refresh rescans it.
    assert!(dir_size_cache_is_stale(&root, &cache));
}

#[test]
fn fresh_entry_is_not_stale() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");

    let cache = new_dir_size_cache();
    let _ = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert!(!dir_size_cache_is_stale(&root, &cache));
    // Missing entry is not "stale" — it is a genuine miss for fill.
    let missing = tmp.path().join("does-not-exist");
    assert!(!dir_size_cache_is_stale(&missing, &cache));
}

#[test]
fn fast_path_returns_none_on_miss_without_walking() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");

    let cache = new_dir_size_cache();
    // Miss: no entry yet, and the lookup must not populate the cache.
    assert_eq!(cached_dir_size_fast(&root, &cache), None);
    assert!(dir_size_pending(&root, &cache));
    assert!(cache.read().is_empty());
}

#[test]
fn fast_path_hits_after_scan_without_rewalk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");

    let cache = new_dir_size_cache();
    // Populate via the blocking path once (test-only), then the fast
    // path must hit with identical totals and no walk.
    let (b1, c1) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((b1, c1), (5, 1));
    assert_eq!(cached_dir_size_fast(&root, &cache), Some((5, 1)));
    assert!(!dir_size_pending(&root, &cache));
}

#[test]
fn scan_tree_populates_root_and_sub() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let sub = root.join("sub");
    let nested = sub.join("nested");
    write_file(&root.join("top.txt"), b"12345"); // 5 bytes
    write_file(&sub.join("mid.txt"), b"abcdef"); // 6 bytes
    write_file(&nested.join("leaf.txt"), b"xyz"); // 3 bytes
                                                  // Internal sync folder must be skipped by the scan.
    write_file(
        &root.join(".bh_filesync").join("skip.txt"),
        b"should-not-count-1234567890",
    );

    let cache = new_dir_size_cache();
    // Fast path misses everywhere before the scan.
    assert_eq!(cached_dir_size_fast(&root, &cache), None);
    assert_eq!(cached_dir_size_fast(&sub, &cache), None);

    let n = scan_tree_into_cache(&root, &cache, None);
    assert!(n >= 3, "expected root+sub+nested cached, got {n}");

    // Bottom-up totals: nested=3/1, sub=9/2, root=14/3.
    assert_eq!(cached_dir_size_fast(&nested, &cache), Some((3, 1)));
    assert_eq!(cached_dir_size_fast(&sub, &cache), Some((9, 2)));
    assert_eq!(cached_dir_size_fast(&root, &cache), Some((14, 3)));
    assert!(!dir_size_pending(&root, &cache));

    // Non-blocking contract: fast hit matches the blocking totals.
    let (b, c) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((b, c), (14, 3));
}

#[test]
fn scan_tree_skips_missing_root() {
    let cache = new_dir_size_cache();
    let missing = std::path::PathBuf::from("/definitely/not/here/bytehive-scan-test");
    assert_eq!(scan_tree_into_cache(&missing, &cache, None), 0);
    assert!(cache.read().is_empty());
}
