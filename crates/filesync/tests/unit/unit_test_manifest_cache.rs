use super::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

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
