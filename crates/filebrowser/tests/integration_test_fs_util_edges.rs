use bytehive_core::safefs::{RelPath, SafeRoot};
use bytehive_filebrowser::fs_util::*;
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn zip_names(body: &[u8]) -> Vec<String> {
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(body.to_vec())).unwrap();
    (0..ar.len())
        .map(|i| ar.by_index(i).unwrap().name().to_string())
        .collect()
}

fn body_bytes(resp: bytehive_core::HttpResponse) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(resp.collect_body(256 * 1024 * 1024))
        .unwrap()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // A freshly created temp file is owned by the process's effective uid;
    // root bypasses mode-based permission checks.
    let probe_dir = tempfile::tempdir().unwrap();
    let probe = probe_dir.path().join("uid-probe");
    fs::write(&probe, b"").unwrap();
    fs::metadata(&probe).unwrap().uid() == 0
}

// ---- parse_rel / resolve_rel / resolve ----

#[test]
fn parse_rel_edge_cases() {
    assert_eq!(parse_rel("").unwrap(), None);
    assert_eq!(parse_rel("/").unwrap(), None);
    assert_eq!(parse_rel(".//./").unwrap(), None);
    assert_eq!(
        parse_rel("./a//b").unwrap().unwrap().to_string_lossy(),
        "a/b"
    );
    let err = parse_rel("a\0b").unwrap_err();
    assert!(err.contains("invalid path"), "err: {err}");
    assert!(parse_rel("a/../b").is_err());
    assert!(parse_rel(".bh_filesync/x").is_err());
    // Backslash is a regular filename character.
    assert_eq!(
        parse_rel("a\\b").unwrap().unwrap().to_string_lossy(),
        "a\\b"
    );
}

#[test]
fn resolve_empty_path_returns_root() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(resolve(tmp.path(), "").unwrap(), tmp.path());
    assert_eq!(resolve(tmp.path(), "/").unwrap(), tmp.path());
    assert_eq!(
        resolve(tmp.path(), "././").unwrap(),
        tmp.path()
    );
    // Missing trailing component is allowed by resolve_rel (targets).
    let p = resolve(tmp.path(), "future/dir/file.txt").unwrap();
    assert_eq!(p, tmp.path().join("future/dir/file.txt"));
}

#[test]
fn resolve_file_with_missing_trailing_component_ok() {
    let tmp = tempfile::tempdir().unwrap();
    write_file(&tmp.path().join("a.txt"), b"x");
    // Existing file as an intermediate component is rejected.
    assert!(resolve(tmp.path(), "a.txt/child").is_err());
}

// ---- dir size / cache ----

#[test]
fn cached_dir_size_missing_path_falls_back() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = new_dir_size_cache();
    let missing = tmp.path().join("nope");
    assert_eq!(
        cached_dir_size(&missing, DIR_SIZE_MAX_ENTRIES, &cache),
        (0, 0)
    );
    assert!(cache.read().is_empty());
}

#[test]
fn fingerprint_skips_symlinks_and_tracks_newest_child_mtime() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let child = root.join("a.txt");
    write_file(&child, b"hello");
    let future = SystemTime::now() + Duration::from_secs(120);
    let f = OpenOptions::new().write(true).open(&child).unwrap();
    f.set_modified(future).unwrap();
    drop(f);
    symlink(&child, root.join("link")).unwrap();

    let cache = new_dir_size_cache();
    let (bytes, count) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((bytes, count), (5, 1));
    let entry = cache.read().get(&root).cloned().unwrap();
    assert_eq!(entry.child_count, 1, "symlink must not count as a child");
    let now_s = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        entry.max_mtime_secs > now_s + 60,
        "expected child mtime to drive fingerprint: {} vs {}",
        entry.max_mtime_secs,
        now_s
    );
}

#[test]
fn cached_dir_size_soft_cap_evicts_oldest_before_insert() {
    const SOFT_CAP: usize = 50_000;
    let cache = new_dir_size_cache();
    {
        let mut guard = cache.write();
        for i in 0..SOFT_CAP {
            guard.insert(
                PathBuf::from(format!("/fake/old/{i}")),
                CachedDirSize {
                    bytes: 0,
                    count: 0,
                    max_mtime_secs: 0,
                    child_count: 0,
                    computed_at: instant_in_past(Duration::from_secs(1000)),
                },
            );
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");

    let (bytes, count) = cached_dir_size(&root, DIR_SIZE_MAX_ENTRIES, &cache);
    assert_eq!((bytes, count), (5, 1));
    let guard = cache.read();
    assert_eq!(guard.len(), SOFT_CAP, "evict one then insert new");
    assert!(guard.contains_key(&root));
}

fn instant_in_past(d: Duration) -> std::time::Instant {
    std::time::Instant::now() - d
}

#[test]
fn scan_tree_empty_batch_stop_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let cache = new_dir_size_cache();
    let stop = || true;
    assert_eq!(
        scan_tree_into_cache(&root, &cache, Some(&stop as &dyn Fn() -> bool)),
        0
    );
    assert!(cache.read().is_empty());
}

#[test]
fn scan_tree_aborts_at_shutdown_poll_with_partial_flush() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    for i in 0..140 {
        fs::create_dir_all(root.join(format!("d{i:03}"))).unwrap();
    }
    let cache = new_dir_size_cache();
    let calls = AtomicUsize::new(0);
    let stop = || calls.fetch_add(1, Ordering::SeqCst) >= 128;
    let n = scan_tree_into_cache(&root, &cache, Some(&stop as &dyn Fn() -> bool));
    // Partial subtree results computed before the abort are flushed.
    assert!(n > 0 && n < 140, "expected partial flush, got {n}");
}

#[test]
fn scan_tree_unreadable_subdir_caches_zero_totals() {
    if running_as_root() {
        eprintln!("skipping unreadable-subdir scan test: running as root bypasses chmod");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();
    write_file(&sub.join("child.txt"), b"secret");
    chmod(&sub, 0o000);
    let cache = new_dir_size_cache();
    let n = scan_tree_into_cache(&root, &cache, None);
    chmod(&sub, 0o755);
    assert!(n >= 2, "expected root+sub cached, got {n}");
    assert!(cache.read().contains_key(&sub));
}

#[test]
fn scan_tree_evicts_when_cache_over_soft_cap() {
    const SOFT_CAP: usize = 50_000;
    let cache = new_dir_size_cache();
    {
        let mut guard = cache.write();
        for i in 0..SOFT_CAP {
            guard.insert(
                PathBuf::from(format!("/fake/scan/{i}")),
                CachedDirSize {
                    bytes: 0,
                    count: 0,
                    max_mtime_secs: 0,
                    child_count: 0,
                    computed_at: instant_in_past(Duration::from_secs(500)),
                },
            );
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    write_file(&root.join("a.txt"), b"12345");
    let n = scan_tree_into_cache(&root, &cache, None);
    assert!(n >= 1);
    let guard = cache.read();
    assert!(guard.len() <= SOFT_CAP, "len={}", guard.len());
    assert!(guard.contains_key(&root));
}

// ---- dir_size ----

#[test]
fn dir_size_missing_root_returns_zero() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(dir_size(&tmp.path().join("missing"), 100), (0, 0));
}

#[test]
fn dir_size_truncates_at_max_entries() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..6 {
        write_file(&tmp.path().join(format!("f{i}.txt")), b"x");
    }
    let (bytes, count) = dir_size(tmp.path(), 3);
    assert_eq!((bytes, count), (3, 3));
}

#[test]
fn dir_size_skips_internal_symlinks_and_other_kinds() {
    let tmp = tempfile::tempdir().unwrap();
    write_file(&tmp.path().join("a.txt"), b"hi");
    write_file(&tmp.path().join(".bh_filesync/secret.txt"), b"ignored");
    let outside = tempfile::tempdir().unwrap();
    write_file(&outside.path().join("big.bin"), &vec![0u8; 1024]);
    symlink(outside.path(), tmp.path().join("linkdir")).unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(tmp.path().join("sock")).unwrap();
    let (bytes, count) = dir_size(tmp.path(), 1000);
    assert_eq!((bytes, count), (2, 1));
}

#[test]
fn dir_size_handles_unreadable_subdir() {
    if running_as_root() {
        eprintln!("skipping unreadable-subdir dir_size test: running as root bypasses chmod");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    write_file(&tmp.path().join("root.txt"), b"abc");
    chmod(&sub, 0o000);
    let (bytes, count) = dir_size(tmp.path(), 1000);
    chmod(&sub, 0o755);
    assert_eq!((bytes, count), (3, 1));
}

// ---- search_dir ----

#[test]
fn search_dir_directory_match_reports_totals_and_prefilled_stops() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    fs::create_dir_all(root.join("matchdir")).unwrap();
    write_file(&root.join("matchdir/inner.txt"), b"1234");
    let mut results = Vec::new();
    search_dir(&root, &root, "matchdir", 10, &mut results);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["is_dir"], true);
    assert_eq!(results[0]["total_size"], 4);
    assert_eq!(results[0]["file_count"], 1);

    // Prefilled results at max short-circuit.
    let mut full = vec![json!({"name": "keep"})];
    search_dir(&root, &root, "anything", 1, &mut full);
    assert_eq!(full.len(), 1);

    // Missing base is a no-op; cur outside base falls back to base root.
    let mut none = Vec::new();
    search_dir(&tmp.path().join("missing"), &tmp.path().join("missing"), "x", 5, &mut none);
    assert!(none.is_empty());
    let outside = tempfile::tempdir().unwrap();
    let mut out_results = Vec::new();
    search_dir(&root, outside.path(), "matchdir", 5, &mut out_results);
    assert_eq!(out_results.len(), 1);
}

// ---- copy_dir_all / copy_rel ----

#[test]
fn copy_dir_all_copies_tree_and_skips_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    write_file(&src.join("a.txt"), b"a");
    write_file(&src.join("nested/b.txt"), b"b");
    let outside = tmp.path().join("outside.txt");
    write_file(&outside, b"outside");
    symlink(&outside, src.join("link.txt")).unwrap();

    copy_dir_all(&src, &dst).unwrap();
    assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"a");
    assert_eq!(fs::read(dst.join("nested/b.txt")).unwrap(), b"b");
    assert!(!dst.join("link.txt").exists());
}

#[test]
fn copy_dir_all_rejects_symlink_and_non_dir_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    fs::create_dir_all(&real).unwrap();
    let link = tmp.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(copy_dir_all(&link, &tmp.path().join("d1"))
        .unwrap_err()
        .contains("symlink"));

    write_file(&tmp.path().join("file.txt"), b"x");
    assert!(copy_dir_all(&tmp.path().join("file.txt"), &tmp.path().join("d2"))
        .unwrap_err()
        .contains("not a directory"));

    assert!(copy_dir_all(&tmp.path().join("missing"), &tmp.path().join("d3")).is_err());
}

#[test]
fn copy_dir_all_errors_when_destination_entry_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    write_file(&src.join("a.txt"), b"a");
    write_file(&dst.join("a.txt"), b"existing");
    let err = copy_dir_all(&src, &dst).unwrap_err();
    assert!(!err.is_empty());
}

#[test]
fn copy_rel_skips_symlink_and_internal_children_and_creates_parents() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let src = root.join("src");
    write_file(&src.join("a.txt"), b"a");
    write_file(&src.join(".bh_filesync/x.txt"), b"ignored");
    let outside = tmp.path().join("outside.txt");
    write_file(&outside, b"o");
    symlink(&outside, src.join("link.txt")).unwrap();

    let safe = SafeRoot::open(&root).unwrap();
    let src_rp = RelPath::parse("src").unwrap();
    let dst_rp = RelPath::parse("dst").unwrap();
    copy_rel(&safe, &src_rp, &dst_rp).unwrap();
    assert_eq!(fs::read(root.join("dst/a.txt")).unwrap(), b"a");
    assert!(!root.join("dst/link.txt").exists());
    assert!(!root.join("dst/.bh_filesync").exists());

    // File copy to a deep target creates parent dirs.
    write_file(&root.join("plain.txt"), b"plain");
    let from = RelPath::parse("plain.txt").unwrap();
    let to = RelPath::parse("deep/nested/plain2.txt").unwrap();
    copy_rel(&safe, &from, &to).unwrap();
    assert_eq!(fs::read(root.join("deep/nested/plain2.txt")).unwrap(), b"plain");

    // Missing source is an error.
    let missing = RelPath::parse("missing.txt").unwrap();
    assert!(copy_rel(&safe, &missing, &RelPath::parse("x.txt").unwrap()).is_err());

    // Symlink source is rejected.
    let link_rp = RelPath::parse("src/link.txt").unwrap();
    let err = copy_rel(&safe, &link_rp, &RelPath::parse("link2.txt").unwrap()).unwrap_err();
    assert!(err.contains("symlink"), "err: {err}");
}

// ---- zip_directory ----

#[test]
fn zip_directory_nested_entries_skip_internal_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("zdir");
    write_file(&dir.join("sub/inner.txt"), b"inner");
    write_file(&dir.join("image.png"), b"not really a png");
    write_file(&dir.join("IMG.PNG"), b"uppercase");
    write_file(&dir.join("README"), b"no extension");
    write_file(&dir.join(".bh_filesync/hidden.txt"), b"hidden");
    let outside = tmp.path().join("outside.txt");
    write_file(&outside, b"outside");
    symlink(&outside, dir.join("link.txt")).unwrap();

    let resp = zip_directory(&dir, "zdir");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "application/zip");
    let declared_len: u64 = resp
        .headers
        .get("content-length")
        .expect("zip content-length header")
        .parse()
        .unwrap();
    assert!(declared_len > 0);
    assert_eq!(resp.headers.get("x-content-type-options").map(String::as_str), Some("nosniff"));
    assert_eq!(resp.headers.get("content-security-policy").map(String::as_str), Some("sandbox"));
    let body = body_bytes(resp);
    assert_eq!(body.len() as u64, declared_len);
    let names = zip_names(&body);
    for expected in ["sub/", "sub/inner.txt", "image.png", "IMG.PNG", "README"] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}: {names:?}");
    }
    assert!(!names.iter().any(|n| n.contains(".bh_filesync") || n == "link.txt"));
}

#[test]
fn zip_directory_filtered_with_unrelated_filter_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("zdir");
    write_file(&dir.join("a.txt"), b"a");
    let other = tmp.path().join("other");
    fs::create_dir_all(&other).unwrap();
    let resp = zip_directory_filtered(&dir, "zdir", &other, &|_| true);
    assert_eq!(resp.status, 200);
    let body = body_bytes(resp);
    let names = zip_names(&body);
    assert!(names.iter().any(|n| n == "a.txt"));
}

#[test]
fn zip_directory_rejects_missing_and_non_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing");
    let resp = zip_directory(&missing, "missing");
    assert_eq!(resp.status, 400);
    write_file(&tmp.path().join("file.txt"), b"x");
    let resp = zip_directory(&tmp.path().join("file.txt"), "file.txt");
    assert_eq!(resp.status, 400);
}

#[test]
fn zip_directory_rejects_oversized_sparse_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("zdir");
    fs::create_dir_all(&dir).unwrap();
    let f = File::create(dir.join("huge.bin")).unwrap();
    f.set_len(MAX_ZIP_UNCOMPRESSED_BYTES + 1).unwrap();
    let resp = zip_directory(&dir, "zdir");
    assert_eq!(resp.status, 400);
    assert!(
        String::from_utf8_lossy(&resp.body).contains("too large"),
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

#[test]
fn zip_directory_rejects_too_many_files_and_zip_paths_too() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("many");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..(MAX_ZIP_FILE_COUNT + 1) {
        File::create(dir.join(format!("f{i}"))).unwrap();
    }
    let resp = zip_directory(&dir, "many");
    assert_eq!(resp.status, 400);
    assert!(
        String::from_utf8_lossy(&resp.body).contains("too many files"),
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let rels = vec!["many".to_string()];
    let err = zip_paths(tmp.path(), &rels).unwrap_err();
    assert!(err.contains("too many files"), "err: {err}");
}

#[test]
fn zip_directory_unreadable_file_returns_500() {
    if running_as_root() {
        eprintln!("skipping unreadable-file zip test: running as root bypasses chmod");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("zdir");
    write_file(&dir.join("ok.txt"), b"ok");
    let secret = dir.join("secret.txt");
    write_file(&secret, b"secret");
    chmod(&secret, 0o000);
    let resp = zip_directory(&dir, "zdir");
    chmod(&secret, 0o644);
    assert_eq!(resp.status, 500);
    assert!(String::from_utf8_lossy(&resp.body).contains("zip failed"));
}

// ---- zip_paths ----

#[test]
fn zip_paths_validation_errors() {
    let tmp = tempfile::tempdir().unwrap();
    write_file(&tmp.path().join("a.txt"), b"a");
    assert!(zip_paths(tmp.path(), &[]).unwrap_err().contains("no paths"));
    let many: Vec<String> = (0..501).map(|i| format!("f{i}")).collect();
    assert!(zip_paths(tmp.path(), &many)
        .unwrap_err()
        .contains("too many paths"));
    assert!(zip_paths(tmp.path(), &["/".into()]).unwrap_err().contains("not found"));
    assert!(zip_paths(tmp.path(), &["".into()]).unwrap_err().contains("not found"));
    assert!(zip_paths(tmp.path(), &[".bh_filesync".into()])
        .unwrap_err()
        .contains("internal sync"));
    assert!(zip_paths(tmp.path(), &[".bh_filesync/x".into()])
        .unwrap_err()
        .contains("internal sync"));
    assert!(zip_paths(tmp.path(), &["../escape".into()])
        .unwrap_err()
        .contains("traversal"));
    assert!(zip_paths(tmp.path(), &["ghost.txt".into()])
        .unwrap_err()
        .contains("not found"));
    symlink(tmp.path().join("a.txt"), tmp.path().join("link.txt")).unwrap();
    assert!(zip_paths(tmp.path(), &["link.txt".into()])
        .unwrap_err()
        .contains("not found"));
}

#[test]
fn zip_paths_nested_dirs_files_skip_internal_and_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    write_file(&tmp.path().join("a.txt"), b"a");
    write_file(&tmp.path().join("dir/sub/deep.txt"), b"deep");
    write_file(&tmp.path().join("dir/top.jpg"), b"jpg");
    write_file(&tmp.path().join("dir/.bh_filesync/hidden.txt"), b"hidden");
    write_file(&tmp.path().join("empty/.keep"), b"");
    fs::remove_file(tmp.path().join("empty/.keep")).unwrap();
    let outside = tmp.path().join("outside.txt");
    write_file(&outside, b"outside");
    symlink(&outside, tmp.path().join("dir/link.txt")).unwrap();

    let rels = vec!["/a.txt".to_string(), "dir".into(), "empty".into()];
    let resp = zip_paths(tmp.path(), &rels).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "application/zip");
    assert!(resp
        .headers
        .get("content-disposition")
        .unwrap()
        .contains("multi-download.zip"));
    let body = body_bytes(resp);
    let names = zip_names(&body);
    for expected in [
        "a.txt",
        "dir/",
        "dir/top.jpg",
        "dir/sub/",
        "dir/sub/deep.txt",
        "empty/",
    ] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}: {names:?}");
    }
    assert!(!names.iter().any(|n| n == "dir/link.txt"));
    assert!(!names.iter().any(|n| n.contains(".bh_filesync")));
}

#[test]
fn zip_paths_filtered_skips_disallowed_top_level() {
    let tmp = tempfile::tempdir().unwrap();
    write_file(&tmp.path().join("a.txt"), b"a");
    let resp = zip_paths_filtered(tmp.path(), &["a.txt".into()], &|_| false).unwrap();
    assert_eq!(resp.status, 200);
    let body = body_bytes(resp);
    assert!(zip_names(&body).is_empty());
}

#[test]
fn zip_paths_rejects_sparse_file_too_large() {
    let tmp = tempfile::tempdir().unwrap();
    let f = File::create(tmp.path().join("huge.bin")).unwrap();
    f.set_len(MAX_ZIP_UNCOMPRESSED_BYTES + 1).unwrap();
    let err = zip_paths(tmp.path(), &["huge.bin".into()]).unwrap_err();
    assert!(err.contains("too large"), "err: {err}");
}

#[test]
fn zip_paths_unreadable_file_returns_500() {
    if running_as_root() {
        eprintln!("skipping unreadable-file zip_paths test: running as root bypasses chmod");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    write_file(&tmp.path().join("ok.txt"), b"ok");
    let secret = tmp.path().join("secret.txt");
    write_file(&secret, b"secret");
    chmod(&secret, 0o000);
    let resp = zip_paths(tmp.path(), &["secret.txt".into()]).unwrap();
    chmod(&secret, 0o644);
    assert_eq!(resp.status, 500);
    assert!(String::from_utf8_lossy(&resp.body).contains("zip failed"));
}

// ---- cache_key / extension ----

#[test]
fn cache_key_ignores_non_normal_components() {
    let root = Path::new("/root/dir");
    assert_eq!(
        cache_key(root, Path::new("a/b/c.txt")),
        PathBuf::from("/root/dir/a/b/c.txt")
    );
    assert_eq!(
        cache_key(root, Path::new("a/./b/../c")),
        PathBuf::from("/root/dir/a/b/c")
    );
    assert_eq!(extension("x.TXT"), "TXT");
    assert_eq!(extension("noext"), "");
}

#[test]
fn search_dir_filtered_filters_before_limit_and_reports_truncation() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("a_hidden.txt"), b"hidden");
    write_file(&root.join("b_allowed.txt"), b"a");
    write_file(&root.join("c_allowed.txt"), b"b");
    let allow = |p: &Path| p != Path::new("a_hidden.txt");

    let mut results = Vec::new();
    let truncated = search_dir_filtered(&root, &root, "txt", 1, &mut results, &allow);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["name"], "b_allowed.txt");
    assert!(truncated, "second allowed match is beyond the limit");

    let mut results = Vec::new();
    let truncated = search_dir_filtered(&root, &root, "txt", 2, &mut results, &allow);
    assert_eq!(results.len(), 2);
    assert!(!truncated, "hidden extra match must not mark truncated");

    let mut results = Vec::new();
    let truncated = search_dir_filtered(&root, &root, "txt", 0, &mut results, &allow);
    assert!(results.is_empty());
    assert!(truncated);

    let mut results = Vec::new();
    let truncated = search_dir_filtered(&root, &root, "txt", 1, &mut results, &|_| false);
    assert!(results.is_empty());
    assert!(!truncated);
}

#[test]
fn copy_rel_large_file_and_tree_preserves_content() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let data: Vec<u8> = (0..(256 * 1024 + 19)).map(|i| (i % 241) as u8).collect();
    write_file(&root.join("big.bin"), &data);
    let safe = SafeRoot::open(&root).unwrap();

    copy_rel(
        &safe,
        &RelPath::parse("big.bin").unwrap(),
        &RelPath::parse("deep/copied.bin").unwrap(),
    )
    .unwrap();
    assert_eq!(fs::read(root.join("deep/copied.bin")).unwrap(), data);

    write_file(&root.join("tree/sub/child.bin"), &data);
    copy_rel(
        &safe,
        &RelPath::parse("tree").unwrap(),
        &RelPath::parse("tree_copy").unwrap(),
    )
    .unwrap();
    assert_eq!(fs::read(root.join("tree_copy/sub/child.bin")).unwrap(), data);
}

#[test]
fn zip_filtered_pre_scan_ignores_hidden_huge_and_many_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("zdir");
    write_file(&dir.join("visible.txt"), b"visible");
    write_file(&dir.join("hidden/secret.txt"), b"secret");
    let huge = File::create(dir.join("hidden/huge.bin")).unwrap();
    huge.set_len(MAX_ZIP_UNCOMPRESSED_BYTES + 1).unwrap();
    fs::create_dir_all(dir.join("hidden/many")).unwrap();
    for i in 0..(MAX_ZIP_FILE_COUNT + 1) {
        File::create(dir.join(format!("hidden/many/f{i}"))).unwrap();
    }
    let allow = |p: &Path| {
        !p.to_string_lossy()
            .split('/')
            .any(|c| c == "hidden")
    };

    let resp = zip_directory_filtered(&dir, "zdir", tmp.path(), &allow);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let names = zip_names(&body_bytes(resp));
    assert!(names.iter().any(|n| n == "visible.txt"), "names: {names:?}");
    assert!(
        !names
            .iter()
            .any(|n| n.contains("hidden") || n.contains("secret") || n.contains("huge")),
        "leaked hidden entries: {names:?}"
    );

    let resp = zip_paths_filtered(
        tmp.path(),
        &["zdir".to_string()],
        &allow,
    )
    .unwrap();
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let names = zip_names(&body_bytes(resp));
    assert!(
        names.iter().any(|n| n == "zdir/visible.txt"),
        "names: {names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| n.contains("hidden") || n.contains("secret") || n.contains("huge")),
        "leaked hidden entries: {names:?}"
    );
}
