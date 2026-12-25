use super::remap_path_for_rename;
use super::*;
use std::path::Path;

#[test]
fn watcher_skips_bh_filesync_and_symlink_events() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
    let (tx, rx) = crossbeam_channel::bounded(64);
    let _handle = start_watcher(root.path().to_path_buf(), tx).unwrap();

    std::fs::create_dir_all(root.path().join(".bh_filesync")).unwrap();
    std::fs::write(root.path().join(".bh_filesync/x.txt"), b"x").unwrap();
    symlink(
        outside.path().join("secret.txt"),
        root.path().join("link.txt"),
    )
    .unwrap();
    // Sentinel: events are ordered; once after.txt is seen, everything
    // before it has been processed.
    std::fs::write(root.path().join("after.txt"), b"ok").unwrap();

    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_after = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(ev) => {
                let paths: Vec<PathBuf> = match &ev {
                    FsEvent::Changed(p) | FsEvent::WriteComplete(p) | FsEvent::Deleted(p) => {
                        vec![p.clone()]
                    }
                    FsEvent::Renamed(a, b) => vec![a.clone(), b.clone()],
                    FsEvent::RescanRequired => Vec::new(),
                };
                if paths.iter().any(|p| p == &PathBuf::from("after.txt")) {
                    got_after = true;
                    break;
                }
                seen.extend(paths);
            }
            Err(_) => {
                if got_after {
                    break;
                }
            }
        }
    }
    assert!(
        got_after,
        "watcher must deliver normal file events; seen={seen:?}"
    );
    for p in &seen {
        let s = p.to_string_lossy();
        assert!(
            !p.components().any(|c| c.as_os_str() == ".bh_filesync"),
            "watcher leaked .bh_filesync event: {s}"
        );
        assert!(
            p != Path::new("link.txt"),
            "watcher leaked symlink event: {s}"
        );
    }
}

#[test]
fn remap_dir_rename_prefix() {
    let root = Path::new("/root");
    let from_abs = root.join("a");
    let to_abs = root.join("b");
    assert_eq!(
        remap_path_for_rename(&from_abs, &from_abs, &to_abs),
        Some(to_abs.clone())
    );
    assert_eq!(
        remap_path_for_rename(&from_abs.join("sub/dir"), &from_abs, &to_abs),
        Some(to_abs.join("sub/dir"))
    );
    // Sibling with a similar name prefix must not match.
    assert_eq!(
        remap_path_for_rename(&root.join("ab"), &from_abs, &to_abs),
        None
    );
    assert_eq!(
        remap_path_for_rename(&root.join("other"), &from_abs, &to_abs),
        None
    );
}

#[test]
fn watch_failure_reports_rescan_needed() {
    let root = tempfile::tempdir().unwrap();
    let safe = SafeRoot::open(root.path()).unwrap();
    let mut inotify = Inotify::init().unwrap();
    let mut wd_map = HashMap::new();
    let missing = RelPath::parse("missing-dir").unwrap();
    let needed = add_watch_recursive(
        &mut inotify,
        &mut wd_map,
        &safe,
        &missing,
        WatchMask::CREATE,
    );
    assert!(needed, "failed watch add must signal rescan-needed");
    assert!(wd_map.is_empty());
}
