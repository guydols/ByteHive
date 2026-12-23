use super::*;
use crate::gui::api::{
    ApprovalInfo, ApprovalStatus, DeviceApprovalOutcome, LoginSession, ShareInfo,
};
use crate::gui::config::{ConfigLoad, GuiShareConfig};
use crate::gui::state::{ConflictKind, ConnectionStatus, TrashItem};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

// ─── test seams / helpers ────────────────────────────────────────────────────

fn no_open(_path: &Path) {}

fn save_ok(_cfg: &GuiConfig) -> std::io::Result<()> {
    Ok(())
}

fn save_fail(_cfg: &GuiConfig) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "disk full",
    ))
}

fn load_raw_none() -> Option<String> {
    None
}

fn save_raw_ok(_raw: &str) -> std::io::Result<()> {
    Ok(())
}

fn apply_noop(_d: &mut DashboardState, _cfg: GuiConfig) {}

fn test_dashboard(cfg: GuiConfig) -> DashboardState {
    let selected_share = cfg
        .shares
        .first()
        .map(|s| s.name.clone())
        .unwrap_or_default();
    let state = new_shared_state();
    let snapshot = state.read().clone();
    DashboardState {
        config: cfg,
        manager: Arc::new(SyncManager::new(state.clone())),
        state,
        snapshot,
        selected_share,
        log_expanded: false,
        file_tree: Vec::new(),
        active_tab: SideTab::Stats,
        had_conflicts: false,
        last_tree_refresh: Instant::now(),
        trash_dests: HashMap::new(),
        trash_error: None,
        trash_info: None,
    }
}

fn make_gui(screen: Screen) -> (FileSyncGui, crossbeam_channel::Sender<TrayEvent>) {
    make_gui_in(
        screen,
        std::env::temp_dir().join("bytehive-filesync-test-config"),
    )
}

fn make_gui_in(
    screen: Screen,
    config_dir: PathBuf,
) -> (FileSyncGui, crossbeam_channel::Sender<TrayEvent>) {
    let (tx, rx) = crossbeam_channel::unbounded();
    let gui = FileSyncGui {
        screen,
        tray: Arc::new(Mutex::new(TrayHandle { events: rx })),
        main_window: Some(window::Id::unique()),
        settings_window: None,
        settings_state: None,
        config_dir,
        exit_immediately: false,
        exit_requested: false,
        open_path: no_open,
        save_config: save_ok,
        load_raw_config: load_raw_none,
        save_raw_config: save_raw_ok,
        apply_config: apply_noop,
        build_dashboard: test_dashboard,
    };
    (gui, tx)
}

fn settings_ref(gui: &FileSyncGui) -> &SettingsState {
    gui.settings_state
        .as_ref()
        .expect("expected settings state")
}

fn settings_mut(gui: &mut FileSyncGui) -> &mut SettingsState {
    gui.settings_state
        .as_mut()
        .expect("expected settings state")
}

fn setup_gui() -> (FileSyncGui, crossbeam_channel::Sender<TrayEvent>) {
    make_gui(Screen::Setup(SetupState::default()))
}

fn setup_ref(gui: &FileSyncGui) -> &SetupState {
    match &gui.screen {
        Screen::Setup(s) => s,
        _ => panic!("expected Setup screen"),
    }
}

fn setup_mut(gui: &mut FileSyncGui) -> &mut SetupState {
    match &mut gui.screen {
        Screen::Setup(s) => s,
        _ => panic!("expected Setup screen"),
    }
}

fn dashboard_ref(gui: &FileSyncGui) -> &DashboardState {
    match &gui.screen {
        Screen::Dashboard(d) => d,
        _ => panic!("expected Dashboard screen"),
    }
}

fn dashboard_mut(gui: &mut FileSyncGui) -> &mut DashboardState {
    match &mut gui.screen {
        Screen::Dashboard(d) => d,
        _ => panic!("expected Dashboard screen"),
    }
}

fn cfg_for(local: PathBuf) -> GuiConfig {
    GuiConfig {
        server_url: String::new(),
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "127.0.0.1:7878".into(),
            local,
            share_id: String::new(),
            adopt: false,
        }],
        exclude_patterns: Vec::new(),
        exclude_regex: Vec::new(),
        log_level: None,
    }
}

fn trash_item(id: &str, original_path: &str) -> TrashItem {
    TrashItem {
        id: id.into(),
        original_path: original_path.into(),
        size: 10,
        deleted_at_ms: 0,
        is_dir: false,
    }
}

fn find_node(nodes: &[FileNode], id: usize) -> Option<&FileNode> {
    for node in nodes {
        if node.id == id {
            return Some(node);
        }
        if let Some(found) = find_node(&node.children, id) {
            return Some(found);
        }
    }
    None
}

fn find_mut_by_path<'a>(nodes: &'a mut [FileNode], path: &str) -> Option<&'a mut FileNode> {
    for node in nodes {
        if node.path == path {
            return Some(node);
        }
        if let Some(found) = find_mut_by_path(&mut node.children, path) {
            return Some(found);
        }
    }
    None
}

fn sample_tree() -> Vec<FileNode> {
    vec![FileNode::dir(
        1,
        "root",
        "/root",
        vec![
            FileNode::dir(
                2,
                "dir",
                "/root/dir",
                vec![
                    FileNode::file(3, "a.txt", "/root/dir/a.txt"),
                    FileNode::file(4, "b.txt", "/root/dir/b.txt"),
                ],
            ),
            FileNode::file(5, "c.txt", "/root/c.txt"),
        ],
    )]
}

fn sample_share(name: &str) -> ShareInfo {
    ShareInfo {
        id: format!("id-{name}"),
        share_id: format!("id-{name}"),
        name: name.into(),
        path: format!("/data/{name}"),
        owner: "alice".into(),
        role: "editor".into(),
        regions: Vec::new(),
    }
}

fn advance_to_login(gui: &mut FileSyncGui) {
    let _ = gui.update(Message::ServerUrlInput("http://192.168.1.10:9000".into()));
    let _ = gui.update(Message::SyncAddrInput("192.168.1.10:7878".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(gui).step, SetupStep::Login);
}

fn advance_to_shares(gui: &mut FileSyncGui) {
    advance_to_login(gui);
    let _ = gui.update(Message::UsernameInput("alice".into()));
    let _ = gui.update(Message::PasswordInput("secret".into()));
    let _ = gui.update(Message::SetupLogin);
    assert!(setup_ref(gui).login_pending);
    let _ = gui.update(Message::LoginFinished(Ok(LoginSession {
        username: "alice".into(),
        display_name: Some("Alice".into()),
        token: "session-token".into(),
    })));
    assert_eq!(setup_ref(gui).step, SetupStep::Shares);
    assert!(setup_ref(gui).shares_pending);
}

fn advance_to_review(gui: &mut FileSyncGui) {
    advance_to_shares(gui);
    let _ = gui.update(Message::SharesFetched(Ok(vec![sample_share("Docs")])));
    let _ = gui.update(Message::SetupSelectShare(0));
    let _ = gui.update(Message::FolderInput("/tmp/sync".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(gui).step, SetupStep::Review);
    assert_eq!(setup_ref(gui).approval, DeviceApprovalState::Requesting);
}

fn approval_outcome(
    fingerprint: &str,
    status: ApprovalStatus,
    bound: Option<&str>,
) -> DeviceApprovalOutcome {
    DeviceApprovalOutcome {
        fingerprint: Some(fingerprint.into()),
        result: Ok(ApprovalInfo {
            ok: true,
            status,
            requested_user: Some("alice".into()),
            bound_user: bound.map(str::to_string),
        }),
    }
}

fn warning_outcome(fingerprint: Option<&str>, error: &str) -> DeviceApprovalOutcome {
    DeviceApprovalOutcome {
        fingerprint: fingerprint.map(str::to_string),
        result: Err(error.into()),
    }
}

// ─── absolute_to_sync_relative ───────────────────────────────────────────────

#[test]
fn absolute_to_sync_relative_inside_outside_and_relative_paths() {
    let root = Path::new("/tmp/sync-root");
    assert_eq!(
        absolute_to_sync_relative(Path::new("/tmp/sync-root/a/b.txt"), root),
        Some(PathBuf::from("a/b.txt"))
    );
    assert_eq!(
        absolute_to_sync_relative(Path::new("/tmp/sync-root/top.txt"), root),
        Some(PathBuf::from("top.txt"))
    );
    assert_eq!(
        absolute_to_sync_relative(Path::new("/tmp/sync-root"), root),
        None,
        "the root itself is not a restore target"
    );
    assert_eq!(
        absolute_to_sync_relative(Path::new("/tmp/elsewhere/out.txt"), root),
        None
    );
    assert_eq!(
        absolute_to_sync_relative(Path::new("/tmp/sync-root/../escape.txt"), root),
        Some(PathBuf::from("../escape.txt")),
        "lexical prefix strip keeps relative traversal for the engine to guard"
    );
    assert_eq!(
        absolute_to_sync_relative(Path::new("nested/out.txt"), root),
        Some(PathBuf::from("nested/out.txt"))
    );
    assert_eq!(
        absolute_to_sync_relative(Path::new("out.txt"), root),
        Some(PathBuf::from("out.txt"))
    );
    assert_eq!(absolute_to_sync_relative(Path::new(""), root), None);
}

// ─── trash helpers ───────────────────────────────────────────────────────────

#[test]
fn dest_input_override_handles_missing_blank_original_and_override() {
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    d.snapshot.trash = vec![trash_item("t1", "docs/a.txt")];

    assert_eq!(dest_input_override(&d, "t1"), None, "no cached input");
    d.trash_dests.insert("t1".into(), "   ".into());
    assert_eq!(dest_input_override(&d, "t1"), None, "blank input");
    d.trash_dests.insert("t1".into(), "docs/a.txt".into());
    assert_eq!(dest_input_override(&d, "t1"), None, "same as original");
    d.trash_dests.insert("t1".into(), "  docs/a.txt  ".into());
    assert_eq!(
        dest_input_override(&d, "t1"),
        None,
        "trimmed same as original"
    );
    d.trash_dests.insert("t1".into(), "  other/a.txt  ".into());
    assert_eq!(
        dest_input_override(&d, "t1"),
        Some(PathBuf::from("other/a.txt"))
    );
    d.trash_dests.insert("unknown".into(), "x.txt".into());
    assert_eq!(
        dest_input_override(&d, "unknown"),
        None,
        "no matching trash item"
    );
}

#[test]
fn prune_trash_dests_drops_stale_entries() {
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    d.snapshot.trash = vec![trash_item("a", "a.txt"), trash_item("b", "b.txt")];
    d.trash_dests.insert("a".into(), "x".into());
    d.trash_dests.insert("b".into(), "y".into());
    d.trash_dests.insert("stale".into(), "z".into());
    prune_trash_dests(&mut d);
    assert_eq!(d.trash_dests.len(), 2);
    assert_eq!(d.trash_dests.get("a").map(String::as_str), Some("x"));
    assert_eq!(d.trash_dests.get("b").map(String::as_str), Some("y"));
    assert!(!d.trash_dests.contains_key("stale"));
}

#[test]
fn do_restore_success_updates_snapshot_and_info() {
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    d.snapshot.trash = vec![trash_item("t1", "docs/a.txt")];
    d.trash_dests.insert("t1".into(), "old".into());
    d.trash_error = Some("previous".into());
    d.state.write().trash = vec![trash_item("t1", "docs/a.txt")];

    let mut seen_dest: Option<PathBuf> = None;
    do_restore_with(
        &mut d,
        "t1",
        Some(PathBuf::from("restored/a.txt")),
        |id, dest| {
            assert_eq!(id, "t1");
            seen_dest = dest.map(Path::to_path_buf);
            Ok(PathBuf::from("restored/a.txt"))
        },
    );
    assert_eq!(seen_dest, Some(PathBuf::from("restored/a.txt")));
    assert_eq!(d.trash_error, None);
    assert_eq!(d.trash_info.as_deref(), Some("Restored to restored/a.txt."));
    assert_eq!(d.snapshot.trash.len(), 1);
    assert_eq!(d.trash_dests.get("t1").map(String::as_str), Some("old"));
}

#[test]
fn do_restore_error_mapping_exists_not_found_and_generic() {
    // Overwrite guard branch.
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    d.snapshot.trash = vec![trash_item("t1", "a.txt")];
    d.trash_info = Some("old info".into());
    do_restore_with(&mut d, "t1", None, |_, _| {
        Err("destination already exists: a.txt".into())
    });
    assert!(d
        .trash_error
        .as_deref()
        .unwrap()
        .contains("Nothing was overwritten"));
    assert_eq!(d.trash_info, None);

    // "exists" alone also maps to the overwrite guard.
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    do_restore_with(&mut d, "t1", None, |_, _| Err("target exists".into()));
    assert!(d
        .trash_error
        .as_deref()
        .unwrap()
        .contains("already has a file or folder"));

    // Entry missing from trash: refresh snapshot, prune cached dests.
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    d.state.write().trash = vec![trash_item("still", "s.txt")];
    d.trash_dests.insert("gone".into(), "x".into());
    d.trash_dests.insert("still".into(), "y".into());
    do_restore_with(&mut d, "gone", None, |_, _| {
        Err("no trash entry with id gone".into())
    });
    assert!(d
        .trash_error
        .as_deref()
        .unwrap()
        .contains("no longer in the trash"));
    assert_eq!(d.snapshot.trash.len(), 1);
    assert_eq!(d.snapshot.trash[0].id, "still");
    assert_eq!(d.trash_dests.len(), 1);
    assert!(d.trash_dests.contains_key("still"));
    assert_eq!(d.trash_info, None);

    // Generic engine error.
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    do_restore_with(&mut d, "t1", None, |_, _| Err("boom".into()));
    assert_eq!(d.trash_error.as_deref(), Some("Could not restore: boom"));
    assert_eq!(d.trash_info, None);
}

#[test]
fn do_restore_without_engine_reports_not_ready() {
    let mut d = test_dashboard(cfg_for(PathBuf::from("/tmp/sync")));
    do_restore(&mut d, "missing", None);
    let err = d.trash_error.as_deref().expect("error set");
    assert!(err.contains("Could not restore:"), "err: {err}");
    assert!(err.contains("not ready"), "err: {err}");
}

// ─── file tree logic ─────────────────────────────────────────────────────────

#[test]
fn toggle_expanded_only_flips_directories_and_finds_nested_nodes() {
    let mut tree = sample_tree();
    toggle_expanded(&mut tree, 1);
    assert!(!find_node(&tree, 1).unwrap().expanded);
    toggle_expanded(&mut tree, 2);
    assert!(!find_node(&tree, 2).unwrap().expanded);
    toggle_expanded(&mut tree, 3); // file: ignored
    assert!(!find_node(&tree, 3).unwrap().expanded);
    toggle_expanded(&mut tree, 999); // unknown id
    toggle_expanded(&mut tree, 1);
    assert!(find_node(&tree, 1).unwrap().expanded);
}

#[test]
fn apply_exclusion_state_sets_inclusion_from_configured_rules() {
    let cfg = GuiConfig {
        server_url: String::new(),
        shares: vec![share_cfg("Docs", PathBuf::from("/root"))],
        exclude_patterns: vec!["dir".into(), "free.txt".into()],
        exclude_regex: vec![],
        log_level: None,
    };
    let exclusions = compiled_exclusions(&cfg);
    let mut tree = sample_tree();
    apply_exclusion_state(&mut tree, Path::new("/root"), &exclusions, false);
    // Root itself stays included; exact directory rule excludes dir and
    // descendants; exact file rule excludes only that file.
    assert!(find_node(&tree, 1).unwrap().included);
    assert!(!find_node(&tree, 2).unwrap().included);
    assert!(!find_node(&tree, 3).unwrap().included);
    assert!(!find_node(&tree, 4).unwrap().included);
    assert!(find_node(&tree, 5).unwrap().included);

    let cfg2 = GuiConfig {
        server_url: String::new(),
        shares: vec![share_cfg("Docs", PathBuf::from("/root"))],
        exclude_patterns: vec!["dir/**".into()],
        exclude_regex: vec![],
        log_level: None,
    };
    let exclusions2 = compiled_exclusions(&cfg2);
    let mut tree2 = sample_tree();
    apply_exclusion_state(&mut tree2, Path::new("/root"), &exclusions2, false);
    assert!(!find_node(&tree2, 2).unwrap().included);
    assert!(!find_node(&tree2, 3).unwrap().included);
    assert!(!find_node(&tree2, 4).unwrap().included);
    assert!(find_node(&tree2, 5).unwrap().included);
}

#[test]
fn collect_and_apply_expanded_state_roundtrip() {
    let mut tree = sample_tree();
    toggle_expanded(&mut tree, 1);
    toggle_expanded(&mut tree, 2);

    let mut map = HashMap::new();
    collect_expanded_state(&tree, &mut map);
    assert_eq!(map.get("/root"), Some(&false));
    assert_eq!(map.get("/root/dir"), Some(&false));
    assert_eq!(map.get("/root/dir/a.txt"), Some(&false));
    assert_eq!(map.get("/root/c.txt"), Some(&false));

    let mut fresh = sample_tree();
    apply_expanded_state(&mut fresh, &map);
    assert!(!find_node(&fresh, 1).unwrap().expanded);
    assert!(!find_node(&fresh, 2).unwrap().expanded);
    assert!(find_node(&fresh, 1).unwrap().included);
    assert!(find_node(&fresh, 3).unwrap().included);

    // Applying an empty map leaves defaults intact.
    let mut untouched = sample_tree();
    apply_expanded_state(&mut untouched, &HashMap::new());
    assert!(find_node(&untouched, 1).unwrap().expanded);
}

#[test]
fn scan_file_tree_sorts_filters_and_sets_initial_expansion() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("zeta/inner")).unwrap();
    std::fs::create_dir_all(root.join("alpha")).unwrap();
    std::fs::create_dir_all(root.join(".hidden_dir")).unwrap();
    std::fs::write(root.join("b.txt"), b"b").unwrap();
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    std::fs::write(root.join(".hidden.txt"), b"h").unwrap();
    std::fs::write(root.join("zeta/inner/deep.txt"), b"d").unwrap();

    let tree = scan_file_tree(root);
    assert_eq!(tree.len(), 1);
    let top = &tree[0];
    assert!(top.is_dir);
    assert!(top.expanded, "root starts expanded");
    assert!(top.included);
    assert_eq!(top.name, root.file_name().unwrap().to_string_lossy());
    assert_eq!(top.path, root.to_string_lossy());

    let names: Vec<&str> = top.children.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["alpha", "zeta", "a.txt", "b.txt"]);

    let zeta = top
        .children
        .iter()
        .find(|n| n.name == "zeta")
        .expect("zeta");
    assert!(zeta.is_dir);
    assert!(!zeta.expanded, "child directories start collapsed");
    assert_eq!(zeta.children.len(), 1);
    let inner = &zeta.children[0];
    assert_eq!(inner.name, "inner");
    assert!(!inner.expanded);
    assert_eq!(inner.children.len(), 1);
    assert_eq!(inner.children[0].name, "deep.txt");
    assert!(!inner.children[0].is_dir);
    assert!(inner.children[0].included);
}

#[test]
fn scan_file_tree_missing_root_yields_empty_root_node() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("not-there");
    let tree = scan_file_tree(&missing);
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].name, "not-there");
    assert!(tree[0].is_dir);
    assert!(tree[0].expanded);
    assert!(tree[0].children.is_empty());
}

#[test]
fn scan_file_tree_with_config_applies_glob_regex_and_dir_probe_rules() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("build/nested")).unwrap();
    std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("build/nested/deep.bin"), b"x").unwrap();
    std::fs::write(root.join("node_modules/pkg/index.js"), b"x").unwrap();
    std::fs::write(root.join("docs/keep.txt"), b"x").unwrap();
    std::fs::write(root.join("src/main.rs"), b"x").unwrap();
    std::fs::write(root.join("debug.log"), b"x").unwrap();

    let cfg = GuiConfig {
        server_url: String::new(),
        shares: vec![share_cfg("Docs", root.to_path_buf())],
        exclude_patterns: vec!["build/**".into(), "*.log".into()],
        exclude_regex: vec![r"^node_modules/".into()],
        log_level: None,
    };
    let tree = scan_file_tree_with_config(root, &cfg);
    let top = &tree[0];
    assert!(top.included, "share root itself stays included");

    let build = top.children.iter().find(|n| n.name == "build").unwrap();
    assert!(!build.included, "build/** probe must uncheck build dir");
    assert!(
        !build.children[0].included,
        "nested dir excluded by ancestor"
    );
    assert!(!build.children[0].children[0].included);

    let node_modules = top
        .children
        .iter()
        .find(|n| n.name == "node_modules")
        .unwrap();
    assert!(
        !node_modules.included,
        "regex matching dir content unchecks it"
    );
    assert!(!node_modules.children[0].included);
    assert!(!node_modules.children[0].children[0].included);

    let debug_log = top.children.iter().find(|n| n.name == "debug.log").unwrap();
    assert!(!debug_log.included, "glob matched file excluded");

    let docs = top.children.iter().find(|n| n.name == "docs").unwrap();
    assert!(docs.included);
    assert!(docs.children[0].included);
    let src = top.children.iter().find(|n| n.name == "src").unwrap();
    assert!(src.included);
    assert!(src.children[0].included);
}

#[test]
fn refresh_file_tree_with_config_preserves_expanded_and_applies_exclusions_to_new_files() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("dir")).unwrap();
    std::fs::create_dir_all(root.join("build")).unwrap();
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    std::fs::write(root.join("b.txt"), b"b").unwrap();
    std::fs::write(root.join("build/out.bin"), b"x").unwrap();

    let cfg = GuiConfig {
        server_url: String::new(),
        shares: vec![share_cfg("Docs", root.to_path_buf())],
        exclude_patterns: vec!["b.txt".into(), "build/**".into()],
        exclude_regex: vec![],
        log_level: None,
    };
    let mut old_tree = scan_file_tree_with_config(root, &cfg);
    let dir_path = root.join("dir").to_string_lossy().into_owned();
    find_mut_by_path(&mut old_tree, &dir_path).unwrap().expanded = true;

    std::fs::remove_file(root.join("a.txt")).unwrap();
    std::fs::write(root.join("c.txt"), b"c").unwrap();
    std::fs::write(root.join("dir/new.txt"), b"n").unwrap();

    let refreshed = refresh_file_tree_with_config(&old_tree, root, &cfg);
    let top = find_node(&refreshed, refreshed[0].id).unwrap();
    let names: Vec<&str> = top.children.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["build", "dir", "b.txt", "c.txt"]);
    let dir = top.children.iter().find(|n| n.name == "dir").unwrap();
    assert!(dir.expanded, "user expansion state preserved");
    assert!(dir.included);
    assert!(
        dir.children
            .iter()
            .find(|n| n.name == "new.txt")
            .unwrap()
            .included
    );
    let b = top.children.iter().find(|n| n.name == "b.txt").unwrap();
    assert!(!b.included, "configured exclusion applies after refresh");
    let c = top.children.iter().find(|n| n.name == "c.txt").unwrap();
    assert!(
        c.included,
        "new files inherit inclusion from current exclusions"
    );
    let build = top.children.iter().find(|n| n.name == "build").unwrap();
    assert!(!build.included);
    assert!(!build.children[0].included);
}

// ─── Setup update paths ──────────────────────────────────────────────────────

#[test]
fn setup_server_step_autofills_sync_addr_and_validates_both_fields() {
    let (mut gui, _tx) = setup_gui();
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);

    // Editing the server URL auto-fills the sync address from its host.
    let _ = gui.update(Message::ServerUrlInput("http://192.168.1.10:9000".into()));
    let s = setup_ref(&gui);
    assert_eq!(s.server_url_input, "http://192.168.1.10:9000");
    assert_eq!(s.sync_addr_input, "192.168.1.10:7878");
    assert!(s.sync_addr_auto);

    // Changing the URL again updates the still auto-derived sync address.
    let _ = gui.update(Message::ServerUrlInput("https://host.example:9000/base".into()));
    let s = setup_ref(&gui);
    assert_eq!(s.sync_addr_input, "host.example:7878");

    // A manual sync-address edit is preserved across later URL edits.
    let _ = gui.update(Message::SyncAddrInput("custom:9999".into()));
    assert!(!setup_ref(&gui).sync_addr_auto);
    let _ = gui.update(Message::ServerUrlInput("http://other:9000".into()));
    assert_eq!(setup_ref(&gui).sync_addr_input, "custom:9999");

    // Clearing the sync address re-enables auto-fill on the next URL edit.
    let _ = gui.update(Message::SyncAddrInput("  ".into()));
    let _ = gui.update(Message::ServerUrlInput("http://fresh:9000".into()));
    assert_eq!(setup_ref(&gui).sync_addr_input, "fresh:7878");

    // Invalid URL stays on the Server step with an inline error.
    let _ = gui.update(Message::ServerUrlInput("not-a-url".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert!(setup_ref(&gui).error.as_deref().unwrap().contains("Server URL"));

    // Empty host from `http://` is rejected.
    let _ = gui.update(Message::ServerUrlInput("http://".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert!(setup_ref(&gui).error.as_deref().unwrap().contains("host"));

    // Valid URL but malformed sync address is rejected.
    let _ = gui.update(Message::ServerUrlInput("http://192.168.1.10:9000/".into()));
    let _ = gui.update(Message::SyncAddrInput("192.168.1.10".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert!(setup_ref(&gui)
        .error
        .as_deref()
        .unwrap()
        .contains("host:port"));

    // Both valid -> Login step, values normalized.
    let _ = gui.update(Message::SyncAddrInput(" 192.168.1.10:7878 ".into()));
    let _ = gui.update(Message::SetupNext);
    let s = setup_ref(&gui);
    assert_eq!(s.step, SetupStep::Login);
    assert_eq!(s.error, None);
    assert_eq!(s.server_url_input, "http://192.168.1.10:9000");
    assert_eq!(s.sync_addr_input, "192.168.1.10:7878");
}

#[test]
fn setup_login_validates_inputs_handles_success_and_failure() {
    let (mut gui, _tx) = setup_gui();
    advance_to_login(&mut gui);

    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Login);

    // Empty username/password are validated locally.
    let _ = gui.update(Message::SetupLogin);
    assert_eq!(
        setup_ref(&gui).login_error.as_deref(),
        Some("Enter your username.")
    );
    assert!(!setup_ref(&gui).login_pending);

    let _ = gui.update(Message::UsernameInput(" alice ".into()));
    let _ = gui.update(Message::SetupLogin);
    assert_eq!(
        setup_ref(&gui).login_error.as_deref(),
        Some("Enter your password.")
    );

    // Valid input marks a pending login and ignores duplicates while pending.
    let _ = gui.update(Message::PasswordInput("secret".into()));
    let _ = gui.update(Message::SetupLogin);
    {
        let s = setup_ref(&gui);
        assert!(s.login_pending);
        assert_eq!(s.login_error, None);
        assert_eq!(s.password_input, "secret");
    }
    let _ = gui.update(Message::SetupLogin);
    assert!(setup_ref(&gui).login_pending);

    // Failure clears pending and surfaces the inline error.
    let _ = gui.update(Message::LoginFinished(Err(
        "Invalid username or password.".into(),
    )));
    {
        let s = setup_ref(&gui);
        assert!(!s.login_pending);
        assert_eq!(
            s.login_error.as_deref(),
            Some("Invalid username or password.")
        );
        assert_eq!(s.step, SetupStep::Login);
        assert_eq!(s.password_input, "secret");
        assert!(s.session_token.is_none());
    }

    // Success stores the session in memory, clears the password, and moves
    // to the Shares step while fetching.
    let _ = gui.update(Message::LoginFinished(Ok(LoginSession {
        username: "alice".into(),
        display_name: Some("Alice".into()),
        token: "session-token".into(),
    })));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Shares);
        assert!(!s.login_pending);
        assert_eq!(s.login_error, None);
        assert_eq!(s.password_input, "");
        assert_eq!(s.username_input, " alice ");
        assert_eq!(s.signed_in_user.as_deref(), Some("alice"));
        assert_eq!(s.signed_in_display_name.as_deref(), Some("Alice"));
        assert_eq!(s.session_token.as_deref(), Some("session-token"));
        assert!(s.shares_pending);
        assert!(s.shares.is_empty());
        assert_eq!(s.fingerprint, None);
    }
}

#[test]
fn setup_shares_fetch_selection_folder_validation_and_navigation() {
    let (mut gui, _tx) = setup_gui();
    advance_to_shares(&mut gui);
    assert_eq!(setup_ref(&gui).step, SetupStep::Shares);

    // Empty list is represented as an empty vec without an error.
    let _ = gui.update(Message::SharesFetched(Ok(Vec::new())));
    {
        let s = setup_ref(&gui);
        assert!(!s.shares_pending);
        assert!(s.shares.is_empty());
        assert_eq!(s.shares_error, None);
    }

    // Fetch error surfaces and Retry clears it while pending.
    let _ = gui.update(Message::SharesFetched(Err("connection refused".into())));
    assert_eq!(
        setup_ref(&gui).shares_error.as_deref(),
        Some("connection refused")
    );
    let _ = gui.update(Message::SetupSharesRetry);
    {
        let s = setup_ref(&gui);
        assert!(s.shares_pending);
        assert_eq!(s.shares_error, None);
    }

    // Populated shares require choosing one and entering a local folder.
    let _ = gui.update(Message::SharesFetched(Ok(vec![
        sample_share("Docs"),
        sample_share("Media"),
    ])));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.shares.len(), 2);
        assert_eq!(s.selected_share, None);
    }
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Shares);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Choose a share to sync.")
    );

    let _ = gui.update(Message::SetupSelectShare(1));
    assert_eq!(setup_ref(&gui).selected_share, Some(1));
    assert_eq!(setup_ref(&gui).error, None);
    let _ = gui.update(Message::SetupSelectShare(99));
    assert_eq!(setup_ref(&gui).selected_share, Some(1));

    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Shares);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Please select a sync folder.")
    );

    // Picker and text input both update the local folder.
    let _ = gui.update(Message::FolderPicked(Some(PathBuf::from("/picked"))));
    assert_eq!(setup_ref(&gui).folder_input, "/picked");
    let _ = gui.update(Message::FolderPicked(None));
    assert_eq!(setup_ref(&gui).folder_input, "/picked");
    let _ = gui.update(Message::FolderInput(" /tmp/sync ".into()));

    let _ = gui.update(Message::SetupNext);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Review);
        assert_eq!(s.error, None);
        assert_eq!(s.folder_input, "/tmp/sync");
        assert_eq!(s.approval, DeviceApprovalState::Requesting);
        assert_eq!(s.fingerprint, None);
        assert!(s.node_id.starts_with("gui-"), "node_id={}", s.node_id);
    }

    // Back from Review keeps the share/folder and resets approval state.
    let _ = gui.update(Message::SetupBack);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Shares);
        assert_eq!(s.selected_share, Some(1));
        assert_eq!(s.folder_input, "/tmp/sync");
        assert_eq!(s.approval, DeviceApprovalState::Idle);
        assert_eq!(s.fingerprint, None);
    }

    // Back from Shares clears the session and returns to Login.
    let _ = gui.update(Message::SetupBack);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Login);
        assert!(s.session_token.is_none());
        assert!(s.signed_in_user.is_none());
        assert!(s.shares.is_empty());
        assert_eq!(s.selected_share, None);
        assert_eq!(s.password_input, "");
    }

    // Logout from Shares does the same but is ignored once on Login.
    let _ = gui.update(Message::UsernameInput("alice".into()));
    let _ = gui.update(Message::PasswordInput("secret".into()));
    let _ = gui.update(Message::LoginFinished(Ok(LoginSession {
        username: "alice".into(),
        display_name: None,
        token: "tok".into(),
    })));
    assert_eq!(setup_ref(&gui).step, SetupStep::Shares);
    let _ = gui.update(Message::SetupLogout);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Login);
        assert!(s.session_token.is_none());
        assert!(s.shares.is_empty());
        assert_eq!(s.password_input, "");
    }

    // Back from Login clears auth and returns to Server; Server Back is a no-op.
    let _ = gui.update(Message::SetupBack);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Server);
        assert!(s.session_token.is_none());
        assert!(s.login_error.is_none());
    }
    let _ = gui.update(Message::SetupBack);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
}

#[test]
fn setup_review_device_approval_states_and_retry() {
    let (mut gui, _tx) = setup_gui();
    advance_to_review(&mut gui);
    assert_eq!(
        setup_ref(&gui).session_token.as_deref(),
        Some("session-token")
    );

    // Pending uses requested_user when bound_user is absent.
    let _ = gui.update(Message::DeviceApprovalFinished(approval_outcome(
        "fingerprint-1",
        ApprovalStatus::Pending,
        None,
    )));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.fingerprint.as_deref(), Some("fingerprint-1"));
        assert_eq!(s.approval, DeviceApprovalState::Pending);
        assert_eq!(s.approval_user.as_deref(), Some("alice"));
    }

    // Allowed prefers bound_user.
    let _ = gui.update(Message::DeviceApprovalFinished(approval_outcome(
        "fingerprint-1",
        ApprovalStatus::Allowed,
        Some("bob"),
    )));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.approval, DeviceApprovalState::Allowed);
        assert_eq!(s.approval_user.as_deref(), Some("bob"));
    }

    // Rejected is surfaced as its own state.
    let _ = gui.update(Message::DeviceApprovalFinished(approval_outcome(
        "fingerprint-1",
        ApprovalStatus::Rejected,
        Some("alice"),
    )));
    assert_eq!(setup_ref(&gui).approval, DeviceApprovalState::Rejected);

    // A failed approval request is a non-blocking warning with fingerprint.
    let _ = gui.update(Message::DeviceApprovalFinished(warning_outcome(
        Some("fingerprint-2"),
        "Approval request failed (HTTP 404).",
    )));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.fingerprint.as_deref(), Some("fingerprint-2"));
        assert_eq!(
            s.approval,
            DeviceApprovalState::Unavailable("Approval request failed (HTTP 404).".into())
        );
    }

    // An identity failure leaves prior fingerprint untouched but warns.
    let _ = gui.update(Message::DeviceApprovalFinished(warning_outcome(
        None,
        "identity unavailable",
    )));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.fingerprint.as_deref(), Some("fingerprint-2"));
        assert_eq!(
            s.approval,
            DeviceApprovalState::Unavailable("identity unavailable".into())
        );
    }

    // Retry re-enters Requesting without changing step.
    let _ = gui.update(Message::RetryApproval);
    assert_eq!(setup_ref(&gui).step, SetupStep::Review);
    assert_eq!(setup_ref(&gui).approval, DeviceApprovalState::Requesting);

    // Approval responses are ignored outside Review.
    let _ = gui.update(Message::SetupBack);
    let _ = gui.update(Message::DeviceApprovalFinished(approval_outcome(
        "late-fp",
        ApprovalStatus::Allowed,
        Some("alice"),
    )));
    assert_eq!(setup_ref(&gui).fingerprint, None);
    assert_eq!(setup_ref(&gui).approval, DeviceApprovalState::Idle);

    // Retry without a session token reports an inline warning state.
    setup_mut(&mut gui).step = SetupStep::Review;
    setup_mut(&mut gui).session_token = None;
    let _ = gui.update(Message::RetryApproval);
    assert!(matches!(
        setup_ref(&gui).approval,
        DeviceApprovalState::Unavailable(_)
    ));
}

static SETUP_SAVED_CFGS: std::sync::Mutex<Vec<GuiConfig>> = std::sync::Mutex::new(Vec::new());

fn record_setup_save(cfg: &GuiConfig) -> std::io::Result<()> {
    SETUP_SAVED_CFGS.lock().unwrap().push(cfg.clone());
    Ok(())
}

#[test]
fn setup_connect_builds_valid_config_saves_and_switches_dashboard() {
    SETUP_SAVED_CFGS.lock().unwrap().clear();
    let (mut gui, _tx) = setup_gui();
    advance_to_review(&mut gui);
    let _ = gui.update(Message::DeviceApprovalFinished(approval_outcome(
        "fp",
        ApprovalStatus::Pending,
        None,
    )));

    // Save failure surfaces the error and stays on Review.
    gui.save_config = save_fail;
    gui.build_dashboard = test_dashboard;
    let _ = gui.update(Message::SetupConnect);
    assert_eq!(setup_ref(&gui).step, SetupStep::Review);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Failed to save config: disk full")
    );

    // Success saves the expected single-share config then opens Dashboard.
    gui.save_config = record_setup_save;
    let _ = gui.update(Message::SetupConnect);
    let expected = GuiConfig {
        server_url: "http://192.168.1.10:9000".into(),
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "192.168.1.10:7878".into(),
            local: PathBuf::from("/tmp/sync"),
            share_id: String::new(),
            adopt: false,
        }],
        exclude_patterns: Vec::new(),
        exclude_regex: Vec::new(),
        log_level: None,
    };
    assert_eq!(
        SETUP_SAVED_CFGS.lock().unwrap().as_slice(),
        &[expected.clone()]
    );
    let d = dashboard_ref(&gui);
    assert_eq!(d.config, expected);
    assert_eq!(d.active_tab, SideTab::Stats);
    assert_eq!(d.selected_share, "Docs");
    assert!(d.file_tree.is_empty());
}

#[test]
fn setup_connect_rejects_incomplete_state_without_saving() {
    SETUP_SAVED_CFGS.lock().unwrap().clear();
    let (mut gui, _tx) = setup_gui();
    gui.save_config = record_setup_save;
    {
        let s = setup_mut(&mut gui);
        s.step = SetupStep::Review;
    }
    let _ = gui.update(Message::SetupConnect);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Review);
        assert_eq!(s.error.as_deref(), Some("Enter the server URL first."));
    }
    assert!(SETUP_SAVED_CFGS.lock().unwrap().is_empty());

    // Missing share / folder / invalid sync address are also rejected.
    let (mut gui, _tx) = setup_gui();
    gui.save_config = record_setup_save;
    {
        let s = setup_mut(&mut gui);
        s.step = SetupStep::Review;
        s.server_url_input = "http://192.168.1.10:9000".into();
        s.sync_addr_input = "192.168.1.10:7878".into();
    }
    let _ = gui.update(Message::SetupConnect);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Choose a share to sync.")
    );
    {
        let s = setup_mut(&mut gui);
        s.shares = vec![sample_share("Docs")];
        s.selected_share = Some(0);
    }
    let _ = gui.update(Message::SetupConnect);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Please select a sync folder.")
    );
    {
        let s = setup_mut(&mut gui);
        s.folder_input = "/tmp/sync".into();
        s.sync_addr_input = "not-an-address".into();
    }
    let _ = gui.update(Message::SetupConnect);
    assert!(setup_ref(&gui)
        .error
        .as_deref()
        .unwrap()
        .contains("host:port"));
    assert!(SETUP_SAVED_CFGS.lock().unwrap().is_empty());
}

static CONFIG_OPENED_PATHS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn record_config_open(path: &Path) {
    CONFIG_OPENED_PATHS.lock().unwrap().push(path.to_path_buf());
}

fn config_error_screen_for(
    dir: &Path,
) -> (
    FileSyncGui,
    crossbeam_channel::Sender<TrayEvent>,
    ConfigErrorState,
) {
    let raw = "[[shares]\nbroken = ".to_string();
    fs::create_dir_all(dir).unwrap();
    let path = GuiConfig::config_path_in(dir);
    fs::write(&path, &raw).unwrap();
    let state = match GuiConfig::load_status_from_dir(dir) {
        ConfigLoad::Invalid { path, message, raw } => ConfigErrorState {
            path,
            message,
            raw,
            action_error: None,
        },
        other => panic!("expected invalid config, got {other:?}"),
    };
    let (gui, tx) = make_gui_in(Screen::ConfigError(state.clone_for_test()), dir.to_path_buf());
    (gui, tx, state)
}

impl ConfigErrorState {
    fn clone_for_test(&self) -> Self {
        Self {
            path: self.path.clone(),
            message: self.message.clone(),
            raw: self.raw.clone(),
            action_error: self.action_error.clone(),
        }
    }
}

#[test]
fn config_error_screen_actions_backup_retry_and_open_folder() {
    CONFIG_OPENED_PATHS.lock().unwrap().clear();
    let tmp = TempDir::new().unwrap();
    let (mut gui, _tx, state) = config_error_screen_for(tmp.path());
    assert_eq!(state.path, GuiConfig::config_path_in(tmp.path()));
    assert!(state.message.contains("Invalid TOML"));
    assert_eq!(state.raw, "[[shares]\nbroken = ");

    // The view renders (including raw preview) without panicking.
    let main_id = gui.main_window.expect("main window");
    let _ = gui.view(main_id);

    // Open config folder invokes the injected opener with the containing dir.
    gui.open_path = record_config_open;
    let _ = gui.update(Message::ConfigOpenFolder);
    {
        let opened = CONFIG_OPENED_PATHS.lock().unwrap();
        assert_eq!(opened.as_slice(), &[tmp.path().to_path_buf()]);
    }

    // Nothing is backed up until the explicit button is pressed.
    assert!(!tmp.path().join("config.toml.bak").exists());
    let _ = gui.update(Message::ConfigBackupAndSetup);
    let backup = tmp.path().join("config.toml.bak");
    assert_eq!(fs::read_to_string(&backup).unwrap(), "[[shares]\nbroken = ");
    assert_eq!(
        fs::read_to_string(GuiConfig::config_path_in(tmp.path())).unwrap(),
        "[[shares]\nbroken = "
    );
    match &gui.screen {
        Screen::Setup(s) => {
            assert_eq!(s.step, SetupStep::Server);
            assert!(s.server_url_input.is_empty());
        }
        _ => panic!("expected Setup after successful backup"),
    }
    // Second explicit backup uses a unique timestamped path.
    let raw2 = "still = [broken";
    fs::write(GuiConfig::config_path_in(tmp.path()), raw2).unwrap();
    {
        let s = ConfigErrorState {
            path: GuiConfig::config_path_in(tmp.path()),
            message: "Invalid TOML".into(),
            raw: raw2.into(),
            action_error: None,
        };
        gui.screen = Screen::ConfigError(s);
    }
    let _ = gui.update(Message::ConfigBackupAndSetup);
    assert_eq!(fs::read_to_string(&backup).unwrap(), "[[shares]\nbroken = ");
    let unique = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.toml.bak-")
        })
        .expect("unique config backup");
    assert_eq!(fs::read_to_string(unique.path()).unwrap(), raw2);

    // Backup failure (missing file) stays on the error screen and reports it.
    fs::remove_file(GuiConfig::config_path_in(tmp.path())).unwrap();
    {
        let s = ConfigErrorState {
            path: GuiConfig::config_path_in(tmp.path()),
            message: "Invalid TOML".into(),
            raw: "[broken".into(),
            action_error: None,
        };
        gui.screen = Screen::ConfigError(s);
    }
    let _ = gui.update(Message::ConfigBackupAndSetup);
    match &gui.screen {
        Screen::ConfigError(s) => {
            assert!(s
                .action_error
                .as_deref()
                .unwrap()
                .starts_with("Could not back up config:"));
        }
        _ => panic!("expected to stay on ConfigError after backup failure"),
    }
}

#[test]
fn config_error_retry_reloads_missing_valid_and_invalid_statuses() {
    let tmp = TempDir::new().unwrap();
    let path = GuiConfig::config_path_in(tmp.path());
    let cfg = cfg_for(tmp.path().join("sync"));
    let (mut gui, _tx) = make_gui_in(Screen::ConfigError(ConfigErrorState {
        path: path.clone(),
        message: "Invalid TOML: old".into(),
        raw: "old = [".into(),
        action_error: None,
    }), tmp.path().to_path_buf());
    gui.build_dashboard = test_dashboard;

    // Still invalid: refreshes the error state detail.
    fs::create_dir_all(tmp.path()).unwrap();
    fs::write(&path, "[[shares]\nbroken = ").unwrap();
    let _ = gui.update(Message::ConfigRetry);
    match &gui.screen {
        Screen::ConfigError(s) => {
            assert!(s.message.contains("Invalid TOML"), "{}", s.message);
            assert_eq!(s.raw, "[[shares]\nbroken = ");
        }
        _ => panic!("expected ConfigError after retry"),
    }

    // Valid config on disk opens Dashboard.
    fs::write(&path, cfg.to_toml_string().unwrap()).unwrap();
    let _ = gui.update(Message::ConfigRetry);
    match &gui.screen {
        Screen::Dashboard(d) => assert_eq!(d.config, cfg),
        _ => panic!("expected Dashboard after retry with valid config"),
    }

    // Missing config starts Setup.
    fs::remove_file(&path).unwrap();
    gui.screen = Screen::ConfigError(ConfigErrorState {
        path: path.clone(),
        message: "stale".into(),
        raw: String::new(),
        action_error: None,
    });
    let _ = gui.update(Message::ConfigRetry);
    match &gui.screen {
        Screen::Setup(s) => assert_eq!(s.step, SetupStep::Server),
        _ => panic!("expected Setup after retry with missing config"),
    }
}

#[test]
fn setup_messages_are_ignored_on_dashboard_and_config_error() {
    let (mut dash, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    let before = dashboard_ref(&dash).config.clone();
    let _ = dash.update(Message::ServerUrlInput("ignored".into()));
    let _ = dash.update(Message::SyncAddrInput("ignored".into()));
    let _ = dash.update(Message::UsernameInput("ignored".into()));
    let _ = dash.update(Message::PasswordInput("ignored".into()));
    let _ = dash.update(Message::SetupLogin);
    let _ = dash.update(Message::LoginFinished(Err("ignored".into())));
    let _ = dash.update(Message::FolderInput("ignored".into()));
    let _ = dash.update(Message::FolderPicked(Some(PathBuf::from("/ignored"))));
    let _ = dash.update(Message::SetupSharesRetry);
    let _ = dash.update(Message::SharesFetched(Err("ignored".into())));
    let _ = dash.update(Message::SetupSelectShare(0));
    let _ = dash.update(Message::SetupLogout);
    let _ = dash.update(Message::SetupNext);
    let _ = dash.update(Message::SetupBack);
    let _ = dash.update(Message::RetryApproval);
    let _ = dash.update(Message::DeviceApprovalFinished(approval_outcome(
        "fp",
        ApprovalStatus::Allowed,
        Some("bob"),
    )));
    let _ = dash.update(Message::SetupConnect);
    let _ = dash.update(Message::ConfigOpenFolder);
    let _ = dash.update(Message::ConfigRetry);
    let _ = dash.update(Message::ConfigBackupAndSetup);
    assert_eq!(dashboard_ref(&dash).config, before);
    match &dash.screen {
        Screen::Dashboard(_) => {}
        _ => panic!("dashboard should remain visible"),
    }
}

// ─── Dashboard actions ───────────────────────────────────────────────────────

#[test]
fn dashboard_toggle_pause_log_panel_and_tabs() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    assert!(!dashboard_ref(&gui).manager.is_paused());

    let _ = gui.update(Message::TogglePause);
    assert!(dashboard_ref(&gui).manager.is_paused());
    assert_eq!(
        dashboard_ref(&gui).state.read().status,
        ConnectionStatus::Paused
    );

    let _ = gui.update(Message::TogglePause);
    assert!(!dashboard_ref(&gui).manager.is_paused());

    assert!(!dashboard_ref(&gui).log_expanded);
    let _ = gui.update(Message::ToggleLogPanel);
    assert!(dashboard_ref(&gui).log_expanded);
    let _ = gui.update(Message::ToggleLogPanel);
    assert!(!dashboard_ref(&gui).log_expanded);

    let _ = gui.update(Message::SelectTab(SideTab::Trash));
    assert_eq!(dashboard_ref(&gui).active_tab, SideTab::Trash);
    let _ = gui.update(Message::SelectTab(SideTab::Conflicts));
    assert_eq!(dashboard_ref(&gui).active_tab, SideTab::Conflicts);
}

#[test]
fn dashboard_adopt_and_retry_unknown_share_updates_snapshot() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    let before_logs = dashboard_ref(&gui).state.read().log.entries().len();
    let _ = gui.update(Message::AdoptShare("Missing".into()));
    let _ = gui.update(Message::RetryShare("Missing".into()));
    assert_eq!(
        dashboard_ref(&gui).state.read().log.entries().len(),
        before_logs
    );
    assert!(dashboard_ref(&gui).snapshot.log.entries().is_empty());
}

#[test]
fn dashboard_refresh_and_trash_input_updates_snapshot() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    {
        let d = dashboard_mut(&mut gui);
        d.state.write().trash = vec![trash_item("t1", "a.txt")];
        d.trash_dests.insert("t1".into(), "x".into());
        d.trash_dests.insert("stale".into(), "y".into());
    }
    let _ = gui.update(Message::RefreshTrash);
    let d = dashboard_ref(&gui);
    assert_eq!(d.trash_info.as_deref(), Some("Trash list refreshed."));
    assert_eq!(d.snapshot.trash.len(), 1);
    assert_eq!(d.trash_dests.len(), 1);
    assert!(d.trash_dests.contains_key("t1"));

    let _ = gui.update(Message::TrashDestInput {
        id: "t1".into(),
        value: "new/a.txt".into(),
    });
    assert_eq!(
        dashboard_ref(&gui)
            .trash_dests
            .get("t1")
            .map(String::as_str),
        Some("new/a.txt")
    );
}

#[test]
fn dashboard_restore_trash_message_uses_override_and_reports_error() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    {
        let d = dashboard_mut(&mut gui);
        d.snapshot.trash = vec![trash_item("t1", "docs/a.txt")];
        d.trash_dests.insert("t1".into(), "other/a.txt".into());
        d.trash_info = Some("prior".into());
    }
    // No engine on the test manager -> deterministic error result.
    let _ = gui.update(Message::RestoreTrash {
        id: "t1".into(),
        dest: None,
    });
    let d = dashboard_ref(&gui);
    assert!(d
        .trash_error
        .as_deref()
        .unwrap()
        .contains("Could not restore:"));
    assert_eq!(d.trash_info, None);

    // Explicit dest override path also goes through do_restore.
    let _ = gui.update(Message::RestoreTrash {
        id: "t1".into(),
        dest: Some(PathBuf::from("explicit/a.txt")),
    });
    assert!(dashboard_ref(&gui)
        .trash_error
        .as_deref()
        .unwrap()
        .contains("Could not restore:"));
}

#[test]
fn restore_dest_picked_handles_none_missing_local_outside_and_inside() {
    // None selection is ignored.
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    {
        let d = dashboard_mut(&mut gui);
        d.trash_error = Some("keep".into());
        d.trash_info = Some("keep info".into());
    }
    let _ = gui.update(Message::RestoreDestPicked {
        id: "t1".into(),
        dest: None,
    });
    assert_eq!(dashboard_ref(&gui).trash_error.as_deref(), Some("keep"));
    assert_eq!(dashboard_ref(&gui).trash_info.as_deref(), Some("keep info"));

    // Missing primary local folder is a no-op.
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(GuiConfig::default())));
    let _ = gui.update(Message::RestoreDestPicked {
        id: "t1".into(),
        dest: Some(PathBuf::from("/tmp/whatever")),
    });
    assert_eq!(dashboard_ref(&gui).trash_error, None);
    assert_eq!(dashboard_ref(&gui).trash_info, None);

    // Picked path outside the sync folder -> plain error.
    let tmp = TempDir::new().unwrap();
    let local = tmp.path().join("sync");
    std::fs::create_dir_all(&local).unwrap();
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(local.clone()))));
    let outside = tmp.path().join("outside.txt");
    {
        let d = dashboard_mut(&mut gui);
        d.trash_info = Some("old".into());
    }
    let _ = gui.update(Message::RestoreDestPicked {
        id: "t1".into(),
        dest: Some(outside),
    });
    let d = dashboard_ref(&gui);
    assert_eq!(
        d.trash_error.as_deref(),
        Some("Please pick a place inside the sync folder.")
    );
    assert_eq!(d.trash_info, None);

    // Picked path inside the sync folder is converted, cached and restored.
    let inside = local.join("sub").join("out.txt");
    let _ = gui.update(Message::RestoreDestPicked {
        id: "t1".into(),
        dest: Some(inside),
    });
    let d = dashboard_ref(&gui);
    assert_eq!(
        d.trash_dests.get("t1").map(String::as_str),
        Some("sub/out.txt")
    );
    assert!(d
        .trash_error
        .as_deref()
        .unwrap()
        .contains("Could not restore:"));
}

#[test]
fn dashboard_purge_empty_and_expired_trash_messages() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    {
        let d = dashboard_mut(&mut gui);
        d.state.write().trash = vec![trash_item("t1", "a.txt")];
        d.trash_dests.insert("t1".into(), "x".into());
        d.trash_dests.insert("stale".into(), "y".into());
        d.trash_info = Some("prior".into());
    }
    let _ = gui.update(Message::PurgeTrash("t1".into()));
    {
        let d = dashboard_ref(&gui);
        assert!(d
            .trash_error
            .as_deref()
            .unwrap()
            .starts_with("Could not delete:"));
        assert_eq!(d.trash_info, None);
    }

    let _ = gui.update(Message::EmptyTrash);
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.trash_error, None);
        assert_eq!(d.trash_info.as_deref(), Some("Trash is already empty."));
        assert_eq!(d.trash_dests.len(), 1, "stale dest pruned");
        assert!(d.trash_dests.contains_key("t1"));
    }

    let _ = gui.update(Message::PurgeExpiredTrash);
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.trash_error, None);
        assert_eq!(d.trash_info.as_deref(), Some("No expired items to remove."));
    }
}

#[test]
fn dashboard_conflict_dismiss_keep_local_and_keep_remote() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));

    let add_conflict = |gui: &mut FileSyncGui, name: &str| -> usize {
        let mut s = dashboard_mut(gui).state.write();
        s.push_conflict(
            name.into(),
            "/tmp/sync".into(),
            "local".into(),
            "remote".into(),
            ConflictKind::BothModified,
        );
        s.conflicts.last().unwrap().id
    };

    let id1 = add_conflict(&mut gui, "one.txt");
    let id2 = add_conflict(&mut gui, "two.txt");
    let _ = gui.update(Message::DismissConflict(id1));
    {
        let d = dashboard_ref(&gui);
        let snap = &d.snapshot;
        assert_eq!(snap.conflicts.len(), 1);
        assert_eq!(snap.conflicts[0].id, id2);
        assert!(snap
            .log
            .entries()
            .iter()
            .any(|l| l == &format!("Conflict #{id1} dismissed by user")));
    }

    let id2 = {
        // Snapshot is in sync; use existing id.
        id2
    };
    let _ = gui.update(Message::KeepLocalVersion(id2));
    {
        let d = dashboard_ref(&gui);
        assert!(d.snapshot.conflicts.is_empty());
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == &format!("Conflict #{id2} resolved: kept local version")));
    }

    let id3 = add_conflict(&mut gui, "three.txt");
    let _ = gui.update(Message::KeepRemoteVersion(id3));
    {
        let d = dashboard_ref(&gui);
        assert!(d.snapshot.conflicts.is_empty());
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == &format!("Conflict #{id3} resolved: kept remote version")));
    }
}

static OPENED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn record_open(path: &Path) {
    OPENED.lock().unwrap().push(path.to_path_buf());
}

#[test]
fn open_sync_and_conflict_folders_use_injected_opener() {
    OPENED.lock().unwrap().clear();
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync-local",
    )))));
    gui.open_path = record_open;
    let _ = gui.update(Message::OpenSyncFolder);
    {
        let opened = OPENED.lock().unwrap();
        assert_eq!(opened.as_slice(), &[PathBuf::from("/tmp/sync-local")]);
    }

    let conflict_id = {
        let d = dashboard_mut(&mut gui);
        d.snapshot.push_conflict(
            "f.txt".into(),
            "/tmp/sync-local/conflict-folder".into(),
            "l".into(),
            "r".into(),
            ConflictKind::BothModified,
        );
        d.snapshot.conflicts.last().unwrap().id
    };
    let _ = gui.update(Message::OpenConflictFolder(conflict_id));
    let _ = gui.update(Message::OpenConflictFolder(conflict_id + 100_000));
    {
        let opened = OPENED.lock().unwrap();
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[1], PathBuf::from("/tmp/sync-local/conflict-folder"));
    }
}

// ─── Tick / window / tray ────────────────────────────────────────────────────

#[test]
fn tick_refreshes_snapshot_prunes_dests_and_switches_to_conflicts() {
    let tmp = TempDir::new().unwrap();
    let local = tmp.path();
    std::fs::write(local.join("initial.txt"), b"x").unwrap();
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        local.to_path_buf(),
    ))));
    {
        let d = dashboard_mut(&mut gui);
        d.file_tree = scan_file_tree(local);
        d.last_tree_refresh = Instant::now()
            .checked_sub(std::time::Duration::from_secs(10))
            .expect("clock history");
        d.state.write().trash = vec![trash_item("t1", "a.txt")];
        d.trash_dests.insert("t1".into(), "x".into());
        d.trash_dests.insert("stale".into(), "y".into());
        d.state.write().push_conflict(
            "conflict.txt".into(),
            local.to_string_lossy().into_owned(),
            "l".into(),
            "r".into(),
            ConflictKind::BothModified,
        );
    }
    std::fs::write(local.join("after.txt"), b"y").unwrap();

    let _ = gui.update(Message::Tick);
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.active_tab, SideTab::Conflicts);
        assert!(d.had_conflicts);
        assert_eq!(d.snapshot.conflicts.len(), 1);
        assert_eq!(d.snapshot.trash.len(), 1);
        assert_eq!(d.trash_dests.len(), 1);
        assert!(d.trash_dests.contains_key("t1"));
        assert!(
            d.last_tree_refresh.elapsed() < std::time::Duration::from_secs(5),
            "tree refresh timestamp should be reset"
        );
        let names: Vec<String> = d.file_tree[0]
            .children
            .iter()
            .map(|n| n.name.clone())
            .collect();
        assert!(names.contains(&"initial.txt".to_string()));
        assert!(names.contains(&"after.txt".to_string()));
    }

    // Resolving the conflict flips had_conflicts off without changing tab.
    dashboard_mut(&mut gui).state.write().conflicts.clear();
    let _ = gui.update(Message::Tick);
    {
        let d = dashboard_ref(&gui);
        assert!(!d.had_conflicts);
        assert_eq!(d.active_tab, SideTab::Conflicts);
        assert!(d.snapshot.conflicts.is_empty());
    }
}

#[test]
fn tick_tray_show_and_quit_events() {
    let (mut gui, tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    let window_id = window::Id::unique();
    gui.main_window = Some(window_id);
    tx.send(TrayEvent::Show).unwrap();
    let _ = gui.update(Message::Tick);
    assert!(!gui.exit_requested);
    assert_eq!(gui.main_window, Some(window_id));

    tx.send(TrayEvent::Quit).unwrap();
    let _ = gui.update(Message::Tick);
    assert!(gui.exit_requested);

    // Message::Quit uses the same seam.
    let (mut gui2, _tx2) = setup_gui();
    assert!(!gui2.exit_requested);
    let _ = gui2.update(Message::Quit);
    assert!(gui2.exit_requested);
}

#[test]
fn window_close_requests_hide_main_and_clear_settings_only() {
    let (mut gui, _tx) = setup_gui();
    let main_id = gui.main_window.expect("main window id");
    let settings_id = window::Id::unique();
    gui.settings_window = Some(settings_id);
    gui.settings_state = Some(settings_state_from(
        cfg_for(PathBuf::from("/tmp/sync")),
        None,
    ));

    // Main window close request hides to tray without clearing state.
    let _ = gui.update(Message::WindowCloseRequested(main_id));
    assert_eq!(gui.main_window, Some(main_id));
    assert_eq!(gui.settings_window, Some(settings_id));
    assert!(gui.settings_state.is_some());

    // Settings close request closes and clears only the settings window.
    let _ = gui.update(Message::WindowCloseRequested(settings_id));
    assert_eq!(gui.settings_window, None);
    assert!(gui.settings_state.is_none());
    assert_eq!(gui.main_window, Some(main_id));

    // Closed events are idempotent and clear only matching windows.
    let _ = gui.update(Message::WindowClosed(settings_id));
    assert_eq!(gui.settings_window, None);
    let _ = gui.update(Message::WindowClosed(main_id));
    assert_eq!(gui.main_window, None);
    let _ = gui.update(Message::WindowClosed(main_id));
}

// ─── icon / view construction (no runtime) ───────────────────────────────────

#[test]
fn load_window_icon_decodes_bundled_asset() {
    let icon = load_window_icon();
    assert!(icon.is_some());
}

#[test]
fn setup_views_construct_without_panicking() {
    let mut state = SetupState::default();
    state.error = Some("server error".into());
    let _ = view_setup(&state);

    state.step = SetupStep::Login;
    state.username_input = "alice".into();
    state.password_input = "secret".into();
    state.login_error = Some("Invalid username or password.".into());
    let _ = view_setup(&state);
    state.login_pending = true;
    state.login_error = None;
    let _ = view_setup(&state);

    state.step = SetupStep::Shares;
    // Loading, error, empty, and populated states all render.
    state.shares_pending = true;
    let _ = view_setup(&state);
    state.shares_pending = false;
    state.shares_error = Some("connection refused".into());
    let _ = view_setup(&state);
    state.shares_error = None;
    assert!(state.shares.is_empty());
    let _ = view_setup(&state);
    state.shares = vec![sample_share("Docs"), sample_share("Media")];
    state.selected_share = Some(0);
    state.folder_input = "/tmp/sync".into();
    state.error = Some("choose a folder".into());
    let _ = view_setup(&state);

    state.step = SetupStep::Review;
    state.signed_in_user = Some("alice".into());
    state.signed_in_display_name = Some("Alice".into());
    state.fingerprint = Some("abc123".into());
    state.error = Some("connect failed".into());
    for approval in [
        DeviceApprovalState::Idle,
        DeviceApprovalState::Requesting,
        DeviceApprovalState::Pending,
        DeviceApprovalState::Allowed,
        DeviceApprovalState::Rejected,
        DeviceApprovalState::Unavailable("HTTP 404".into()),
    ] {
        state.approval = approval;
        let _ = view_setup(&state);
    }
    let _ = view_setup(&SetupState::default());

    let error_state = ConfigErrorState {
        path: PathBuf::from("/tmp/config.toml"),
        message: "Invalid TOML: bad".into(),
        raw: "broken = [".into(),
        action_error: Some("Could not back up config: denied".into()),
    };
    let _ = view_config_error(&error_state);
    let empty_raw = ConfigErrorState {
        path: PathBuf::from("/tmp/config.toml"),
        message: "At least one share must be configured.".into(),
        raw: String::new(),
        action_error: None,
    };
    let _ = view_config_error(&empty_raw);
}

#[test]
fn dashboard_view_constructs_with_conflicts_and_trash() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(PathBuf::from(
        "/tmp/sync",
    )))));
    {
        let d = dashboard_mut(&mut gui);
        d.snapshot.status = ConnectionStatus::Idle;
        let mut st = d.state.write();
        st.status = ConnectionStatus::Idle;
        st.push_conflict(
            "a.txt".into(),
            "/tmp/sync".into(),
            "local".into(),
            "remote".into(),
            ConflictKind::BothModified,
        );
        st.trash = vec![trash_item("t1", "a.txt")];
        st.shares.push(crate::gui::state::ShareStatusItem {
            name: "Docs".into(),
            local: "/tmp/sync".into(),
            share_id: "s1".into(),
            kind: crate::gui::state::ShareStatusKind::Offline,
            status_label: "Offline".into(),
            local_only: 2,
            adopt_requested: false,
            can_adopt: true,
            can_retry: true,
        });
    }
    // Rebuild the dashboard snapshot from the shared state for view coverage.
    let d = dashboard_mut(&mut gui);
    d.snapshot = d.state.read().clone();
    d.active_tab = SideTab::Trash;
    d.trash_dests.insert("t1".into(), "restored/a.txt".into());
    d.trash_error = Some("err".into());
    d.trash_info = Some("info".into());
    d.log_expanded = true;
    let main_id = gui.main_window.expect("main window id");
    let _ = gui.view(main_id);
}

// ─── Phase 2: multi-share, settings window, live apply ──────────────────────

fn share_cfg(name: &str, local: PathBuf) -> GuiShareConfig {
    GuiShareConfig {
        name: name.into(),
        server_addr: "127.0.0.1:1".into(),
        local,
        share_id: String::new(),
        adopt: false,
    }
}

fn two_share_cfg(tmp: &TempDir) -> GuiConfig {
    let docs_local = tmp.path().join("docs-local");
    let backup_local = tmp.path().join("backup-local");
    std::fs::create_dir_all(&docs_local).unwrap();
    std::fs::create_dir_all(&backup_local).unwrap();
    std::fs::write(docs_local.join("docs-file.txt"), b"d").unwrap();
    std::fs::write(backup_local.join("backup-file.txt"), b"b").unwrap();
    GuiConfig {
        server_url: String::new(),
        shares: vec![
            share_cfg("Docs", docs_local),
            share_cfg("Backup", backup_local),
        ],
        exclude_patterns: Vec::new(),
        exclude_regex: Vec::new(),
        log_level: None,
    }
}

/// Hermetic dashboard with a paused manager for two shares (workers sleep so
/// tests can seed per-share state without background writes racing them).
fn managed_two_share_dashboard(tmp: &TempDir) -> (DashboardState, GuiConfig) {
    let cfg = two_share_cfg(tmp);
    let state = new_shared_state();
    let manager = Arc::new(SyncManager::new(state.clone()));
    manager.pause();
    let config_root = tmp.path().join("config-root");
    std::fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg.clone(), config_root);
    let selected_share = cfg.shares[0].name.clone();
    let selected_state = manager
        .state_for(&selected_share)
        .unwrap_or_else(|| state.clone());
    let snapshot = selected_state.read().clone();
    let file_tree = scan_file_tree(&cfg.shares[0].local);
    let dashboard = DashboardState {
        config: cfg.clone(),
        manager,
        state: selected_state,
        snapshot,
        selected_share,
        log_expanded: false,
        file_tree,
        active_tab: SideTab::Stats,
        had_conflicts: false,
        last_tree_refresh: Instant::now(),
        trash_dests: HashMap::new(),
        trash_error: None,
        trash_info: None,
    };
    (dashboard, cfg)
}

static SHARE_OPENED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn record_share_open(path: &Path) {
    SHARE_OPENED.lock().unwrap().push(path.to_path_buf());
}

#[test]
fn multi_share_selection_switches_snapshot_tree_transient_state_and_actions() {
    let tmp = TempDir::new().unwrap();
    let (mut d, cfg) = managed_two_share_dashboard(&tmp);
    let docs_state = d.manager.state_for("Docs").unwrap();
    let backup_state = d.manager.state_for("Backup").unwrap();
    {
        let mut s = docs_state.write();
        s.bytes_sent = 111;
        s.files_sent = 1;
        s.log_event("docs-seed");
        s.push_conflict(
            "docs-conflict.txt".into(),
            "/docs".into(),
            "l".into(),
            "r".into(),
            ConflictKind::BothModified,
        );
    }
    {
        let mut s = backup_state.write();
        s.bytes_sent = 222;
        s.files_sent = 2;
        s.log_event("backup-seed");
        s.push_conflict(
            "backup-conflict.txt".into(),
            "/backup".into(),
            "l".into(),
            "r".into(),
            ConflictKind::BothModified,
        );
    }
    d.snapshot = docs_state.read().clone();
    d.trash_dests.insert("stale".into(), "x".into());
    d.trash_error = Some("old error".into());
    d.trash_info = Some("old info".into());
    d.had_conflicts = false;
    d.last_tree_refresh = Instant::now()
        .checked_sub(std::time::Duration::from_secs(30))
        .unwrap();
    d.config.exclude_patterns = vec!["*.tmp".into()];
    std::fs::write(cfg.shares[1].local.join("backup-ignore.tmp"), b"t").unwrap();

    SHARE_OPENED.lock().unwrap().clear();
    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    gui.open_path = record_share_open;

    let _ = gui.update(Message::SelectShare("Backup".into()));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.selected_share, "Backup");
        assert!(Arc::ptr_eq(&d.state, &backup_state));
        assert_eq!(d.snapshot.bytes_sent, 222);
        assert_eq!(d.snapshot.files_sent, 2);
        assert!(d.snapshot.log.entries().iter().any(|l| l == "backup-seed"));
        assert!(!d.snapshot.log.entries().iter().any(|l| l == "docs-seed"));
        assert_eq!(d.snapshot.conflicts.len(), 1);
        assert_eq!(d.snapshot.conflicts[0].filename, "backup-conflict.txt");
        assert!(d.had_conflicts);
        assert!(d.trash_dests.is_empty());
        assert_eq!(d.trash_error, None);
        assert_eq!(d.trash_info, None);
        assert!(
            d.last_tree_refresh.elapsed() < std::time::Duration::from_secs(5),
            "selecting a share rescans the tree immediately"
        );
        let names: Vec<&str> = d.file_tree[0]
            .children
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert!(names.contains(&"backup-file.txt"), "names: {names:?}");
        assert!(!names.contains(&"docs-file.txt"), "names: {names:?}");
        let ignored = d.file_tree[0]
            .children
            .iter()
            .find(|n| n.name == "backup-ignore.tmp")
            .expect("ignored file should still be listed unchecked");
        assert!(
            !ignored.included,
            "share switch must apply configured exclusions"
        );
    }

    // Invalid share names are ignored.
    let _ = gui.update(Message::SelectShare("Missing".into()));
    assert_eq!(dashboard_ref(&gui).selected_share, "Backup");

    // Open Folder follows the selected share.
    let _ = gui.update(Message::OpenSyncFolder);
    {
        let opened = SHARE_OPENED.lock().unwrap();
        assert_eq!(opened.as_slice(), &[cfg.shares[1].local.clone()]);
    }

    // Adopt / Retry target the selected share's state.
    let _ = gui.update(Message::AdoptShare("Backup".into()));
    let _ = gui.update(Message::RetryShare("Backup".into()));
    {
        let d = dashboard_ref(&gui);
        let backup_log = d.snapshot.log.entries().join("\n");
        assert!(
            backup_log.contains("Adopt requested for share 'Backup'"),
            "{backup_log}"
        );
        assert!(
            backup_log.contains("Retry requested for share 'Backup'"),
            "{backup_log}"
        );
        let docs_log = docs_state.read().log.entries().join("\n");
        assert!(!docs_log.contains("Adopt requested"), "{docs_log}");
    }

    // Switching back targets Docs again.
    let _ = gui.update(Message::SelectShare("Docs".into()));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.selected_share, "Docs");
        assert!(Arc::ptr_eq(&d.state, &docs_state));
        assert_eq!(d.snapshot.bytes_sent, 111);
        let names: Vec<&str> = d.file_tree[0]
            .children
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert!(names.contains(&"docs-file.txt"), "names: {names:?}");
        assert!(!names.contains(&"backup-file.txt"), "names: {names:?}");
    }

    dashboard_ref(&gui).manager.stop_and_join();
}

#[test]
fn multi_share_trash_operations_target_selected_share_and_local_dest() {
    let tmp = TempDir::new().unwrap();
    let (mut d, cfg) = managed_two_share_dashboard(&tmp);
    let docs_local = cfg.shares[0].local.clone();
    let backup_local = cfg.shares[1].local.clone();
    std::fs::write(docs_local.join("docs-trash.txt"), b"d").unwrap();
    std::fs::write(backup_local.join("backup-trash.txt"), b"b").unwrap();
    d.manager
        .engine_for("Docs")
        .unwrap()
        .trash_manager()
        .move_to_trash_rel(Path::new("docs-trash.txt"), "test")
        .unwrap();
    d.manager
        .engine_for("Backup")
        .unwrap()
        .trash_manager()
        .move_to_trash_rel(Path::new("backup-trash.txt"), "test")
        .unwrap();
    d.manager.refresh_trash_for("Docs");
    d.manager.refresh_trash_for("Backup");
    d.snapshot = d.state.read().clone();
    let docs_trash_id = d.state.read().trash[0].id.clone();

    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    let _ = gui.update(Message::SelectShare("Backup".into()));
    let backup_trash_id = {
        let d = dashboard_ref(&gui);
        assert_eq!(d.selected_share, "Backup");
        assert_eq!(d.snapshot.trash.len(), 1);
        assert!(
            d.snapshot.trash[0]
                .original_path
                .contains("backup-trash.txt"),
            "got {:?}",
            d.snapshot.trash[0].original_path
        );
        d.snapshot.trash[0].id.clone()
    };

    // Restore destination resolution uses the selected share's local folder.
    let _ = gui.update(Message::RestoreDestPicked {
        id: backup_trash_id.clone(),
        dest: Some(backup_local.join("restored.txt")),
    });
    {
        let d = dashboard_ref(&gui);
        assert_eq!(
            d.trash_error, None,
            "unexpected restore error: {:?}",
            d.trash_error
        );
        assert!(d.snapshot.trash.is_empty());
        assert!(
            d.trash_dests.is_empty(),
            "restored item's cached dest should be pruned"
        );
    }
    assert!(backup_local.join("restored.txt").is_file());
    // Docs trash is untouched by restoring Backup.
    assert_eq!(
        d_ref_manager(&gui)
            .state_for("Docs")
            .unwrap()
            .read()
            .trash
            .len(),
        1
    );

    // Select Docs and purge its entry; only Docs is affected.
    let _ = gui.update(Message::SelectShare("Docs".into()));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.snapshot.trash.len(), 1);
        assert_eq!(d.snapshot.trash[0].id, docs_trash_id);
    }
    let _ = gui.update(Message::PurgeTrash(docs_trash_id.clone()));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.snapshot.trash.len(), 0);
        assert_eq!(d.trash_error, None);
        assert!(d
            .trash_info
            .as_deref()
            .unwrap_or("")
            .contains("Permanently deleted"));
    }
    assert!(!docs_local.join("docs-trash.txt").exists());

    dashboard_ref(&gui).manager.stop_and_join();
}

fn d_ref_manager(gui: &FileSyncGui) -> &Arc<SyncManager> {
    &dashboard_ref(gui).manager
}

#[test]
fn tick_handles_multiple_share_states_preserves_stats_and_refreshes_selected_tree() {
    let tmp = TempDir::new().unwrap();
    let (mut d, cfg) = managed_two_share_dashboard(&tmp);
    let docs_state = d.manager.state_for("Docs").unwrap();
    let backup_state = d.manager.state_for("Backup").unwrap();
    for (state, name, sent, files) in [
        (&docs_state, "Docs", 3_000u64, 3u64),
        (&backup_state, "Backup", 7_000u64, 7u64),
    ] {
        let mut s = state.write();
        s.status = ConnectionStatus::Syncing;
        s.last_activity = None;
        s.bytes_sent = sent;
        s.files_sent = files;
        s.bytes_received = 11;
        s.files_received = 2;
        s.transfer_done = 55;
        s.transfer_total = 100;
        s.log_event(format!("{name}-stats-seed"));
    }
    let _ = select_share(&mut d, "Backup");
    d.last_tree_refresh = Instant::now()
        .checked_sub(std::time::Duration::from_secs(30))
        .unwrap();
    let backup_local = cfg.shares[1].local.clone();
    std::fs::write(backup_local.join("new-after-tick.txt"), b"n").unwrap();

    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    let _ = gui.update(Message::Tick);
    {
        let d = dashboard_ref(&gui);
        let docs = d.manager.state_for("Docs").unwrap();
        let backup = d.manager.state_for("Backup").unwrap();
        assert_eq!(docs.read().status, ConnectionStatus::Idle);
        assert_eq!(backup.read().status, ConnectionStatus::Idle);
        // Cumulative stats survive the quiet-batch transition on every share.
        assert_eq!(docs.read().bytes_sent, 3_000);
        assert_eq!(docs.read().files_sent, 3);
        assert_eq!(docs.read().bytes_received, 11);
        assert_eq!(docs.read().files_received, 2);
        assert_eq!(backup.read().bytes_sent, 7_000);
        assert_eq!(backup.read().files_sent, 7);
        assert_eq!(backup.read().bytes_received, 11);
        assert_eq!(backup.read().files_received, 2);
        assert_eq!(backup.read().transfer_done, 55);
        // Snapshot is the selected share's (Backup) and keeps cumulative stats.
        assert_eq!(d.snapshot.status, ConnectionStatus::Idle);
        assert_eq!(d.snapshot.bytes_sent, 7_000);
        assert_eq!(d.snapshot.files_sent, 7);
        assert_eq!(d.snapshot.bytes_received, 11);
        assert_eq!(d.snapshot.files_received, 2);
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == "Backup-stats-seed"));
        let share_names: Vec<&str> = d.snapshot.shares.iter().map(|s| s.name.as_str()).collect();
        assert!(share_names.contains(&"Docs"), "{share_names:?}");
        assert!(share_names.contains(&"Backup"), "{share_names:?}");
        let tree_names: Vec<&str> = d.file_tree[0]
            .children
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert!(tree_names.contains(&"new-after-tick.txt"), "{tree_names:?}");
        assert!(tree_names.contains(&"backup-file.txt"), "{tree_names:?}");
    }
    dashboard_ref(&gui).manager.stop_and_join();
}

#[test]
fn share_tabs_fallback_from_config_until_status_list_is_populated() {
    let tmp = TempDir::new().unwrap();
    let cfg = two_share_cfg(&tmp);
    let d = test_dashboard(cfg);
    let tabs = share_tabs_for(&d);
    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0].name, "Docs");
    assert_eq!(tabs[1].name, "Backup");
    assert_eq!(tabs[0].kind, crate::gui::state::ShareStatusKind::Connecting);
    assert_eq!(tabs[1].kind, crate::gui::state::ShareStatusKind::Connecting);

    let mut d = d;
    d.snapshot.shares.push(crate::gui::state::ShareStatusItem {
        name: "Backup".into(),
        local: "/tmp/backup".into(),
        share_id: "s2".into(),
        kind: crate::gui::state::ShareStatusKind::Online,
        status_label: "Connected".into(),
        local_only: 3,
        adopt_requested: false,
        can_adopt: false,
        can_retry: false,
    });
    let tabs = share_tabs_for(&d);
    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0].name, "Docs");
    assert_eq!(tabs[0].kind, crate::gui::state::ShareStatusKind::Connecting);
    assert_eq!(tabs[1].kind, crate::gui::state::ShareStatusKind::Online);
    assert_eq!(tabs[1].local_only, 3);
}

#[test]
fn settings_window_open_focus_close_reopen_and_view_dispatch() {
    let tmp = TempDir::new().unwrap();
    let cfg = cfg_for(tmp.path().join("sync"));
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg)));
    let main_id = gui.main_window.expect("main window id");
    assert_eq!(gui.settings_window, None);
    assert_eq!(gui.title(main_id), "ByteHive FileSync");

    let _ = gui.update(Message::OpenSettings);
    let settings_id = gui.settings_window.expect("settings window id");
    assert_ne!(settings_id, main_id);
    assert!(gui.settings_state.is_some());
    assert_eq!(gui.title(settings_id), "ByteHive FileSync — Settings");

    // Opening again focuses the existing window without resetting edits.
    let _ = gui.update(Message::SettingsShareName(0, "Edited".into()));
    let _ = gui.update(Message::OpenSettings);
    assert_eq!(gui.settings_window, Some(settings_id));
    assert_eq!(settings_ref(&gui).config.shares[0].name, "Edited");

    // Multi-window dispatch: main, settings, and unknown ids all render safely.
    let _ = gui.view(main_id);
    let _ = gui.view(settings_id);
    let _ = gui.view(window::Id::unique());

    // Close request for settings clears only settings state/window.
    let _ = gui.update(Message::WindowCloseRequested(settings_id));
    assert_eq!(gui.settings_window, None);
    assert!(gui.settings_state.is_none());
    assert_eq!(gui.main_window, Some(main_id));

    // Reopen creates a fresh settings state from current config.
    let _ = gui.update(Message::OpenSettings);
    let reopened = gui.settings_window.expect("reopened settings window");
    assert!(gui.settings_state.is_some());
    assert_eq!(settings_ref(&gui).config.shares[0].name, "Docs");

    // WindowClosed event clears settings too.
    let _ = gui.update(Message::WindowClosed(reopened));
    assert_eq!(gui.settings_window, None);
    assert!(gui.settings_state.is_none());

    // CloseSettings message behaves like a close request.
    let _ = gui.update(Message::OpenSettings);
    let third = gui.settings_window.unwrap();
    assert_ne!(third, main_id);
    let _ = gui.update(Message::CloseSettings);
    assert_eq!(gui.settings_window, None);
    assert!(gui.settings_state.is_none());

    // Main close request hides to tray; Closed clears main and Show reopens.
    let _ = gui.update(Message::WindowCloseRequested(main_id));
    assert_eq!(gui.main_window, Some(main_id));
    let _ = gui.update(Message::WindowClosed(main_id));
    assert_eq!(gui.main_window, None);
    let _ = gui.update(Message::ShowWindow);
    assert!(gui.main_window.is_some());
}

static OPEN_RAW_FIXTURE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn load_open_raw_fixture() -> Option<String> {
    OPEN_RAW_FIXTURE.lock().unwrap().clone()
}

#[test]
fn settings_open_loads_initial_raw_or_falls_back_to_config_toml() {
    let tmp = TempDir::new().unwrap();
    let cfg = cfg_for(tmp.path().join("sync"));
    let raw = r#"# custom comment
exclude_patterns = ["*.tmp"]

[[shares]]
name = "Docs"
server_addr = "127.0.0.1:7878"
local = "/tmp/sync"
share_id = ""
adopt = false
"#;
    *OPEN_RAW_FIXTURE.lock().unwrap() = Some(raw.to_string());
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg.clone())));
    gui.load_raw_config = load_open_raw_fixture;
    let _ = gui.update(Message::OpenSettings);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), raw);
        assert_eq!(s.config.exclude_patterns, vec!["*.tmp".to_string()]);
        assert_eq!(s.config.shares[0].name, "Docs");
        assert_eq!(s.raw_error, None);
    }

    let settings_id = gui.settings_window.unwrap();
    let _ = gui.update(Message::WindowCloseRequested(settings_id));
    *OPEN_RAW_FIXTURE.lock().unwrap() = None;
    let _ = gui.update(Message::OpenSettings);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), cfg.to_toml_string().unwrap());
        assert_eq!(s.config, cfg);
        assert_eq!(s.raw_error, None);
    }
    *OPEN_RAW_FIXTURE.lock().unwrap() = None;
}

#[test]
fn settings_form_edits_sync_to_raw_and_raw_edits_parse_back() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = cfg_for(tmp.path().join("sync"));
    cfg.exclude_patterns = vec!["*.tmp".into()];
    cfg.exclude_regex = vec![r"\.bak$".into()];
    cfg.log_level = Some("info".into());
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg)));
    let _ = gui.update(Message::OpenSettings);
    assert!(gui.settings_window.is_some());
    assert!(settings_ref(&gui)
        .raw_editor
        .text()
        .contains("exclude_patterns"));

    let _ = gui.update(Message::SettingsShareName(0, "Renamed".into()));
    let _ = gui.update(Message::SettingsShareServer(0, "host:9999".into()));
    let _ = gui.update(Message::SettingsShareLocal(0, "/var/sync".into()));
    let _ = gui.update(Message::SettingsShareId(0, "sid".into()));
    let _ = gui.update(Message::SettingsShareAdopt(0, true));
    {
        let s = settings_ref(&gui);
        let share = &s.config.shares[0];
        assert_eq!(share.name, "Renamed");
        assert_eq!(share.server_addr, "host:9999");
        assert_eq!(share.local, PathBuf::from("/var/sync"));
        assert_eq!(share.share_id, "sid");
        assert!(share.adopt);
        let raw = s.raw_editor.text();
        assert!(raw.contains("name = \"Renamed\""), "{raw}");
        assert!(raw.contains("host:9999"), "{raw}");
        assert!(raw.contains("/var/sync"), "{raw}");
        let parsed = GuiConfig::from_toml_str(&raw).unwrap();
        assert_eq!(parsed, s.config);
        assert_eq!(s.raw_error, None);
        assert_eq!(s.status, None);
    }

    // Add / remove share.
    let _ = gui.update(Message::SettingsAddShare);
    assert_eq!(settings_ref(&gui).config.shares.len(), 2);
    let _ = gui.update(Message::SettingsRemoveShare(1));
    assert_eq!(settings_ref(&gui).config.shares.len(), 1);

    // Glob patterns.
    let _ = gui.update(Message::SettingsAddPattern);
    let _ = gui.update(Message::SettingsPatternInput(1, "node_modules".into()));
    {
        let s = settings_ref(&gui);
        assert_eq!(
            s.config.exclude_patterns,
            vec!["*.tmp".to_string(), "node_modules".to_string()]
        );
        assert_eq!(
            GuiConfig::from_toml_str(&s.raw_editor.text()).unwrap(),
            s.config
        );
    }
    let _ = gui.update(Message::SettingsRemovePattern(0));
    assert_eq!(
        settings_ref(&gui).config.exclude_patterns,
        vec!["node_modules".to_string()]
    );

    // Regex patterns.
    let _ = gui.update(Message::SettingsAddRegex);
    let _ = gui.update(Message::SettingsRegexInput(1, r"\.log$".into()));
    let _ = gui.update(Message::SettingsRemoveRegex(0));
    assert_eq!(
        settings_ref(&gui).config.exclude_regex,
        vec![r"\.log$".to_string()]
    );

    // Folder pick updates local and regenerates raw.
    let _ = gui.update(Message::SettingsShareFolderPicked {
        index: 0,
        path: Some(PathBuf::from("/picked/folder")),
    });
    assert_eq!(
        settings_ref(&gui).config.shares[0].local,
        PathBuf::from("/picked/folder")
    );
    assert!(settings_ref(&gui)
        .raw_editor
        .text()
        .contains("/picked/folder"));

    // Log level selection.
    let _ = gui.update(Message::SettingsLogLevel("debug".into()));
    assert_eq!(
        settings_ref(&gui).config.log_level.as_deref(),
        Some("debug")
    );
    assert!(settings_ref(&gui)
        .raw_editor
        .text()
        .contains("log_level = \"debug\""));

    // Valid raw edit updates the structured form and preserves raw verbatim.
    const RAW_VALID: &str = r#"# keep me
exclude_patterns = ["raw-pattern"]
exclude_regex = ["raw-regex"]
log_level = "warn"

[[shares]]
name = "FromRaw"
server_addr = "raw:1234"
local = "/raw/sync"
share_id = "raw-id"
adopt = true
"#;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(RAW_VALID);
        settings_raw_changed(s);
    }
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), RAW_VALID);
        assert_eq!(s.raw_error, None);
        let share = &s.config.shares[0];
        assert_eq!(share.name, "FromRaw");
        assert!(share.adopt);
        assert_eq!(s.config.exclude_patterns, vec!["raw-pattern".to_string()]);
        assert_eq!(s.config.exclude_regex, vec!["raw-regex".to_string()]);
        assert_eq!(s.config.log_level.as_deref(), Some("warn"));
    }

    // Invalid raw TOML keeps raw text and the last valid structured form.
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text("[[shares]\nbroken = ");
    }
    let _ = gui.update(Message::SettingsRawAction(text_editor::Action::Move(
        text_editor::Motion::End,
    )));
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), "[[shares]\nbroken = ");
        assert!(s.raw_error.as_deref().unwrap().starts_with("Invalid TOML:"));
        assert_eq!(s.config.shares[0].name, "FromRaw");
    }

    // Valid TOML with validation errors updates inline error but keeps raw.
    let dup_raw = r#"[[shares]]
name = "Dup"
server_addr = "h:1"
local = "/a"

[[shares]]
name = "Dup"
server_addr = "h:2"
local = "/b"
"#;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(dup_raw);
    }
    let _ = gui.update(Message::SettingsRawAction(text_editor::Action::Move(
        text_editor::Motion::End,
    )));
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), dup_raw);
        assert!(s
            .raw_error
            .as_deref()
            .unwrap()
            .to_lowercase()
            .contains("duplicate"));
        assert_eq!(s.config.shares.len(), 2);
    }

    // Settings view constructs with inline error and success/error footer states.
    let settings_id = gui.settings_window.unwrap();
    let _ = gui.view(settings_id);
    {
        let s = settings_mut(&mut gui);
        s.raw_error = Some("Invalid TOML: bad".into());
        s.status = Some("Could not save: bad".into());
        s.status_is_error = true;
    }
    let _ = gui.view(settings_id);
    {
        let s = settings_mut(&mut gui);
        s.raw_error = None;
        s.status = Some("Saved.".into());
        s.status_is_error = false;
    }
    let _ = gui.view(settings_id);
}

static SAVE_RAW_RECORDS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static APPLY_CONFIG_RECORDS: std::sync::Mutex<Vec<GuiConfig>> = std::sync::Mutex::new(Vec::new());
static DISCARD_RAW_FIXTURE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn record_save_raw(raw: &str) -> std::io::Result<()> {
    SAVE_RAW_RECORDS.lock().unwrap().push(raw.to_string());
    Ok(())
}

fn record_save_raw_fail(_raw: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "read-only",
    ))
}

fn record_apply_config(_d: &mut DashboardState, cfg: GuiConfig) {
    APPLY_CONFIG_RECORDS.lock().unwrap().push(cfg);
}

fn load_discard_fixture() -> Option<String> {
    DISCARD_RAW_FIXTURE.lock().unwrap().clone()
}

#[test]
fn settings_save_validates_writes_exact_raw_applies_and_discard_resets() {
    SAVE_RAW_RECORDS.lock().unwrap().clear();
    APPLY_CONFIG_RECORDS.lock().unwrap().clear();
    *DISCARD_RAW_FIXTURE.lock().unwrap() = None;
    let tmp = TempDir::new().unwrap();
    let mut cfg = cfg_for(tmp.path().join("sync"));
    cfg.log_level = Some("info".into());
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg.clone())));
    gui.save_raw_config = record_save_raw;
    gui.apply_config = record_apply_config;
    gui.load_raw_config = load_discard_fixture;
    let _ = gui.update(Message::OpenSettings);

    const RAW_SAVE: &str = r#"# keep this comment
exclude_patterns = ["*.log"]
log_level = "debug"

[[shares]]
name = "Docs"
server_addr = "host:7878"
local = "/tmp/sync"
share_id = "s1"
adopt = true
"#;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(RAW_SAVE);
    }
    let _ = gui.update(Message::SettingsSave);
    assert_eq!(
        SAVE_RAW_RECORDS.lock().unwrap().as_slice(),
        &[RAW_SAVE.to_string()],
        "save must write the exact raw text including comments/whitespace"
    );
    {
        let applied = APPLY_CONFIG_RECORDS.lock().unwrap();
        assert_eq!(applied.len(), 1);
        let parsed = GuiConfig::from_toml_str(RAW_SAVE).unwrap();
        assert_eq!(applied[0], parsed);
    }
    {
        let s = settings_ref(&gui);
        assert_eq!(
            s.status.as_deref(),
            Some("Saved. Log level applies after restart.")
        );
        assert!(!s.status_is_error);
        assert_eq!(s.raw_editor.text(), RAW_SAVE);
        assert_eq!(s.raw_error, None);
    }

    // Same effective log level -> plain Saved message.
    const RAW_SAME_LEVEL: &str = r#"exclude_patterns = ["*.bak"]
log_level = "info"

[[shares]]
name = "Docs"
server_addr = "host:7878"
local = "/tmp/sync"
share_id = "s1"
adopt = true
"#;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(RAW_SAME_LEVEL);
    }
    let _ = gui.update(Message::SettingsSave);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.status.as_deref(), Some("Saved."));
        assert!(!s.status_is_error);
    }
    assert_eq!(SAVE_RAW_RECORDS.lock().unwrap().len(), 2);
    assert_eq!(APPLY_CONFIG_RECORDS.lock().unwrap().len(), 2);

    // Invalid TOML: no save, no apply, error shown, raw retained.
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text("[[shares]\nbroken = ");
    }
    let _ = gui.update(Message::SettingsSave);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), "[[shares]\nbroken = ");
        assert_eq!(
            s.status.as_deref().unwrap().contains("Could not save: "),
            true
        );
        assert!(s.status.as_deref().unwrap().contains("Invalid TOML"));
        assert!(s.status_is_error);
        assert!(s.raw_error.is_some());
    }
    assert_eq!(SAVE_RAW_RECORDS.lock().unwrap().len(), 2);
    assert_eq!(APPLY_CONFIG_RECORDS.lock().unwrap().len(), 2);

    // Validation error: no save, no apply, raw retained.
    const RAW_BAD_VALIDATION: &str = "exclude_patterns = [\"*.tmp\"]\n";
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(RAW_BAD_VALIDATION);
    }
    let _ = gui.update(Message::SettingsSave);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), RAW_BAD_VALIDATION);
        assert!(s.status.as_deref().unwrap().contains("At least one share"));
        assert!(s.status_is_error);
        assert!(s
            .raw_error
            .as_deref()
            .unwrap()
            .contains("At least one share"));
    }
    assert_eq!(SAVE_RAW_RECORDS.lock().unwrap().len(), 2);
    assert_eq!(APPLY_CONFIG_RECORDS.lock().unwrap().len(), 2);

    // Write failure: no apply, clear status error.
    gui.save_raw_config = record_save_raw_fail;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(RAW_SAME_LEVEL);
    }
    let _ = gui.update(Message::SettingsSave);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), RAW_SAME_LEVEL);
        assert!(s
            .status
            .as_deref()
            .unwrap()
            .contains("Could not write config"));
        assert!(s.status_is_error);
        assert_eq!(s.raw_error, None);
    }
    assert_eq!(APPLY_CONFIG_RECORDS.lock().unwrap().len(), 2);

    // Discard reloads raw from disk seam and resets form/errors/status.
    gui.save_raw_config = record_save_raw;
    const RAW_DISK: &str = r#"# from disk
[[shares]]
name = "DiskShare"
server_addr = "disk:1"
local = "/disk/sync"
"#;
    *DISCARD_RAW_FIXTURE.lock().unwrap() = Some(RAW_DISK.to_string());
    {
        let s = settings_mut(&mut gui);
        s.raw_error = Some("old error".into());
        s.status = Some("old status".into());
        s.status_is_error = true;
        s.config.shares[0].name = "Dirty".into();
    }
    let _ = gui.update(Message::SettingsDiscard);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), RAW_DISK);
        assert_eq!(s.config.shares[0].name, "DiskShare");
        assert_eq!(s.raw_error, None);
        assert_eq!(s.status, None);
        assert!(!s.status_is_error);
    }

    // Discard with no raw file falls back to the current dashboard config.
    *DISCARD_RAW_FIXTURE.lock().unwrap() = None;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text("broken");
        s.raw_error = Some("err".into());
        s.status = Some("msg".into());
        s.status_is_error = true;
    }
    let _ = gui.update(Message::SettingsDiscard);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.raw_editor.text(), cfg.to_toml_string().unwrap());
        assert_eq!(s.config, cfg);
        assert_eq!(s.raw_error, None);
        assert_eq!(s.status, None);
        assert!(!s.status_is_error);
    }
    *DISCARD_RAW_FIXTURE.lock().unwrap() = None;
}

#[test]
fn apply_config_default_preserves_surviving_state_selection_and_updates_live() {
    let tmp = TempDir::new().unwrap();
    let (mut d, cfg) = managed_two_share_dashboard(&tmp);
    let docs_state = d.manager.state_for("Docs").unwrap();
    let backup_state = d.manager.state_for("Backup").unwrap();
    {
        let mut s = docs_state.write();
        s.bytes_sent = 3_000;
        s.files_sent = 3;
        s.log_event("docs-preserve");
    }
    {
        let mut s = backup_state.write();
        s.bytes_sent = 7_000;
        s.files_sent = 7;
        s.bytes_received = 11;
        s.log_event("backup-preserve");
    }
    assert!(select_share(&mut d, "Backup"));
    d.trash_dests.insert("x".into(), "y".into());
    d.trash_error = Some("err".into());
    d.trash_info = Some("info".into());

    let mut next_cfg = cfg.clone();
    next_cfg.exclude_patterns = vec!["*.tmp".into()];
    std::fs::write(next_cfg.shares[1].local.join("backup-ignored.tmp"), b"t").unwrap();
    apply_config_to_dashboard_with_root(
        &mut d,
        next_cfg.clone(),
        tmp.path().join("config-root-next"),
    );
    assert_eq!(d.selected_share, "Backup");
    assert_eq!(d.config, next_cfg);
    assert!(Arc::ptr_eq(&d.state, &backup_state));
    assert!(Arc::ptr_eq(
        &d.manager.state_for("Backup").unwrap(),
        &backup_state
    ));
    assert!(Arc::ptr_eq(
        &d.manager.state_for("Docs").unwrap(),
        &docs_state
    ));
    assert_eq!(backup_state.read().bytes_sent, 7_000);
    assert_eq!(backup_state.read().files_sent, 7);
    assert_eq!(backup_state.read().bytes_received, 11);
    assert!(backup_state
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l == "backup-preserve"));
    assert_eq!(docs_state.read().bytes_sent, 3_000);
    assert!(docs_state
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l == "docs-preserve"));
    assert_eq!(d.snapshot.bytes_sent, 7_000);
    assert!(d.trash_dests.is_empty());
    assert_eq!(d.trash_error, None);
    assert_eq!(d.trash_info, None);
    let tree_names: Vec<&str> = d.file_tree[0]
        .children
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert!(tree_names.contains(&"backup-file.txt"), "{tree_names:?}");
    let ignored = d.file_tree[0]
        .children
        .iter()
        .find(|n| n.name == "backup-ignored.tmp")
        .expect("ignored file should still be listed unchecked");
    assert!(
        !ignored.included,
        "live apply must scan tree with new exclusions: {tree_names:?}"
    );
    assert_eq!(d.manager.engine_names().len(), 2);

    // Removing the selected share falls back to the first configured share,
    // still preserving surviving states.
    let mut one_share = next_cfg.clone();
    one_share.shares.truncate(1);
    apply_config_to_dashboard_with_root(
        &mut d,
        one_share.clone(),
        tmp.path().join("config-root-next-2"),
    );
    assert_eq!(d.selected_share, "Docs");
    assert!(Arc::ptr_eq(&d.state, &docs_state));
    assert_eq!(docs_state.read().bytes_sent, 3_000);
    assert!(docs_state
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l == "docs-preserve"));
    assert_eq!(d.config.shares.len(), 1);
    assert_eq!(d.manager.engine_names(), vec!["Docs".to_string()]);
    let tree_names: Vec<&str> = d.file_tree[0]
        .children
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert!(tree_names.contains(&"docs-file.txt"), "{tree_names:?}");
    d.manager.stop_and_join();
}

// ─── Quiet Ledger layout polish + exclusion persistence ─────────────────────

#[test]
fn dashboard_progress_strip_only_renders_while_transferring() {
    let tmp = TempDir::new().unwrap();
    let mut d = test_dashboard(cfg_for(tmp.path().join("sync")));
    d.snapshot.status = ConnectionStatus::Idle;
    assert!(dashboard_progress_strip(&d).is_none());
    for status in [
        ConnectionStatus::Disconnected,
        ConnectionStatus::Connecting,
        ConnectionStatus::Paused,
        ConnectionStatus::AwaitingApproval,
        ConnectionStatus::Error("offline".into()),
    ] {
        d.snapshot.status = status;
        assert!(
            dashboard_progress_strip(&d).is_none(),
            "must not render a duplicate strip outside transfers"
        );
    }

    d.snapshot.status = ConnectionStatus::Syncing;
    d.snapshot.transfer_total = 1_000;
    d.snapshot.transfer_done = 420;
    d.snapshot.files_received = 3;
    assert!(dashboard_progress_strip(&d).is_some());

    d.snapshot.status = ConnectionStatus::InitialSync;
    d.snapshot.transfer_total = 0;
    d.snapshot.transfer_done = 512;
    assert!(dashboard_progress_strip(&d).is_some());

    // Both idle and transferring layouts render without empty-band issues.
    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    let main_id = gui.main_window.unwrap();
    let _ = gui.view(main_id);
    dashboard_mut(&mut gui).snapshot.status = ConnectionStatus::Idle;
    let _ = gui.view(main_id);
}

static TOGGLE_SAVE_RECORDS: std::sync::Mutex<Vec<GuiConfig>> = std::sync::Mutex::new(Vec::new());

fn record_toggle_save(cfg: &GuiConfig) -> std::io::Result<()> {
    TOGGLE_SAVE_RECORDS.lock().unwrap().push(cfg.clone());
    Ok(())
}

fn all_descendants_excluded(node: &FileNode) -> bool {
    node.children
        .iter()
        .all(|child| !child.included && all_descendants_excluded(child))
}

fn all_descendants_included(node: &FileNode) -> bool {
    node.children
        .iter()
        .all(|child| child.included && all_descendants_included(child))
}

#[test]
fn exclusion_toggles_persist_update_tree_manager_and_open_settings() {
    TOGGLE_SAVE_RECORDS.lock().unwrap().clear();
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("sync");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::create_dir_all(root.join("build/sub")).unwrap();
    std::fs::write(root.join("docs/a.txt"), b"a").unwrap();
    std::fs::write(root.join("docs/keep.txt"), b"k").unwrap();
    std::fs::write(root.join("build/x.bin"), b"x").unwrap();
    std::fs::write(root.join("build/sub/y.bin"), b"y").unwrap();

    let mut cfg = cfg_for(root.clone());
    cfg.exclude_patterns.clear();
    let mut d = test_dashboard(cfg);
    d.file_tree = scan_file_tree_with_config(&root, &d.config);
    let docs_a_id = find_mut_by_path(&mut d.file_tree, &root.join("docs/a.txt").to_string_lossy())
        .unwrap()
        .id;
    let docs_keep_id = find_mut_by_path(
        &mut d.file_tree,
        &root.join("docs/keep.txt").to_string_lossy(),
    )
    .unwrap()
    .id;
    let build_id = find_mut_by_path(&mut d.file_tree, &root.join("build").to_string_lossy())
        .unwrap()
        .id;
    let root_id = d.file_tree[0].id;

    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    gui.save_config = record_toggle_save;
    let main_id = gui.main_window.unwrap();

    // Deselecting a file adds its exact relative path and persists it.
    let _ = gui.update(Message::ToggleNodeIncluded(docs_a_id));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.config.exclude_patterns, vec!["docs/a.txt".to_string()]);
        assert!(!find_node(&d.file_tree, docs_a_id).unwrap().included);
        assert!(find_node(&d.file_tree, docs_keep_id).unwrap().included);
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == "Excluded from sync: docs/a.txt"));
    }
    {
        let saved = TOGGLE_SAVE_RECORDS.lock().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0], dashboard_ref(&gui).config);
    }

    // Opening Settings after the toggle reflects the exclusion in form + raw.
    let _ = gui.update(Message::OpenSettings);
    {
        let s = settings_ref(&gui);
        assert_eq!(s.config.exclude_patterns, vec!["docs/a.txt".to_string()]);
        let raw = s.raw_editor.text();
        assert!(raw.contains("docs/a.txt"), "raw: {raw}");
        assert_eq!(GuiConfig::from_toml_str(&raw).unwrap(), s.config);
    }
    // Make settings stale; a toggle while Settings is open must sync it.
    {
        let s = settings_mut(&mut gui);
        s.raw_error = Some("stale raw error".into());
        s.status = Some("stale status".into());
        s.status_is_error = true;
    }

    // Deselecting a directory adds `dir/**` and unchecks descendants.
    let _ = gui.update(Message::ToggleNodeIncluded(build_id));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(
            d.config.exclude_patterns,
            vec!["docs/a.txt".to_string(), "build/**".to_string()]
        );
        let build = find_node(&d.file_tree, build_id).unwrap();
        assert!(!build.included);
        assert!(all_descendants_excluded(build));
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == "Excluded from sync: build"));
    }
    {
        let s = settings_ref(&gui);
        assert_eq!(
            s.config.exclude_patterns,
            dashboard_ref(&gui).config.exclude_patterns
        );
        assert_eq!(s.baseline, s.config);
        let raw = s.raw_editor.text();
        assert!(raw.contains("build/**"), "raw: {raw}");
        assert_eq!(GuiConfig::from_toml_str(&raw).unwrap(), s.config);
        assert_eq!(s.raw_error, None, "stale raw error must be cleared");
        assert_eq!(s.status, None, "stale status must be cleared");
        assert!(!s.status_is_error);
    }

    // Reselecting the directory removes exactly the canonical `dir/**`.
    let _ = gui.update(Message::ToggleNodeIncluded(build_id));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.config.exclude_patterns, vec!["docs/a.txt".to_string()]);
        let build = find_node(&d.file_tree, build_id).unwrap();
        assert!(build.included);
        assert!(all_descendants_included(build));
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == "Included in sync: build"));
    }

    // Reselecting the file removes its exact pattern.
    let _ = gui.update(Message::ToggleNodeIncluded(docs_a_id));
    {
        let d = dashboard_ref(&gui);
        assert!(d.config.exclude_patterns.is_empty());
        assert!(find_node(&d.file_tree, docs_a_id).unwrap().included);
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == "Included in sync: docs/a.txt"));
    }

    // Broader rule remains after canonical removal: config changes, node stays unchecked.
    {
        let d = dashboard_mut(&mut gui);
        d.config.exclude_patterns = vec!["build".into(), "build/**".into()];
        d.file_tree = scan_file_tree_with_config(&root, &d.config);
    }
    let saved_before = TOGGLE_SAVE_RECORDS.lock().unwrap().len();
    let _ = gui.update(Message::ToggleNodeIncluded(build_id));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.config.exclude_patterns, vec!["build".to_string()]);
        let build = find_node(&d.file_tree, build_id).unwrap();
        assert!(!build.included);
        assert!(all_descendants_excluded(build));
        assert!(d
            .snapshot
            .log
            .entries()
            .iter()
            .any(|l| l == "Still excluded by an existing rule: build"));
    }
    assert_eq!(TOGGLE_SAVE_RECORDS.lock().unwrap().len(), saved_before + 1);

    // No canonical pattern to remove: no config write, still excluded + logged.
    let saved_before = TOGGLE_SAVE_RECORDS.lock().unwrap().len();
    let _ = gui.update(Message::ToggleNodeIncluded(build_id));
    {
        let d = dashboard_ref(&gui);
        assert_eq!(d.config.exclude_patterns, vec!["build".to_string()]);
        assert!(!find_node(&d.file_tree, build_id).unwrap().included);
        let same_rule_logs = d
            .snapshot
            .log
            .entries()
            .iter()
            .filter(|l| *l == "Still excluded by an existing rule: build")
            .count();
        assert!(same_rule_logs >= 2);
    }
    assert_eq!(TOGGLE_SAVE_RECORDS.lock().unwrap().len(), saved_before);

    // Toggling the share root is ignored safely.
    let before_cfg = dashboard_ref(&gui).config.clone();
    let before_logs = dashboard_ref(&gui).state.read().log.entries().len();
    let _ = gui.update(Message::ToggleNodeIncluded(root_id));
    assert_eq!(dashboard_ref(&gui).config, before_cfg);
    assert_eq!(
        dashboard_ref(&gui).state.read().log.entries().len(),
        before_logs
    );
    let _ = gui.view(main_id);
}

#[test]
fn exclusion_toggle_save_failure_leaves_config_tree_and_logs_error() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("sync");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    let mut cfg = cfg_for(root.clone());
    cfg.exclude_patterns.clear();
    let mut d = test_dashboard(cfg);
    d.file_tree = scan_file_tree_with_config(&root, &d.config);
    let file_id = find_mut_by_path(&mut d.file_tree, &root.join("a.txt").to_string_lossy())
        .unwrap()
        .id;

    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    gui.save_config = save_fail;
    let _ = gui.update(Message::ToggleNodeIncluded(file_id));
    {
        let d = dashboard_ref(&gui);
        assert!(d.config.exclude_patterns.is_empty());
        assert!(
            find_node(&d.file_tree, file_id).unwrap().included,
            "failed save must not apply the exclusion"
        );
        let log_text = d.snapshot.log.entries().join("\n");
        assert!(log_text.contains("Could not save exclusions"), "{log_text}");
        assert!(log_text.contains("disk full"), "{log_text}");
    }
}

#[test]
fn exclusion_toggle_updates_settings_when_opened_after_toggle() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("sync");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("note.txt"), b"n").unwrap();
    let mut cfg = cfg_for(root.clone());
    cfg.exclude_patterns.clear();
    let mut d = test_dashboard(cfg);
    d.file_tree = scan_file_tree_with_config(&root, &d.config);
    let file_id = find_mut_by_path(&mut d.file_tree, &root.join("note.txt").to_string_lossy())
        .unwrap()
        .id;

    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    let _ = gui.update(Message::ToggleNodeIncluded(file_id));
    let _ = gui.update(Message::OpenSettings);
    let s = settings_ref(&gui);
    assert_eq!(s.config.exclude_patterns, vec!["note.txt".to_string()]);
    let raw = s.raw_editor.text();
    assert!(raw.contains("note.txt"), "{raw}");
    assert_eq!(GuiConfig::from_toml_str(&raw).unwrap(), s.config);
}

#[test]
fn tick_refresh_keeps_exclusions_applied_to_new_files_and_preserves_expanded() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("sync");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("build")).unwrap();
    std::fs::write(root.join("keep.txt"), b"k").unwrap();
    std::fs::write(root.join("skip.tmp"), b"s").unwrap();
    std::fs::write(root.join("build/out.bin"), b"o").unwrap();
    let mut cfg = cfg_for(root.clone());
    cfg.exclude_patterns = vec!["*.tmp".into(), "build/**".into()];
    let mut d = test_dashboard(cfg);
    d.file_tree = scan_file_tree_with_config(&root, &d.config);
    let src_path = root.join("src").to_string_lossy().into_owned();
    find_mut_by_path(&mut d.file_tree, &src_path)
        .unwrap()
        .expanded = true;
    d.last_tree_refresh = Instant::now()
        .checked_sub(std::time::Duration::from_secs(30))
        .unwrap();

    std::fs::write(root.join("new.txt"), b"n").unwrap();
    std::fs::write(root.join("new.tmp"), b"n").unwrap();
    std::fs::write(root.join("src/new.rs"), b"r").unwrap();
    std::fs::write(root.join("build/new.bin"), b"b").unwrap();

    let (mut gui, _tx) = make_gui(Screen::Dashboard(d));
    let _ = gui.update(Message::Tick);
    {
        let d = dashboard_ref(&gui);
        let top = &d.file_tree[0];
        let by_name = |name: &str| top.children.iter().find(|n| n.name == name).unwrap();
        assert!(by_name("keep.txt").included);
        assert!(!by_name("skip.tmp").included);
        assert!(by_name("new.txt").included);
        assert!(!by_name("new.tmp").included);
        let src = by_name("src");
        assert!(src.expanded, "expanded state preserved across Tick refresh");
        assert!(
            src.children
                .iter()
                .find(|n| n.name == "new.rs")
                .unwrap()
                .included
        );
        let build = by_name("build");
        assert!(!build.included);
        assert!(
            build
                .children
                .iter()
                .find(|n| n.name == "new.bin")
                .unwrap()
                .included
                == false
        );
    }
}

static SETTINGS_URL_SAVED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static SETTINGS_URL_APPLIED: std::sync::Mutex<Vec<GuiConfig>> = std::sync::Mutex::new(Vec::new());

fn record_settings_url_save(raw: &str) -> std::io::Result<()> {
    SETTINGS_URL_SAVED.lock().unwrap().push(raw.to_string());
    Ok(())
}

fn record_settings_url_apply(_d: &mut DashboardState, cfg: GuiConfig) {
    SETTINGS_URL_APPLIED.lock().unwrap().push(cfg);
}

#[test]
fn settings_server_url_edits_sync_validate_and_save() {
    SETTINGS_URL_SAVED.lock().unwrap().clear();
    SETTINGS_URL_APPLIED.lock().unwrap().clear();
    let tmp = TempDir::new().unwrap();
    let mut cfg = cfg_for(tmp.path().join("sync"));
    cfg.server_url = "http://192.168.1.10:9000".into();
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg.clone())));
    gui.save_raw_config = record_settings_url_save;
    gui.apply_config = record_settings_url_apply;
    gui.load_raw_config = load_raw_none;
    let _ = gui.update(Message::OpenSettings);
    assert!(settings_ref(&gui)
        .raw_editor
        .text()
        .contains("server_url = \"http://192.168.1.10:9000\""));

    // Structured edit regenerates raw and roundtrips through the parser.
    let _ = gui.update(Message::SettingsServerUrl("http://10.0.0.5:9000".into()));
    {
        let s = settings_ref(&gui);
        assert_eq!(s.config.server_url, "http://10.0.0.5:9000");
        let raw = s.raw_editor.text();
        assert!(raw.contains("server_url = \"http://10.0.0.5:9000\""), "{raw}");
        assert_eq!(GuiConfig::from_toml_str(&raw).unwrap(), s.config);
    }

    // Invalid server_url in raw validates inline and blocks save.
    let bad_raw = r#"server_url = "not-a-url"

[[shares]]
name = "Docs"
server_addr = "127.0.0.1:7878"
local = "/tmp/sync"
"#;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(bad_raw);
        settings_raw_changed(s);
    }
    assert!(settings_ref(&gui)
        .raw_error
        .as_deref()
        .unwrap()
        .contains("Server URL"));
    let _ = gui.update(Message::SettingsSave);
    assert_eq!(
        settings_ref(&gui).status.as_deref().unwrap().contains("Could not save: "),
        true
    );
    assert!(SETTINGS_URL_SAVED.lock().unwrap().is_empty());
    assert!(SETTINGS_URL_APPLIED.lock().unwrap().is_empty());

    // Valid raw save writes the exact raw text including server_url.
    const GOOD_RAW: &str = r#"server_url = "http://10.0.0.5:9000"

[[shares]]
name = "Docs"
server_addr = "127.0.0.1:7878"
local = "/tmp/sync"
"#;
    {
        let s = settings_mut(&mut gui);
        s.raw_editor = text_editor::Content::with_text(GOOD_RAW);
        settings_raw_changed(s);
    }
    let _ = gui.update(Message::SettingsSave);
    assert_eq!(
        SETTINGS_URL_SAVED.lock().unwrap().as_slice(),
        &[GOOD_RAW.to_string()]
    );
    let applied = SETTINGS_URL_APPLIED.lock().unwrap();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].server_url, "http://10.0.0.5:9000");
}
