use super::*;
use crate::gui::config::GuiShareConfig;
use crate::gui::state::{ConflictKind, ConnectionStatus, TrashItem};
use crate::protocol::ShareListItem;
use bytehive_core::shares::Role;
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

fn test_dashboard(cfg: GuiConfig) -> DashboardState {
    let state = new_shared_state();
    let snapshot = state.read().clone();
    DashboardState {
        config: cfg,
        manager: Arc::new(SyncManager::new(state.clone())),
        state,
        snapshot,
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
    let (tx, rx) = crossbeam_channel::unbounded();
    let gui = FileSyncGui {
        screen,
        tray: Arc::new(Mutex::new(TrayHandle { events: rx })),
        window_id: None,
        exit_immediately: false,
        exit_requested: false,
        open_path: no_open,
        save_config: save_ok,
        build_dashboard: test_dashboard,
    };
    (gui, tx)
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

fn advance_to_configure(gui: &mut FileSyncGui) {
    let _ = gui.update(Message::FolderInput(" /sync ".into()));
    let _ = gui.update(Message::SetupNext);
    let _ = gui.update(Message::ServerInput(" host:7878 ".into()));
    let _ = gui.update(Message::ShareNameInput(" docs ".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(gui).step, SetupStep::Configure);
}


// ─── TOML escaping / template ────────────────────────────────────────────────

#[test]
fn toml_escape_handles_quotes_backslashes_and_controls() {
    assert_eq!(toml_escape("plain"), "plain");
    assert_eq!(toml_escape(r#"a"b\c"#), r#"a\"b\\c"#);
    assert_eq!(toml_escape("a\nb\tc\rd"), r"a\nb\tc\rd");
    assert_eq!(
        toml_escape("\u{08}\u{0c}\u{01}\u{1f}"),
        r"\b\f\u0001\u001f"
    );
    assert_eq!(toml_escape("héllo/世界"), "héllo/世界");
}

#[test]
fn config_toml_template_parses_and_roundtrips_plain_values() {
    let toml = config_toml_template("/home/user/sync", "192.168.1.10:7878", "default");
    let cfg: GuiConfig = toml::from_str(&toml).expect("template must be valid TOML");
    assert_eq!(cfg.shares.len(), 1);
    let share = &cfg.shares[0];
    assert_eq!(share.name, "default");
    assert_eq!(share.server_addr, "192.168.1.10:7878");
    assert_eq!(share.local, PathBuf::from("/home/user/sync"));
    assert_eq!(share.share_id, "");
    assert!(!share.adopt);
    assert!(cfg.exclude_patterns.is_empty());
    assert!(cfg.exclude_regex.is_empty());
    assert!(cfg.log_level.is_none());
    assert!(cfg.is_complete());
}

#[test]
fn config_toml_template_escapes_special_values_and_roundtrips() {
    let folder = "/tmp/sync \"quoted\" \\ path\nline";
    let server = "host\"name\\addr\t";
    let name = "share\r\nname";
    let toml = config_toml_template(folder, server, name);
    let cfg: GuiConfig = toml::from_str(&toml).expect("escaped template must parse");
    let share = &cfg.shares[0];
    assert_eq!(share.name, name);
    assert_eq!(share.server_addr, server);
    assert_eq!(share.local, PathBuf::from(folder));
    assert!(cfg.is_complete());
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
    assert_eq!(dest_input_override(&d, "t1"), None, "trimmed same as original");
    d.trash_dests
        .insert("t1".into(), "  other/a.txt  ".into());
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
fn toggle_included_cascades_to_directory_descendants_only() {
    let mut tree = sample_tree();
    toggle_included(&mut tree, 2);
    let dir = find_node(&tree, 2).unwrap();
    assert!(!dir.included);
    assert!(!find_node(&tree, 3).unwrap().included);
    assert!(!find_node(&tree, 4).unwrap().included);
    // Siblings and ancestors untouched.
    assert!(find_node(&tree, 1).unwrap().included);
    assert!(find_node(&tree, 5).unwrap().included);

    // A file toggles only itself.
    toggle_included(&mut tree, 5);
    assert!(!find_node(&tree, 5).unwrap().included);
    assert!(find_node(&tree, 1).unwrap().included);

    // Re-enabling the directory re-enables its descendants.
    toggle_included(&mut tree, 2);
    assert!(find_node(&tree, 2).unwrap().included);
    assert!(find_node(&tree, 3).unwrap().included);
    assert!(find_node(&tree, 4).unwrap().included);

    toggle_included(&mut tree, 999);
}

#[test]
fn set_all_included_sets_nested_nodes() {
    let mut tree = sample_tree();
    set_all_included(&mut tree, false);
    for id in [1, 2, 3, 4, 5] {
        assert!(!find_node(&tree, id).unwrap().included, "node {id}");
    }
    set_all_included(&mut tree, true);
    for id in [1, 2, 3, 4, 5] {
        assert!(find_node(&tree, id).unwrap().included, "node {id}");
    }
}

#[test]
fn collect_and_apply_tree_state_roundtrip() {
    let mut tree = sample_tree();
    toggle_expanded(&mut tree, 1);
    toggle_expanded(&mut tree, 2);
    toggle_included(&mut tree, 2);

    let mut map = HashMap::new();
    collect_tree_state(&tree, &mut map);
    assert_eq!(map.get("/root"), Some(&(false, true)));
    assert_eq!(map.get("/root/dir"), Some(&(false, false)));
    assert_eq!(map.get("/root/dir/a.txt"), Some(&(false, false)));
    assert_eq!(map.get("/root/dir/b.txt"), Some(&(false, false)));
    assert_eq!(map.get("/root/c.txt"), Some(&(false, true)));

    let mut fresh = sample_tree();
    apply_tree_state(&mut fresh, &map);
    assert!(!find_node(&fresh, 1).unwrap().expanded);
    assert!(find_node(&fresh, 1).unwrap().included);
    assert!(!find_node(&fresh, 2).unwrap().expanded);
    assert!(!find_node(&fresh, 2).unwrap().included);
    assert!(!find_node(&fresh, 3).unwrap().included);
    assert!(!find_node(&fresh, 4).unwrap().included);
    assert_eq!(
        find_node(&fresh, 5).unwrap().expanded,
        false,
        "file expanded state is also restored"
    );
    assert!(find_node(&fresh, 5).unwrap().included);

    // Applying an empty map leaves defaults intact.
    let mut untouched = sample_tree();
    apply_tree_state(&mut untouched, &HashMap::new());
    assert!(find_node(&untouched, 1).unwrap().expanded);
    assert!(find_node(&untouched, 1).unwrap().included);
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
fn refresh_file_tree_preserves_state_and_picks_up_changes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("dir")).unwrap();
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    std::fs::write(root.join("b.txt"), b"b").unwrap();

    let mut old_tree = scan_file_tree(root);
    let dir_path = root.join("dir").to_string_lossy().into_owned();
    let a_path = root.join("a.txt").to_string_lossy().into_owned();
    let b_path = root.join("b.txt").to_string_lossy().into_owned();
    find_mut_by_path(&mut old_tree, &dir_path).unwrap().expanded = true;
    find_mut_by_path(&mut old_tree, &a_path).unwrap().included = false;
    find_mut_by_path(&mut old_tree, &b_path).unwrap().included = false;

    std::fs::remove_file(root.join("a.txt")).unwrap();
    std::fs::write(root.join("c.txt"), b"c").unwrap();

    let refreshed = refresh_file_tree(&old_tree, root);
    let top = find_node(&refreshed, refreshed[0].id).unwrap();
    let names: Vec<&str> = top.children.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["dir", "b.txt", "c.txt"]);
    let dir = top.children.iter().find(|n| n.name == "dir").unwrap();
    assert!(dir.expanded, "user expansion state preserved");
    let b = top.children.iter().find(|n| n.name == "b.txt").unwrap();
    assert!(!b.included, "user inclusion state preserved");
    let c = top.children.iter().find(|n| n.name == "c.txt").unwrap();
    assert!(c.included, "new files default to included");
}

// ─── Setup update paths ──────────────────────────────────────────────────────

#[test]
fn setup_input_messages_and_folder_picker() {
    let (mut gui, _tx) = setup_gui();
    let _ = gui.update(Message::FolderInput("/a".into()));
    let _ = gui.update(Message::ServerInput("host:1".into()));
    let _ = gui.update(Message::ShareNameInput("share".into()));
    {
        let s = setup_ref(&gui);
        assert_eq!(s.folder_input, "/a");
        assert_eq!(s.server_input, "host:1");
        assert_eq!(s.name_input, "share");
    }

    let _ = gui.update(Message::FolderPicked(Some(PathBuf::from("/picked"))));
    assert_eq!(setup_ref(&gui).folder_input, "/picked");
    let _ = gui.update(Message::FolderPicked(None));
    assert_eq!(setup_ref(&gui).folder_input, "/picked");

    // Setup input messages are ignored on the Dashboard screen.
    let (mut dash, _tx2) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
    let before = dashboard_ref(&dash).config.clone();
    let _ = dash.update(Message::FolderInput("ignored".into()));
    let _ = dash.update(Message::ServerInput("ignored".into()));
    let _ = dash.update(Message::ShareNameInput("ignored".into()));
    let _ = dash.update(Message::FolderPicked(Some(PathBuf::from("/ignored"))));
    let _ = dash.update(Message::SetupNext);
    let _ = dash.update(Message::SetupBack);
    let _ = dash.update(Message::SetupConnect);
    let _ = dash.update(Message::FetchServerShares);
    assert_eq!(dashboard_ref(&dash).config, before);
}

#[test]
fn setup_next_validates_folder_server_and_share_name() {
    let (mut gui, _tx) = setup_gui();

    // Empty / whitespace folder.
    let _ = gui.update(Message::FolderInput("   ".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Folder);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Please select a sync folder.")
    );

    let _ = gui.update(Message::FolderInput(" /sync ".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert_eq!(setup_ref(&gui).error, None);

    // Missing server address.
    let _ = gui.update(Message::ServerInput("  ".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Please enter the server address.")
    );

    // Missing share name.
    let _ = gui.update(Message::ServerInput(" host:7878 ".into()));
    let _ = gui.update(Message::ShareNameInput("  ".into()));
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert_eq!(
        setup_ref(&gui).error.as_deref(),
        Some("Please enter a share name.")
    );

    // Valid inputs regenerate the TOML template from trimmed values.
    let _ = gui.update(Message::ShareNameInput(" docs ".into()));
    let _ = gui.update(Message::SetupNext);
    let s = setup_ref(&gui);
    assert_eq!(s.step, SetupStep::Configure);
    assert_eq!(s.error, None);
    assert_eq!(
        s.config_editor.text(),
        config_toml_template("/sync", "host:7878", "docs")
    );
}

#[test]
fn setup_next_configure_validates_toml_and_completeness() {
    let (mut gui, _tx) = setup_gui();
    advance_to_configure(&mut gui);
    assert_eq!(setup_ref(&gui).parsed_config, None);

    // Invalid TOML.
    setup_mut(&mut gui).config_editor = text_editor::Content::with_text("not = [valid");
    let _ = gui.update(Message::SetupNext);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Configure);
        assert!(s.error.as_deref().unwrap().starts_with("Invalid TOML:"));
        assert_eq!(s.parsed_config, None);
    }

    // Valid TOML but incomplete config.
    setup_mut(&mut gui).config_editor = text_editor::Content::with_text(
        "[[shares]]\nname = \"\"\nserver_addr = \"host:1\"\nlocal = \"/tmp/x\"\n",
    );
    let _ = gui.update(Message::SetupNext);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Configure);
        assert!(s
            .error
            .as_deref()
            .unwrap()
            .contains("each [[shares]] entry needs name, server_addr and local"));
    }

    // Complete config advances to Review and stores parsed_config.
    setup_mut(&mut gui).config_editor =
        text_editor::Content::with_text(&config_toml_template("/tmp/x", "host:1", "docs"));
    let _ = gui.update(Message::SetupNext);
    {
        let s = setup_ref(&gui);
        assert_eq!(s.step, SetupStep::Review);
        assert_eq!(s.error, None);
        let parsed = s.parsed_config.clone().expect("parsed config");
        assert_eq!(parsed.shares[0].name, "docs");
        assert_eq!(parsed.shares[0].local, PathBuf::from("/tmp/x"));
    }

    // Next on Review is a no-op.
    let before = setup_ref(&gui).parsed_config.clone();
    let _ = gui.update(Message::SetupNext);
    assert_eq!(setup_ref(&gui).step, SetupStep::Review);
    assert_eq!(setup_ref(&gui).parsed_config, before);
}

#[test]
fn setup_back_navigates_and_clears_error() {
    let (mut gui, _tx) = setup_gui();

    setup_mut(&mut gui).step = SetupStep::Folder;
    setup_mut(&mut gui).error = Some("err".into());
    let _ = gui.update(Message::SetupBack);
    assert_eq!(setup_ref(&gui).step, SetupStep::Folder);
    assert_eq!(setup_ref(&gui).error, None);

    setup_mut(&mut gui).step = SetupStep::Server;
    setup_mut(&mut gui).error = Some("err".into());
    let _ = gui.update(Message::SetupBack);
    assert_eq!(setup_ref(&gui).step, SetupStep::Folder);
    assert_eq!(setup_ref(&gui).error, None);

    setup_mut(&mut gui).step = SetupStep::Configure;
    setup_mut(&mut gui).error = Some("err".into());
    let _ = gui.update(Message::SetupBack);
    assert_eq!(setup_ref(&gui).step, SetupStep::Server);
    assert_eq!(setup_ref(&gui).error, None);

    setup_mut(&mut gui).step = SetupStep::Review;
    setup_mut(&mut gui).error = Some("err".into());
    let _ = gui.update(Message::SetupBack);
    assert_eq!(setup_ref(&gui).step, SetupStep::Configure);
    assert_eq!(setup_ref(&gui).error, None);
}

#[test]
fn setup_connect_without_parsed_config_is_noop() {
    let (mut gui, _tx) = setup_gui();
    setup_mut(&mut gui).step = SetupStep::Review;
    let _ = gui.update(Message::SetupConnect);
    assert_eq!(setup_ref(&gui).step, SetupStep::Review);
    assert_eq!(setup_ref(&gui).error, None);
}

#[test]
fn setup_connect_save_failure_surfaces_error_and_stays_in_setup() {
    let (mut gui, _tx) = setup_gui();
    let cfg = cfg_for(PathBuf::from("/tmp/sync"));
    {
        let s = setup_mut(&mut gui);
        s.step = SetupStep::Review;
        s.parsed_config = Some(cfg);
    }
    gui.save_config = save_fail;
    let _ = gui.update(Message::SetupConnect);
    let s = setup_ref(&gui);
    assert_eq!(s.step, SetupStep::Review);
    assert_eq!(
        s.error.as_deref(),
        Some("Failed to save config: disk full")
    );
    assert!(s.parsed_config.is_some());
}

#[test]
fn setup_connect_success_switches_to_dashboard() {
    let (mut gui, _tx) = setup_gui();
    let cfg = cfg_for(PathBuf::from("/tmp/sync"));
    {
        let s = setup_mut(&mut gui);
        s.step = SetupStep::Review;
        s.parsed_config = Some(cfg.clone());
    }
    gui.save_config = save_ok;
    gui.build_dashboard = test_dashboard;
    let _ = gui.update(Message::SetupConnect);
    let d = dashboard_ref(&gui);
    assert_eq!(d.config, cfg);
    assert_eq!(d.active_tab, SideTab::Stats);
    assert!(!d.log_expanded);
    assert!(d.snapshot.conflicts.is_empty());
    assert!(d.file_tree.is_empty());
    assert!(d.trash_dests.is_empty());
    assert_eq!(d.trash_error, None);
    assert_eq!(d.trash_info, None);
}

// ─── Setup share fetching / editor ───────────────────────────────────────────

#[test]
fn fetch_server_shares_validation_and_results() {
    let (mut gui, _tx) = setup_gui();

    let _ = gui.update(Message::FetchServerShares);
    assert_eq!(
        setup_ref(&gui).share_list_error.as_deref(),
        Some("Enter the server address first.")
    );

    // Non-empty server clears prior error and returns a task (not polled).
    let _ = gui.update(Message::ServerInput("  host:1  ".into()));
    let _ = gui.update(Message::FetchServerShares);
    assert_eq!(setup_ref(&gui).share_list_error, None);

    let list = vec![
        ShareListItem {
            id: "1".into(),
            name: "Docs".into(),
            role: Role::Editor,
        },
        ShareListItem {
            id: "2".into(),
            name: "Media".into(),
            role: Role::Viewer,
        },
    ];
    let _ = gui.update(Message::ServerSharesFetched(Ok(list)));
    assert_eq!(
        setup_ref(&gui).available_shares,
        vec!["Docs".to_string(), "Media".to_string()]
    );
    assert_eq!(setup_ref(&gui).share_list_error, None);

    let _ = gui.update(Message::ServerSharesFetched(Ok(vec![])));
    assert!(setup_ref(&gui).available_shares.is_empty());
    assert_eq!(
        setup_ref(&gui).share_list_error.as_deref(),
        Some("No shares visible for this client yet.")
    );

    let _ = gui.update(Message::ServerSharesFetched(Ok(vec![ShareListItem {
        id: "3".into(),
        name: "Again".into(),
        role: Role::Editor,
    }])));
    assert_eq!(setup_ref(&gui).available_shares.len(), 1);
    let _ = gui.update(Message::ServerSharesFetched(Err("connection refused".into())));
    assert!(setup_ref(&gui).available_shares.is_empty());
    assert_eq!(
        setup_ref(&gui).share_list_error.as_deref(),
        Some("connection refused")
    );
}

#[test]
fn server_shares_fetched_ignored_on_dashboard() {
    let (mut dash, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
    let _ = dash.update(Message::ServerSharesFetched(Err("ignored".into())));
    assert!(dashboard_ref(&dash).snapshot.trash.is_empty());
}

// ─── Dashboard actions ───────────────────────────────────────────────────────

#[test]
fn dashboard_toggle_pause_log_panel_and_tabs() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
        dashboard_ref(&gui).trash_dests.get("t1").map(String::as_str),
        Some("new/a.txt")
    );
}

#[test]
fn dashboard_restore_trash_message_uses_override_and_reports_error() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
        assert_eq!(
            d.trash_info.as_deref(),
            Some("No expired items to remove.")
        );
    }
}

#[test]
fn dashboard_conflict_dismiss_keep_local_and_keep_remote() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));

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
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync-local"),
    ))));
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
    let (mut gui, tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
    let window_id = window::Id::unique();
    gui.window_id = Some(window_id);
    tx.send(TrayEvent::Show).unwrap();
    let _ = gui.update(Message::Tick);
    assert!(!gui.exit_requested);
    assert_eq!(gui.window_id, Some(window_id));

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
fn window_id_capture_hide_and_show_messages() {
    let (mut gui, _tx) = setup_gui();
    let id1 = window::Id::unique();
    let id2 = window::Id::unique();
    assert_eq!(gui.window_id, None);

    let _ = gui.update(Message::ShowWindow);
    assert_eq!(gui.window_id, None);

    let _ = gui.update(Message::CaptureWindowId(id1));
    assert_eq!(gui.window_id, Some(id1));
    let _ = gui.update(Message::CaptureWindowId(id2));
    assert_eq!(gui.window_id, Some(id1), "only first id is captured");

    let _ = gui.update(Message::HideWindow(id2));
    assert_eq!(gui.window_id, Some(id2));
    let _ = gui.update(Message::ShowWindow);
    assert_eq!(gui.window_id, Some(id2));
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
    let _ = view_setup(&state);

    state.step = SetupStep::Server;
    state.available_shares = vec!["Docs".into(), "Media".into()];
    state.share_list_error = Some("list error".into());
    state.error = Some("server error".into());
    let _ = view_setup(&state);

    state.step = SetupStep::Configure;
    state.config_editor = text_editor::Content::with_text("# config");
    state.error = Some("bad toml".into());
    let _ = view_setup(&state);

    state.step = SetupStep::Review;
    state.parsed_config = Some(GuiConfig {
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "host:1".into(),
            local: PathBuf::from("/tmp/sync"),
            share_id: String::new(),
            adopt: false,
        }],
        exclude_patterns: vec!["*.tmp".into()],
        exclude_regex: vec![r"\.bak$".into()],
        log_level: Some("debug".into()),
    });
    state.error = Some("connect failed".into());
    let _ = view_setup(&state);

    // Review without parsed_config renders the placeholder branch.
    state.parsed_config = None;
    let _ = view_setup(&state);
}

#[test]
fn dashboard_view_constructs_with_conflicts_and_trash() {
    let (mut gui, _tx) = make_gui(Screen::Dashboard(test_dashboard(cfg_for(
        PathBuf::from("/tmp/sync"),
    ))));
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
    let _ = gui.view();
}
