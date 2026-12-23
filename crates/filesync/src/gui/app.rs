use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::gui::api::{self, ApprovalStatus, DeviceApprovalOutcome, LoginSession, ShareInfo};
use crate::gui::config::{
    derive_sync_addr, validate_server_url, validate_sync_addr, ConfigLoad, GuiConfig,
    GuiShareConfig,
};
use crate::gui::manager::SyncManager;
use crate::gui::state::{
    new_shared_state, FileNode, ShareStatusItem, SharedState, SideTab, SyncSnapshot,
};
use crate::gui::tray::{TrayEvent, TrayHandle};
use crate::gui::{components, theme};

use iced::{
    widget::{
        button, checkbox, column, container, row, scrollable, text, text_editor, text_input, Space,
    },
    window, Alignment, Background, Border, Color, Element, Font, Length, Size, Subscription, Task,
    Theme,
};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub fn run(tray: TrayHandle) -> iced::Result {
    let tray_arc = Arc::new(Mutex::new(tray));
    iced::daemon(
        move || FileSyncGui::init(tray_arc.clone()),
        FileSyncGui::update,
        FileSyncGui::view,
    )
    .title(FileSyncGui::title)
    .theme(|_: &FileSyncGui, _: window::Id| theme::bytehive_theme())
    .subscription(FileSyncGui::subscription)
    .run()
}

fn main_window_settings() -> window::Settings {
    window::Settings {
        size: Size::new(1080.0, 760.0),
        min_size: Some(Size::new(800.0, 600.0)),
        resizable: true,
        decorations: true,
        exit_on_close_request: false,
        icon: load_window_icon(),
        ..Default::default()
    }
}

fn settings_window_settings() -> window::Settings {
    window::Settings {
        size: Size::new(920.0, 780.0),
        min_size: Some(Size::new(760.0, 620.0)),
        resizable: true,
        decorations: true,
        exit_on_close_request: false,
        icon: load_window_icon(),
        ..Default::default()
    }
}

fn load_window_icon() -> Option<window::Icon> {
    const ICON_PNG: &[u8] = include_bytes!("../../../core/assets/bytehive_icon_128x128.png");
    let img = image::load_from_memory(ICON_PNG).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    window::icon::from_rgba(img.into_raw(), w, h).ok()
}

fn create_dashboard(cfg: GuiConfig) -> DashboardState {
    let shared = new_shared_state();
    let manager = Arc::new(SyncManager::new(shared.clone()));
    manager.start(cfg.clone());
    let selected_share = cfg
        .shares
        .first()
        .map(|s| s.name.clone())
        .unwrap_or_default();
    let state = manager
        .state_for(&selected_share)
        .unwrap_or_else(|| shared.clone());
    let snapshot = state.read().clone();
    let mut dashboard = DashboardState {
        config: cfg,
        manager,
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
    };
    dashboard.manager.refresh_share_statuses();
    refresh_selected_snapshot(&mut dashboard);
    dashboard.file_tree = selected_share_local(&dashboard)
        .map(|p| scan_file_tree_with_config(&p, &dashboard.config))
        .unwrap_or_default();
    dashboard
}

fn save_gui_config(cfg: &GuiConfig) -> std::io::Result<()> {
    cfg.save()
}

fn open_path_in_file_manager(path: &std::path::Path) {
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

/// Default live-apply implementation for the settings Save action.
fn apply_config_to_dashboard(d: &mut DashboardState, cfg: GuiConfig) {
    apply_config_to_dashboard_with_root(d, cfg, GuiConfig::config_dir());
}

/// Live-apply using an explicit config root (tests inject a temporary root).
fn apply_config_to_dashboard_with_root(
    d: &mut DashboardState,
    cfg: GuiConfig,
    config_root: PathBuf,
) {
    d.manager.stop_and_join();
    let old_states = d.manager.share_states();
    let first_share = cfg
        .shares
        .first()
        .map(|s| s.name.clone())
        .unwrap_or_default();
    let primary_state = old_states
        .get(&first_share)
        .cloned()
        .unwrap_or_else(new_shared_state);
    let manager = Arc::new(SyncManager::new(primary_state.clone()));
    manager.start_with_config_root_and_states(cfg.clone(), config_root, old_states);

    let selected =
        if !d.selected_share.is_empty() && cfg.shares.iter().any(|s| s.name == d.selected_share) {
            d.selected_share.clone()
        } else {
            first_share
        };

    d.config = cfg;
    d.manager = manager;
    d.selected_share = selected;
    d.state = d
        .manager
        .state_for(&d.selected_share)
        .unwrap_or_else(|| primary_state.clone());
    d.manager.refresh_share_statuses();
    refresh_trash_for_selected(d);
    refresh_selected_snapshot(d);
    d.file_tree = selected_share_local(d)
        .map(|p| scan_file_tree_with_config(&p, &d.config))
        .unwrap_or_default();
    d.last_tree_refresh = Instant::now();
    d.trash_dests.clear();
    d.trash_error = None;
    d.trash_info = None;
    d.had_conflicts = !d.snapshot.conflicts.is_empty();
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DeviceApprovalState {
    Idle,
    Requesting,
    Pending,
    Allowed,
    Rejected,
    Unavailable(String),
}

struct SetupState {
    step: SetupStep,
    // Step 1: Server
    server_url_input: String,
    sync_addr_input: String,
    sync_addr_auto: bool,
    // Step 2: Login
    username_input: String,
    password_input: String,
    login_pending: bool,
    login_error: Option<String>,
    /// Session token kept in memory only; never written to disk or logged.
    session_token: Option<String>,
    signed_in_user: Option<String>,
    signed_in_display_name: Option<String>,
    // Step 3: Shares
    shares: Vec<ShareInfo>,
    shares_pending: bool,
    shares_error: Option<String>,
    selected_share: Option<usize>,
    folder_input: String,
    // Step 4: Review / device approval
    node_id: String,
    fingerprint: Option<String>,
    approval: DeviceApprovalState,
    approval_user: Option<String>,
    error: Option<String>,
}

impl Default for SetupState {
    fn default() -> Self {
        Self {
            step: SetupStep::default(),
            server_url_input: String::new(),
            sync_addr_input: String::new(),
            sync_addr_auto: false,
            username_input: String::new(),
            password_input: String::new(),
            login_pending: false,
            login_error: None,
            session_token: None,
            signed_in_user: None,
            signed_in_display_name: None,
            shares: Vec::new(),
            shares_pending: false,
            shares_error: None,
            selected_share: None,
            folder_input: String::new(),
            node_id: format!("gui-{:x}", crate::timestamp_id()),
            fingerprint: None,
            approval: DeviceApprovalState::Idle,
            approval_user: None,
            error: None,
        }
    }
}

impl SetupState {
    fn selected_share(&self) -> Option<&ShareInfo> {
        self.selected_share.and_then(|idx| self.shares.get(idx))
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
enum SetupStep {
    #[default]
    Server,
    Login,
    Shares,
    Review,
}

struct ConfigErrorState {
    path: PathBuf,
    message: String,
    raw: String,
    action_error: Option<String>,
}

fn clear_setup_auth(s: &mut SetupState) {
    s.session_token = None;
    s.signed_in_user = None;
    s.signed_in_display_name = None;
    s.shares.clear();
    s.shares_pending = false;
    s.shares_error = None;
    s.selected_share = None;
    s.login_pending = false;
    s.login_error = None;
    s.fingerprint = None;
    s.approval = DeviceApprovalState::Idle;
    s.approval_user = None;
}

fn build_setup_config(s: &SetupState) -> Result<GuiConfig, String> {
    if s.server_url_input.trim().is_empty() {
        return Err("Enter the server URL first.".to_string());
    }
    let server_url = validate_server_url(&s.server_url_input)?;
    let sync_addr = validate_sync_addr(&s.sync_addr_input)?;
    let share = s
        .selected_share()
        .ok_or_else(|| "Choose a share to sync.".to_string())?;
    let name = share.name.trim();
    if name.is_empty() {
        return Err("The selected share has no name.".to_string());
    }
    let local = s.folder_input.trim();
    if local.is_empty() {
        return Err("Please select a sync folder.".to_string());
    }
    let cfg = GuiConfig {
        server_url,
        shares: vec![GuiShareConfig {
            name: name.to_string(),
            server_addr: sync_addr,
            local: PathBuf::from(local),
            share_id: String::new(),
            adopt: false,
        }],
        exclude_patterns: Vec::new(),
        exclude_regex: Vec::new(),
        log_level: None,
    };
    cfg.validate_for_settings()?;
    Ok(cfg)
}

fn device_approval_task(config_dir: PathBuf, s: &SetupState) -> Task<Message> {
    let server_url = s.server_url_input.trim().trim_end_matches('/').to_string();
    let token = s.session_token.clone().unwrap_or_default();
    let node_id = if s.node_id.is_empty() {
        format!("gui-{:x}", crate::timestamp_id())
    } else {
        s.node_id.clone()
    };
    Task::perform(
        async move { api::prepare_device_approval(config_dir, server_url, token, node_id).await },
        Message::DeviceApprovalFinished,
    )
}

struct SettingsState {
    /// Structured form backing. Updated from raw TOML whenever it parses.
    config: GuiConfig,
    raw_editor: text_editor::Content,
    /// Parse or validation error shown inline under the raw editor.
    raw_error: Option<String>,
    /// Save/discard feedback shown near the footer buttons.
    status: Option<String>,
    status_is_error: bool,
    /// Last known-good config used as discard fallback when no raw file exists.
    baseline: GuiConfig,
}

struct DashboardState {
    config: GuiConfig,
    manager: Arc<SyncManager>,
    state: SharedState,
    snapshot: SyncSnapshot,
    selected_share: String,
    log_expanded: bool,
    file_tree: Vec<FileNode>,
    active_tab: SideTab,
    had_conflicts: bool,
    last_tree_refresh: Instant,
    trash_dests: HashMap<String, String>,
    trash_error: Option<String>,
    trash_info: Option<String>,
}

enum Screen {
    Setup(SetupState),
    Dashboard(DashboardState),
    ConfigError(ConfigErrorState),
}

struct FileSyncGui {
    screen: Screen,
    tray: Arc<Mutex<TrayHandle>>,
    main_window: Option<window::Id>,
    settings_window: Option<window::Id>,
    settings_state: Option<SettingsState>,
    /// Config directory used by retry/backup actions (and tests).
    config_dir: PathBuf,
    /// Production defaults to true (exit immediately); tests can disable the
    /// hard exit and inspect `exit_requested` instead.
    exit_immediately: bool,
    exit_requested: bool,
    open_path: fn(&std::path::Path),
    save_config: fn(&GuiConfig) -> std::io::Result<()>,
    load_raw_config: fn() -> Option<String>,
    save_raw_config: fn(&str) -> std::io::Result<()>,
    apply_config: fn(&mut DashboardState, GuiConfig),
    build_dashboard: fn(GuiConfig) -> DashboardState,
}

#[derive(Debug, Clone)]
pub enum Message {
    // Setup: Server
    ServerUrlInput(String),
    SyncAddrInput(String),
    // Setup: Login
    UsernameInput(String),
    PasswordInput(String),
    SetupLogin,
    LoginFinished(Result<LoginSession, String>),
    // Setup: Shares
    FolderInput(String),
    PickFolder,
    FolderPicked(Option<PathBuf>),
    SetupSharesRetry,
    SharesFetched(Result<Vec<ShareInfo>, String>),
    SetupSelectShare(usize),
    SetupLogout,
    // Setup: Review / device approval
    SetupNext,
    SetupBack,
    RetryApproval,
    DeviceApprovalFinished(DeviceApprovalOutcome),
    SetupConnect,

    // Config error screen
    ConfigOpenFolder,
    ConfigRetry,
    ConfigBackupAndSetup,

    // Dashboard
    Tick,
    TogglePause,
    ToggleLogPanel,
    OpenSyncFolder,
    SelectShare(String),
    AdoptShare(String),
    RetryShare(String),
    OpenSettings,

    // File tree
    ToggleNodeExpanded(usize),
    ToggleNodeIncluded(usize),

    // Side panel tab
    SelectTab(SideTab),

    // Conflicts
    OpenConflictFolder(usize),
    DismissConflict(usize),
    KeepLocalVersion(usize),
    KeepRemoteVersion(usize),

    // Trash
    RefreshTrash,
    TrashDestInput { id: String, value: String },
    RestoreTrash { id: String, dest: Option<PathBuf> },
    PickRestoreDest(String),
    RestoreDestPicked { id: String, dest: Option<PathBuf> },
    PurgeTrash(String),
    EmptyTrash,
    PurgeExpiredTrash,

    // Settings window
    SettingsShareName(usize, String),
    SettingsShareServer(usize, String),
    SettingsShareLocal(usize, String),
    SettingsShareId(usize, String),
    SettingsShareAdopt(usize, bool),
    SettingsAddShare,
    SettingsRemoveShare(usize),
    SettingsPickShareFolder(usize),
    SettingsShareFolderPicked { index: usize, path: Option<PathBuf> },
    SettingsPatternInput(usize, String),
    SettingsAddPattern,
    SettingsRemovePattern(usize),
    SettingsRegexInput(usize, String),
    SettingsAddRegex,
    SettingsRemoveRegex(usize),
    SettingsLogLevel(String),
    SettingsServerUrl(String),
    SettingsRawAction(text_editor::Action),
    SettingsSave,
    SettingsDiscard,
    CloseSettings,

    // Window management / lifecycle
    WindowCloseRequested(window::Id),
    WindowClosed(window::Id),
    ShowWindow,
    Quit,
}

fn settings_state_from(config: GuiConfig, loaded_raw: Option<String>) -> SettingsState {
    let (form, raw, raw_error) = match loaded_raw {
        Some(raw) => match GuiConfig::from_toml_str(&raw) {
            Ok(cfg) => {
                let err = cfg.validate_for_settings().err();
                (cfg, raw, err)
            }
            Err(e) => (config.clone(), raw, Some(format!("Invalid TOML: {e}"))),
        },
        None => {
            let raw = config.to_toml_string().unwrap_or_default();
            (config.clone(), raw, None)
        }
    };
    SettingsState {
        config: form,
        raw_editor: text_editor::Content::with_text(&raw),
        raw_error,
        status: None,
        status_is_error: false,
        baseline: config,
    }
}

/// Form edit -> regenerate pretty raw TOML in the editor.
fn settings_form_changed(s: &mut SettingsState) {
    match s.config.to_toml_string() {
        Ok(raw) => {
            s.raw_editor = text_editor::Content::with_text(&raw);
            s.raw_error = None;
            s.status = None;
            s.status_is_error = false;
        }
        Err(e) => {
            s.status = Some(format!("Could not serialize config: {e}"));
            s.status_is_error = true;
        }
    }
}

/// Raw editor edit -> parse into structured form and surface errors inline.
fn settings_raw_changed(s: &mut SettingsState) {
    let raw = s.raw_editor.text();
    s.status = None;
    s.status_is_error = false;
    match GuiConfig::from_toml_str(&raw) {
        Ok(cfg) => {
            s.raw_error = cfg.validate_for_settings().err();
            s.config = cfg;
        }
        Err(e) => {
            s.raw_error = Some(format!("Invalid TOML: {e}"));
        }
    }
}

fn edit_share_config(
    settings: &mut Option<SettingsState>,
    index: usize,
    edit: impl FnOnce(&mut GuiShareConfig),
) {
    if let Some(s) = settings.as_mut() {
        if let Some(share) = s.config.shares.get_mut(index) {
            edit(share);
            settings_form_changed(s);
        }
    }
}

const EXCLUSION_PROBE: &str = "__bh_excluded_probe__";

fn compiled_exclusions(cfg: &GuiConfig) -> Exclusions {
    Exclusions::compile(&ExclusionConfig {
        exclude_patterns: cfg.exclude_patterns.clone(),
        exclude_regex: cfg.exclude_regex.clone(),
    })
}

/// Share-relative forward-slash path for a tree node, or `None` for the share
/// root / paths outside the selected share.
fn relative_forward_path(root: &Path, node_path: &str) -> Option<String> {
    let rel = Path::new(node_path).strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn self_excluded(rel: &str, is_dir: bool, exclusions: &Exclusions) -> bool {
    let rel_path = Path::new(rel);
    if exclusions.is_excluded(rel_path) {
        return true;
    }
    is_dir && exclusions.is_excluded(&rel_path.join(EXCLUSION_PROBE))
}

/// Effective exclusion for a share-relative path, including ancestor
/// directory exclusions (exact dir match or patterns covering its contents).
fn path_effectively_excluded(rel: &str, is_dir: bool, exclusions: &Exclusions) -> bool {
    let components: Vec<_> = Path::new(rel).components().collect();
    let mut prefix = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        prefix.push(component.as_os_str());
        if index + 1 == components.len() {
            break;
        }
        if exclusions.is_excluded(&prefix) || exclusions.is_excluded(&prefix.join(EXCLUSION_PROBE))
        {
            return true;
        }
    }
    self_excluded(rel, is_dir, exclusions)
}

/// Recompute inclusion flags from the configured exclusions. Descendants of
/// an excluded directory are unchecked as well.
fn apply_exclusion_state(
    nodes: &mut [FileNode],
    root: &Path,
    exclusions: &Exclusions,
    ancestor_excluded: bool,
) {
    for node in nodes {
        let excluded = match relative_forward_path(root, &node.path) {
            Some(rel) => ancestor_excluded || self_excluded(&rel, node.is_dir, exclusions),
            None => ancestor_excluded,
        };
        node.included = !excluded;
        apply_exclusion_state(&mut node.children, root, exclusions, excluded);
    }
}

fn scan_file_tree_with_config(root: &Path, cfg: &GuiConfig) -> Vec<FileNode> {
    let mut tree = scan_file_tree(root);
    let exclusions = compiled_exclusions(cfg);
    apply_exclusion_state(&mut tree, root, &exclusions, false);
    tree
}

fn collect_expanded_state(nodes: &[FileNode], map: &mut HashMap<String, bool>) {
    for node in nodes {
        map.insert(node.path.clone(), node.expanded);
        collect_expanded_state(&node.children, map);
    }
}

fn apply_expanded_state(nodes: &mut [FileNode], map: &HashMap<String, bool>) {
    for node in nodes {
        if let Some(&expanded) = map.get(&node.path) {
            node.expanded = expanded;
        }
        apply_expanded_state(&mut node.children, map);
    }
}

/// Re-scans the filesystem, preserves expand/collapse state, and derives
/// inclusion flags fresh from the current config exclusions.
fn refresh_file_tree_with_config(
    old_tree: &[FileNode],
    root: &Path,
    cfg: &GuiConfig,
) -> Vec<FileNode> {
    let mut expanded = HashMap::new();
    collect_expanded_state(old_tree, &mut expanded);
    let mut new_tree = scan_file_tree(root);
    apply_expanded_state(&mut new_tree, &mut expanded);
    let exclusions = compiled_exclusions(cfg);
    apply_exclusion_state(&mut new_tree, root, &exclusions, false);
    new_tree
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InclusionToggle {
    Changed,
    Unchanged,
}

fn find_node_path_and_kind(nodes: &[FileNode], id: usize) -> Option<(String, bool)> {
    for node in nodes {
        if node.id == id {
            return Some((node.path.clone(), node.is_dir));
        }
        if let Some(found) = find_node_path_and_kind(&node.children, id) {
            return Some(found);
        }
    }
    None
}

fn refresh_tree_after_toggle(d: &mut DashboardState, root: &Path) {
    let exclusions = compiled_exclusions(&d.config);
    apply_exclusion_state(&mut d.file_tree, root, &exclusions, false);
    d.last_tree_refresh = Instant::now();
}

fn log_selected_event(d: &mut DashboardState, message: impl Into<String>) {
    d.state.write().log_event(message);
    refresh_selected_snapshot(d);
}

fn toggle_node_inclusion(
    d: &mut DashboardState,
    id: usize,
    save_config: fn(&GuiConfig) -> std::io::Result<()>,
) -> InclusionToggle {
    let Some(root) = selected_share_local(d) else {
        return InclusionToggle::Unchanged;
    };
    let Some((node_path, is_dir)) = find_node_path_and_kind(&d.file_tree, id) else {
        return InclusionToggle::Unchanged;
    };
    let Some(rel) = relative_forward_path(&root, &node_path) else {
        return InclusionToggle::Unchanged;
    };

    let current_exclusions = compiled_exclusions(&d.config);
    let currently_excluded = path_effectively_excluded(&rel, is_dir, &current_exclusions);
    let canonical = if is_dir {
        format!("{rel}/**")
    } else {
        rel.clone()
    };

    if !currently_excluded {
        let mut new_cfg = d.config.clone();
        if !new_cfg.exclude_patterns.iter().any(|p| p == &canonical) {
            new_cfg.exclude_patterns.push(canonical);
        }
        match save_config(&new_cfg) {
            Ok(()) => {
                d.config = new_cfg;
                d.manager
                    .update_exclusions(&d.config.exclude_patterns, &d.config.exclude_regex);
                refresh_tree_after_toggle(d, &root);
                log_selected_event(d, format!("Excluded from sync: {rel}"));
                InclusionToggle::Changed
            }
            Err(e) => {
                refresh_tree_after_toggle(d, &root);
                log_selected_event(d, format!("Could not save exclusions: {e}"));
                InclusionToggle::Unchanged
            }
        }
    } else {
        let mut new_cfg = d.config.clone();
        let before = new_cfg.exclude_patterns.len();
        new_cfg.exclude_patterns.retain(|p| p != &canonical);
        let removed = new_cfg.exclude_patterns.len() != before;
        if !removed {
            refresh_tree_after_toggle(d, &root);
            log_selected_event(d, format!("Still excluded by an existing rule: {rel}"));
            return InclusionToggle::Unchanged;
        }
        match save_config(&new_cfg) {
            Ok(()) => {
                d.config = new_cfg;
                d.manager
                    .update_exclusions(&d.config.exclude_patterns, &d.config.exclude_regex);
                let still_excluded =
                    path_effectively_excluded(&rel, is_dir, &compiled_exclusions(&d.config));
                refresh_tree_after_toggle(d, &root);
                let message = if still_excluded {
                    format!("Still excluded by an existing rule: {rel}")
                } else {
                    format!("Included in sync: {rel}")
                };
                log_selected_event(d, message);
                InclusionToggle::Changed
            }
            Err(e) => {
                refresh_tree_after_toggle(d, &root);
                log_selected_event(d, format!("Could not save exclusions: {e}"));
                InclusionToggle::Unchanged
            }
        }
    }
}

fn sync_open_settings_state(settings: &mut SettingsState, cfg: &GuiConfig) {
    settings.config = cfg.clone();
    settings.baseline = cfg.clone();
    match cfg.to_toml_string() {
        Ok(raw) => {
            settings.raw_editor = text_editor::Content::with_text(&raw);
            settings.raw_error = None;
            settings.status = None;
            settings.status_is_error = false;
        }
        Err(e) => {
            let msg = format!("Could not serialize config: {e}");
            settings.raw_error = Some(msg.clone());
            settings.status = Some(msg);
            settings.status_is_error = true;
        }
    }
}

fn selected_share_local(d: &DashboardState) -> Option<PathBuf> {
    d.config
        .shares
        .iter()
        .find(|s| s.name == d.selected_share)
        .or_else(|| d.config.shares.first())
        .map(|s| s.local.clone())
}

fn selected_share_status(d: &DashboardState) -> Option<&ShareStatusItem> {
    d.snapshot
        .shares
        .iter()
        .find(|s| s.name == d.selected_share)
}

fn selected_state(d: &DashboardState) -> SharedState {
    d.manager
        .state_for(&d.selected_share)
        .or_else(|| {
            let is_primary = d.selected_share.is_empty()
                || d.config
                    .shares
                    .first()
                    .map(|s| s.name == d.selected_share)
                    .unwrap_or(false);
            if is_primary {
                Some(d.manager.state.clone())
            } else {
                None
            }
        })
        .unwrap_or_else(|| d.state.clone())
}

fn refresh_selected_snapshot(d: &mut DashboardState) {
    let state = selected_state(d);
    d.state = state;
    d.snapshot = d.state.read().clone();
}

fn refresh_trash_for_selected(d: &mut DashboardState) {
    if d.selected_share.is_empty() {
        d.manager.refresh_trash();
    } else {
        d.manager.refresh_trash_for(&d.selected_share);
    }
}

fn select_share(d: &mut DashboardState, name: &str) -> bool {
    let known = d.config.shares.iter().any(|s| s.name == name)
        || d.snapshot.shares.iter().any(|s| s.name == name);
    if !known || name.is_empty() {
        return false;
    }
    d.selected_share = name.to_string();
    refresh_trash_for_selected(d);
    d.manager.refresh_share_statuses();
    refresh_selected_snapshot(d);
    d.file_tree = selected_share_local(d)
        .map(|local| scan_file_tree_with_config(&local, &d.config))
        .unwrap_or_default();
    d.last_tree_refresh = Instant::now();
    d.trash_dests.clear();
    d.trash_error = None;
    d.trash_info = None;
    d.had_conflicts = !d.snapshot.conflicts.is_empty();
    true
}

fn share_tabs_for(d: &DashboardState) -> Vec<components::share_tabs::ShareTab> {
    let mut tabs: Vec<components::share_tabs::ShareTab> = Vec::new();
    for share in &d.config.shares {
        if let Some(item) = d.snapshot.shares.iter().find(|s| s.name == share.name) {
            tabs.push(components::share_tabs::ShareTab::from_status(item));
        } else {
            tabs.push(components::share_tabs::ShareTab::pending(&share.name));
        }
    }
    for item in &d.snapshot.shares {
        if !tabs.iter().any(|t| t.name == item.name) {
            tabs.push(components::share_tabs::ShareTab::from_status(item));
        }
    }
    tabs
}

impl FileSyncGui {
    fn init(tray: Arc<Mutex<TrayHandle>>) -> (Self, Task<Message>) {
        let config_dir = GuiConfig::config_dir();
        let screen = match GuiConfig::load_status_from_dir(&config_dir) {
            ConfigLoad::Valid(cfg) => Screen::Dashboard(create_dashboard(cfg)),
            ConfigLoad::Missing => Screen::Setup(SetupState::default()),
            ConfigLoad::Invalid { path, message, raw } => Screen::ConfigError(ConfigErrorState {
                path,
                message,
                raw,
                action_error: None,
            }),
        };
        let (main_id, open_task) = window::open(main_window_settings());
        (
            FileSyncGui {
                screen,
                tray,
                main_window: Some(main_id),
                settings_window: None,
                settings_state: None,
                config_dir,
                exit_immediately: true,
                exit_requested: false,
                open_path: open_path_in_file_manager,
                save_config: save_gui_config,
                load_raw_config: GuiConfig::load_raw,
                save_raw_config: GuiConfig::save_raw,
                apply_config: apply_config_to_dashboard,
                build_dashboard: create_dashboard,
            },
            open_task.discard(),
        )
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            // Setup messages
            Message::ServerUrlInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    let derived_before = derive_sync_addr(&s.server_url_input);
                    let should_autofill = s.sync_addr_input.trim().is_empty()
                        || s.sync_addr_auto
                        || s.sync_addr_input.trim() == derived_before;
                    s.server_url_input = v;
                    if should_autofill {
                        let derived = derive_sync_addr(&s.server_url_input);
                        s.sync_addr_input = derived;
                        s.sync_addr_auto = !s.sync_addr_input.is_empty();
                    }
                    s.error = None;
                }
                Task::none()
            }

            Message::SyncAddrInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.sync_addr_input = v;
                    s.sync_addr_auto = false;
                    s.error = None;
                }
                Task::none()
            }

            Message::UsernameInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.username_input = v;
                    s.login_error = None;
                }
                Task::none()
            }

            Message::PasswordInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.password_input = v;
                    s.login_error = None;
                }
                Task::none()
            }

            Message::SetupLogin => {
                let mut task = Task::none();
                if let Screen::Setup(s) = &mut self.screen {
                    if s.step != SetupStep::Login || s.login_pending {
                        return Task::none();
                    }
                    let username = s.username_input.trim().to_string();
                    if username.is_empty() {
                        s.login_error = Some("Enter your username.".into());
                        return Task::none();
                    }
                    if s.password_input.is_empty() {
                        s.login_error = Some("Enter your password.".into());
                        return Task::none();
                    }
                    let server_url = match validate_server_url(&s.server_url_input) {
                        Ok(url) => url,
                        Err(e) => {
                            s.login_error = Some(e);
                            return Task::none();
                        }
                    };
                    let password = s.password_input.clone();
                    s.login_pending = true;
                    s.login_error = None;
                    task = Task::perform(
                        async move { api::login(&server_url, &username, &password).await },
                        Message::LoginFinished,
                    );
                }
                task
            }

            Message::LoginFinished(result) => {
                let mut task = Task::none();
                let server_url = match &self.screen {
                    Screen::Setup(s) if s.step == SetupStep::Login => {
                        s.server_url_input.trim().trim_end_matches('/').to_string()
                    }
                    _ => return Task::none(),
                };
                if let Screen::Setup(s) = &mut self.screen {
                    if s.step != SetupStep::Login {
                        return Task::none();
                    }
                    s.login_pending = false;
                    match result {
                        Ok(session) => {
                            s.login_error = None;
                            s.password_input.clear();
                            s.signed_in_user = Some(session.username.clone());
                            s.signed_in_display_name = session.display_name.clone();
                            s.session_token = Some(session.token.clone());
                            s.shares.clear();
                            s.shares_error = None;
                            s.selected_share = None;
                            s.approval = DeviceApprovalState::Idle;
                            s.fingerprint = None;
                            s.approval_user = None;
                            s.shares_pending = true;
                            s.step = SetupStep::Shares;
                            let token = session.token;
                            task = Task::perform(
                                async move { api::fetch_shares(&server_url, &token).await },
                                Message::SharesFetched,
                            );
                        }
                        Err(e) => {
                            s.login_error = Some(e);
                        }
                    }
                }
                task
            }

            Message::FolderInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.folder_input = v;
                    s.error = None;
                }
                Task::none()
            }

            Message::PickFolder => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Select Sync Folder")
                        .pick_folder()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::FolderPicked,
            ),

            Message::FolderPicked(opt) => {
                if let Screen::Setup(s) = &mut self.screen {
                    if let Some(p) = opt {
                        s.folder_input = p.to_string_lossy().into_owned();
                        s.error = None;
                    }
                }
                Task::none()
            }

            Message::SetupSharesRetry => {
                let mut task = Task::none();
                if let Screen::Setup(s) = &mut self.screen {
                    if s.step != SetupStep::Shares {
                        return Task::none();
                    }
                    let Some(token) = s.session_token.clone() else {
                        s.shares_error = Some("Sign in again to load shares.".into());
                        return Task::none();
                    };
                    let server_url = s.server_url_input.trim().trim_end_matches('/').to_string();
                    s.shares_pending = true;
                    s.shares_error = None;
                    task = Task::perform(
                        async move { api::fetch_shares(&server_url, &token).await },
                        Message::SharesFetched,
                    );
                }
                task
            }

            Message::SharesFetched(result) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.shares_pending = false;
                    if s.step != SetupStep::Shares {
                        return Task::none();
                    }
                    match result {
                        Ok(list) => {
                            s.shares = list;
                            s.shares_error = None;
                            s.selected_share = None;
                        }
                        Err(e) => {
                            s.shares.clear();
                            s.selected_share = None;
                            s.shares_error = Some(e);
                        }
                    }
                }
                Task::none()
            }

            Message::SetupSelectShare(index) => {
                if let Screen::Setup(s) = &mut self.screen {
                    if s.step == SetupStep::Shares && index < s.shares.len() {
                        s.selected_share = Some(index);
                        s.error = None;
                    }
                }
                Task::none()
            }

            Message::SetupLogout => {
                if let Screen::Setup(s) = &mut self.screen {
                    clear_setup_auth(s);
                    s.password_input.clear();
                    s.error = None;
                    s.step = SetupStep::Login;
                }
                Task::none()
            }

            Message::SetupNext => {
                let config_dir = self.config_dir.clone();
                let mut task = Task::none();
                if let Screen::Setup(s) = &mut self.screen {
                    match s.step {
                        SetupStep::Server => {
                            let server_url = match validate_server_url(&s.server_url_input) {
                                Ok(url) => url,
                                Err(e) => {
                                    s.error = Some(e);
                                    return Task::none();
                                }
                            };
                            let sync_addr = match validate_sync_addr(&s.sync_addr_input) {
                                Ok(addr) => addr,
                                Err(e) => {
                                    s.error = Some(e);
                                    return Task::none();
                                }
                            };
                            s.server_url_input = server_url;
                            s.sync_addr_input = sync_addr;
                            s.error = None;
                            clear_setup_auth(s);
                            s.password_input.clear();
                            s.step = SetupStep::Login;
                        }
                        SetupStep::Login => {}
                        SetupStep::Shares => {
                            if s.selected_share().is_none() {
                                s.error = Some("Choose a share to sync.".into());
                                return Task::none();
                            }
                            if s
                                .selected_share()
                                .map(|share| share.name.trim().is_empty())
                                .unwrap_or(false)
                            {
                                s.error = Some("The selected share has no name.".into());
                                return Task::none();
                            }
                            if s.folder_input.trim().is_empty() {
                                s.error = Some("Please select a sync folder.".into());
                                return Task::none();
                            }
                            if s.session_token.is_none() {
                                s.error = Some("Sign in again to continue.".into());
                                return Task::none();
                            }
                            s.folder_input = s.folder_input.trim().to_string();
                            s.error = None;
                            if s.node_id.is_empty() {
                                s.node_id = format!("gui-{:x}", crate::timestamp_id());
                            }
                            s.approval = DeviceApprovalState::Requesting;
                            s.fingerprint = None;
                            s.approval_user = None;
                            s.step = SetupStep::Review;
                            task = device_approval_task(config_dir, s);
                        }
                        SetupStep::Review => {}
                    }
                }
                task
            }

            Message::SetupBack => {
                if let Screen::Setup(s) = &mut self.screen {
                    match s.step {
                        SetupStep::Server => {}
                        SetupStep::Login => {
                            clear_setup_auth(s);
                            s.password_input.clear();
                            s.step = SetupStep::Server;
                        }
                        SetupStep::Shares => {
                            clear_setup_auth(s);
                            s.password_input.clear();
                            s.step = SetupStep::Login;
                        }
                        SetupStep::Review => {
                            s.approval = DeviceApprovalState::Idle;
                            s.fingerprint = None;
                            s.approval_user = None;
                            s.step = SetupStep::Shares;
                        }
                    }
                    s.error = None;
                }
                Task::none()
            }

            Message::RetryApproval => {
                let config_dir = self.config_dir.clone();
                let mut task = Task::none();
                if let Screen::Setup(s) = &mut self.screen {
                    if s.step != SetupStep::Review {
                        return Task::none();
                    }
                    if s.session_token.is_none() {
                        s.approval = DeviceApprovalState::Unavailable(
                            "Sign in again to request approval.".into(),
                        );
                        return Task::none();
                    }
                    if s.node_id.is_empty() {
                        s.node_id = format!("gui-{:x}", crate::timestamp_id());
                    }
                    s.approval = DeviceApprovalState::Requesting;
                    s.error = None;
                    task = device_approval_task(config_dir, s);
                }
                task
            }

            Message::DeviceApprovalFinished(outcome) => {
                if let Screen::Setup(s) = &mut self.screen {
                    if s.step != SetupStep::Review {
                        return Task::none();
                    }
                    if let Some(fingerprint) = outcome.fingerprint {
                        s.fingerprint = Some(fingerprint);
                    }
                    match outcome.result {
                        Ok(info) => {
                            s.approval_user = info
                                .bound_user
                                .clone()
                                .or_else(|| info.requested_user.clone());
                            s.approval = match info.status {
                                ApprovalStatus::Pending => DeviceApprovalState::Pending,
                                ApprovalStatus::Allowed => DeviceApprovalState::Allowed,
                                ApprovalStatus::Rejected => DeviceApprovalState::Rejected,
                            };
                        }
                        Err(e) => {
                            s.approval = DeviceApprovalState::Unavailable(e);
                        }
                    }
                }
                Task::none()
            }

            Message::SetupConnect => {
                let build_dashboard = self.build_dashboard;
                let save_config = self.save_config;
                let cfg = match &self.screen {
                    Screen::Setup(s) => match build_setup_config(s) {
                        Ok(cfg) => cfg,
                        Err(e) => {
                            if let Screen::Setup(s) = &mut self.screen {
                                s.error = Some(e);
                            }
                            return Task::none();
                        }
                    },
                    _ => return Task::none(),
                };
                if let Err(e) = save_config(&cfg) {
                    if let Screen::Setup(s) = &mut self.screen {
                        s.error = Some(format!("Failed to save config: {e}"));
                    }
                    return Task::none();
                }
                let dashboard = build_dashboard(cfg);
                self.screen = Screen::Dashboard(dashboard);
                Task::none()
            }

            // Config error screen
            Message::ConfigOpenFolder => {
                if let Screen::ConfigError(s) = &self.screen {
                    let folder = s
                        .path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(GuiConfig::config_dir);
                    (self.open_path)(&folder);
                }
                Task::none()
            }

            Message::ConfigRetry => {
                if !matches!(self.screen, Screen::ConfigError(_)) {
                    return Task::none();
                }
                let build_dashboard = self.build_dashboard;
                let status = GuiConfig::load_status_from_dir(&self.config_dir);
                self.screen = match status {
                    ConfigLoad::Missing => Screen::Setup(SetupState::default()),
                    ConfigLoad::Valid(cfg) => Screen::Dashboard(build_dashboard(cfg)),
                    ConfigLoad::Invalid { path, message, raw } => {
                        Screen::ConfigError(ConfigErrorState {
                            path,
                            message,
                            raw,
                            action_error: None,
                        })
                    }
                };
                Task::none()
            }

            Message::ConfigBackupAndSetup => {
                let dir = match &self.screen {
                    Screen::ConfigError(s) => s
                        .path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| self.config_dir.clone()),
                    _ => return Task::none(),
                };
                match GuiConfig::backup_config_file(&dir) {
                    Ok(path) => {
                        log::info!(
                            "gui: backed up config to {}; starting setup",
                            path.display()
                        );
                        self.screen = Screen::Setup(SetupState::default());
                    }
                    Err(e) => {
                        if let Screen::ConfigError(s) = &mut self.screen {
                            s.action_error = Some(format!("Could not back up config: {e}"));
                        }
                    }
                }
                Task::none()
            }

            // Window lifecycle
            Message::WindowCloseRequested(id) => {
                if self.settings_window == Some(id) {
                    return self.close_settings();
                }
                if self.main_window == Some(id) {
                    return window::set_mode(id, window::Mode::Hidden);
                }
                Task::none()
            }

            Message::WindowClosed(id) => {
                if self.settings_window == Some(id) {
                    self.settings_window = None;
                    self.settings_state = None;
                } else if self.main_window == Some(id) {
                    self.main_window = None;
                }
                Task::none()
            }

            Message::OpenSettings => self.open_settings(),
            Message::CloseSettings => self.close_settings(),

            // Settings form messages
            Message::SettingsShareName(index, value) => {
                edit_share_config(&mut self.settings_state, index, |share| {
                    share.name = value;
                });
                Task::none()
            }
            Message::SettingsShareServer(index, value) => {
                edit_share_config(&mut self.settings_state, index, |share| {
                    share.server_addr = value;
                });
                Task::none()
            }
            Message::SettingsShareLocal(index, value) => {
                edit_share_config(&mut self.settings_state, index, |share| {
                    share.local = PathBuf::from(value);
                });
                Task::none()
            }
            Message::SettingsShareId(index, value) => {
                edit_share_config(&mut self.settings_state, index, |share| {
                    share.share_id = value;
                });
                Task::none()
            }
            Message::SettingsShareAdopt(index, value) => {
                edit_share_config(&mut self.settings_state, index, |share| {
                    share.adopt = value;
                });
                Task::none()
            }
            Message::SettingsAddShare => {
                if let Some(s) = &mut self.settings_state {
                    s.config.shares.push(GuiShareConfig {
                        name: String::new(),
                        server_addr: String::new(),
                        local: PathBuf::new(),
                        share_id: String::new(),
                        adopt: false,
                    });
                    settings_form_changed(s);
                }
                Task::none()
            }
            Message::SettingsRemoveShare(index) => {
                if let Some(s) = &mut self.settings_state {
                    if index < s.config.shares.len() {
                        s.config.shares.remove(index);
                        settings_form_changed(s);
                    }
                }
                Task::none()
            }
            Message::SettingsPickShareFolder(index) => {
                let valid = self
                    .settings_state
                    .as_ref()
                    .map(|s| index < s.config.shares.len())
                    .unwrap_or(false);
                if !valid {
                    return Task::none();
                }
                Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Select Share Folder")
                            .pick_folder()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    move |path| Message::SettingsShareFolderPicked { index, path },
                )
            }
            Message::SettingsShareFolderPicked { index, path } => {
                if let Some(path) = path {
                    edit_share_config(&mut self.settings_state, index, |share| {
                        share.local = path;
                    });
                }
                Task::none()
            }
            Message::SettingsPatternInput(index, value) => {
                if let Some(s) = &mut self.settings_state {
                    if let Some(pattern) = s.config.exclude_patterns.get_mut(index) {
                        *pattern = value;
                        settings_form_changed(s);
                    }
                }
                Task::none()
            }
            Message::SettingsAddPattern => {
                if let Some(s) = &mut self.settings_state {
                    s.config.exclude_patterns.push(String::new());
                    settings_form_changed(s);
                }
                Task::none()
            }
            Message::SettingsRemovePattern(index) => {
                if let Some(s) = &mut self.settings_state {
                    if index < s.config.exclude_patterns.len() {
                        s.config.exclude_patterns.remove(index);
                        settings_form_changed(s);
                    }
                }
                Task::none()
            }
            Message::SettingsRegexInput(index, value) => {
                if let Some(s) = &mut self.settings_state {
                    if let Some(pattern) = s.config.exclude_regex.get_mut(index) {
                        *pattern = value;
                        settings_form_changed(s);
                    }
                }
                Task::none()
            }
            Message::SettingsAddRegex => {
                if let Some(s) = &mut self.settings_state {
                    s.config.exclude_regex.push(String::new());
                    settings_form_changed(s);
                }
                Task::none()
            }
            Message::SettingsRemoveRegex(index) => {
                if let Some(s) = &mut self.settings_state {
                    if index < s.config.exclude_regex.len() {
                        s.config.exclude_regex.remove(index);
                        settings_form_changed(s);
                    }
                }
                Task::none()
            }
            Message::SettingsLogLevel(level) => {
                if let Some(s) = &mut self.settings_state {
                    s.config.log_level = Some(level);
                    settings_form_changed(s);
                }
                Task::none()
            }
            Message::SettingsServerUrl(value) => {
                if let Some(s) = &mut self.settings_state {
                    s.config.server_url = value;
                    settings_form_changed(s);
                }
                Task::none()
            }
            Message::SettingsRawAction(action) => {
                if let Some(s) = &mut self.settings_state {
                    s.raw_editor.perform(action);
                    settings_raw_changed(s);
                }
                Task::none()
            }
            Message::SettingsSave => {
                self.save_settings();
                Task::none()
            }
            Message::SettingsDiscard => {
                self.discard_settings();
                Task::none()
            }

            // Dashboard messages
            Message::Tick => {
                let mut tray_event = None;
                if let Ok(handle) = self.tray.lock() {
                    tray_event = handle.events.try_recv().ok();
                }
                if let Some(ev) = tray_event {
                    match ev {
                        TrayEvent::Show => return self.do_show_window(),
                        TrayEvent::Quit => {
                            self.request_exit();
                            return Task::none();
                        }
                    }
                }

                if let Screen::Dashboard(d) = &mut self.screen {
                    d.manager.refresh_share_statuses();
                    let selected_state = d.state.clone();
                    selected_state
                        .write()
                        .end_sync_activity_if_quiet(std::time::Duration::from_millis(1500));
                    for state in d.manager.share_states().values() {
                        if !Arc::ptr_eq(state, &selected_state) {
                            state
                                .write()
                                .end_sync_activity_if_quiet(std::time::Duration::from_millis(1500));
                        }
                    }
                    refresh_trash_for_selected(d);
                    refresh_selected_snapshot(d);
                    prune_trash_dests(d);
                    let now_has_conflicts = !d.snapshot.conflicts.is_empty();
                    if now_has_conflicts && !d.had_conflicts {
                        d.active_tab = SideTab::Conflicts;
                    }
                    d.had_conflicts = now_has_conflicts;
                    if d.last_tree_refresh.elapsed() >= std::time::Duration::from_secs(5) {
                        if let Some(local) = selected_share_local(d) {
                            d.file_tree =
                                refresh_file_tree_with_config(&d.file_tree, &local, &d.config);
                        }
                        d.last_tree_refresh = Instant::now();
                    }
                }
                Task::none()
            }

            Message::TogglePause => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    if d.manager.is_paused() {
                        d.manager.resume();
                    } else {
                        d.manager.pause();
                    }
                    d.manager.refresh_share_statuses();
                    refresh_selected_snapshot(d);
                }
                Task::none()
            }

            Message::ToggleLogPanel => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.log_expanded = !d.log_expanded;
                }
                Task::none()
            }

            Message::OpenSyncFolder => {
                if let Screen::Dashboard(d) = &self.screen {
                    if let Some(local) = selected_share_local(d) {
                        (self.open_path)(&local);
                    }
                }
                Task::none()
            }

            Message::SelectShare(name) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    select_share(d, &name);
                }
                Task::none()
            }

            Message::AdoptShare(name) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.manager.adopt_share(&name);
                    d.manager.refresh_share_statuses();
                    refresh_selected_snapshot(d);
                }
                Task::none()
            }

            Message::RetryShare(name) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.manager.retry_share(&name);
                    d.manager.refresh_share_statuses();
                    refresh_selected_snapshot(d);
                }
                Task::none()
            }

            // Conflict messages
            Message::OpenConflictFolder(id) => {
                if let Screen::Dashboard(d) = &self.screen {
                    if let Some(conflict) = d.snapshot.conflicts.iter().find(|c| c.id == id) {
                        let path = if conflict.folder_path.is_empty() {
                            selected_share_local(d)
                                .unwrap_or_else(|| PathBuf::from(&conflict.folder_path))
                        } else {
                            PathBuf::from(&conflict.folder_path)
                        };
                        (self.open_path)(&path);
                    }
                }
                Task::none()
            }

            Message::DismissConflict(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    {
                        let mut s = d.state.write();
                        s.conflicts.retain(|c| c.id != id);
                        s.log_event(format!("Conflict #{id} dismissed by user"));
                    }
                    refresh_selected_snapshot(d);
                }
                Task::none()
            }

            Message::KeepLocalVersion(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    {
                        let mut s = d.state.write();
                        s.conflicts.retain(|c| c.id != id);
                        s.log_event(format!("Conflict #{id} resolved: kept local version"));
                    }
                    refresh_selected_snapshot(d);
                }
                Task::none()
            }

            Message::KeepRemoteVersion(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    {
                        let mut s = d.state.write();
                        s.conflicts.retain(|c| c.id != id);
                        s.log_event(format!("Conflict #{id} resolved: kept remote version"));
                    }
                    refresh_selected_snapshot(d);
                }
                Task::none()
            }

            // Trash messages
            Message::RefreshTrash => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    refresh_trash_for_selected(d);
                    d.manager.refresh_share_statuses();
                    refresh_selected_snapshot(d);
                    prune_trash_dests(d);
                    d.trash_info = Some("Trash list refreshed.".to_string());
                }
                Task::none()
            }

            Message::TrashDestInput { id, value } => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.trash_dests.insert(id, value);
                }
                Task::none()
            }

            Message::RestoreTrash { id, dest } => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    let dest_override = dest.or_else(|| dest_input_override(d, &id));
                    do_restore(d, &id, dest_override);
                }
                Task::none()
            }

            Message::PickRestoreDest(id) => {
                let is_dir = match &self.screen {
                    Screen::Dashboard(d) => d
                        .snapshot
                        .trash
                        .iter()
                        .find(|t| t.id == id)
                        .map(|t| t.is_dir)
                        .unwrap_or(false),
                    _ => false,
                };
                let dialog_title = "Choose where to restore".to_string();
                Task::perform(
                    async move {
                        if is_dir {
                            rfd::AsyncFileDialog::new()
                                .set_title(&dialog_title)
                                .pick_folder()
                                .await
                                .map(|h| h.path().to_path_buf())
                        } else {
                            rfd::AsyncFileDialog::new()
                                .set_title(&dialog_title)
                                .save_file()
                                .await
                                .map(|h| h.path().to_path_buf())
                        }
                    },
                    move |picked| Message::RestoreDestPicked {
                        id: id.clone(),
                        dest: picked,
                    },
                )
            }

            Message::RestoreDestPicked { id, dest } => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    let picked = match dest {
                        Some(p) => p,
                        None => return Task::none(),
                    };
                    let Some(local) = selected_share_local(d) else {
                        return Task::none();
                    };
                    match absolute_to_sync_relative(&picked, &local) {
                        Some(rel) => {
                            d.trash_dests
                                .insert(id.clone(), rel.to_string_lossy().into_owned());
                            do_restore(d, &id, Some(rel));
                        }
                        None => {
                            d.trash_error =
                                Some("Please pick a place inside the sync folder.".to_string());
                            d.trash_info = None;
                        }
                    }
                }
                Task::none()
            }

            Message::PurgeTrash(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    let share = d.selected_share.clone();
                    match d.manager.purge_trash_entry_for(&share, &id) {
                        Ok(()) => {
                            refresh_selected_snapshot(d);
                            prune_trash_dests(d);
                            d.trash_error = None;
                            d.trash_info = Some(
                                "Permanently deleted. Related sync history was cleared."
                                    .to_string(),
                            );
                        }
                        Err(e) => {
                            d.trash_error = Some(format!("Could not delete: {e}"));
                            d.trash_info = None;
                        }
                    }
                }
                Task::none()
            }

            Message::EmptyTrash => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    let share = d.selected_share.clone();
                    let count = d.manager.empty_trash_for(&share);
                    refresh_selected_snapshot(d);
                    prune_trash_dests(d);
                    d.trash_error = None;
                    if count == 0 {
                        d.trash_info = Some("Trash is already empty.".to_string());
                    } else {
                        d.trash_info = Some(format!(
                            "Emptied trash ({count} item(s)). Related sync history was cleared."
                        ));
                    }
                }
                Task::none()
            }

            Message::PurgeExpiredTrash => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    let share = d.selected_share.clone();
                    let count = d.manager.purge_expired_trash_for(&share);
                    refresh_selected_snapshot(d);
                    prune_trash_dests(d);
                    d.trash_error = None;
                    if count == 0 {
                        d.trash_info = Some("No expired items to remove.".to_string());
                    } else {
                        d.trash_info = Some(format!(
                            "Removed {count} expired item(s). Related sync history was cleared."
                        ));
                    }
                }
                Task::none()
            }

            // File tree messages
            Message::ToggleNodeExpanded(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    toggle_expanded(&mut d.file_tree, id);
                }
                Task::none()
            }

            Message::ToggleNodeIncluded(id) => {
                let save_config = self.save_config;
                let outcome = match &mut self.screen {
                    Screen::Dashboard(d) => toggle_node_inclusion(d, id, save_config),
                    _ => InclusionToggle::Unchanged,
                };
                if matches!(outcome, InclusionToggle::Changed) {
                    let Self {
                        screen,
                        settings_state,
                        ..
                    } = self;
                    if let (Screen::Dashboard(d), Some(s)) = (&*screen, settings_state.as_mut()) {
                        sync_open_settings_state(s, &d.config);
                    }
                }
                Task::none()
            }

            // Side panel tab
            Message::SelectTab(tab) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.active_tab = tab;
                }
                Task::none()
            }

            Message::ShowWindow => self.do_show_window(),

            Message::Quit => {
                self.request_exit();
                Task::none()
            }
        }
    }

    fn request_exit(&mut self) {
        self.exit_requested = true;
        if self.exit_immediately {
            std::process::exit(0);
        }
    }

    fn do_show_window(&mut self) -> Task<Message> {
        if let Some(id) = self.main_window {
            Task::batch(vec![
                window::set_mode(id, window::Mode::Windowed),
                window::gain_focus(id),
            ])
        } else {
            let (id, open_task) = window::open(main_window_settings());
            self.main_window = Some(id);
            open_task.discard()
        }
    }

    fn open_settings(&mut self) -> Task<Message> {
        if let Some(id) = self.settings_window {
            return Task::batch(vec![
                window::set_mode(id, window::Mode::Windowed),
                window::gain_focus(id),
            ]);
        }
        let current = match &self.screen {
            Screen::Dashboard(d) => d.config.clone(),
            Screen::Setup(_) | Screen::ConfigError(_) => return Task::none(),
        };
        let loaded_raw = (self.load_raw_config)();
        let state = settings_state_from(current, loaded_raw);
        let (id, open_task) = window::open(settings_window_settings());
        self.settings_window = Some(id);
        self.settings_state = Some(state);
        open_task.discard()
    }

    fn close_settings(&mut self) -> Task<Message> {
        self.settings_state = None;
        if let Some(id) = self.settings_window.take() {
            window::close(id)
        } else {
            Task::none()
        }
    }

    fn save_settings(&mut self) {
        let save_raw = self.save_raw_config;
        let apply = self.apply_config;
        let parsed;
        {
            let Some(s) = self.settings_state.as_mut() else {
                return;
            };
            let raw = s.raw_editor.text();
            let cfg = match GuiConfig::from_toml_str(&raw) {
                Ok(cfg) => cfg,
                Err(e) => {
                    let msg = format!("Invalid TOML: {e}");
                    s.raw_error = Some(msg.clone());
                    s.status = Some(format!("Could not save: {msg}"));
                    s.status_is_error = true;
                    return;
                }
            };
            if let Err(e) = cfg.validate_for_settings() {
                s.raw_error = Some(e.clone());
                s.status = Some(format!("Could not save: {e}"));
                s.status_is_error = true;
                return;
            }
            s.raw_error = None;
            if let Err(e) = save_raw(&raw) {
                s.status = Some(format!("Could not write config: {e}"));
                s.status_is_error = true;
                return;
            }
            s.config = cfg.clone();
            s.baseline = cfg.clone();
            s.raw_error = None;
            s.status = None;
            s.status_is_error = false;
            parsed = cfg;
        }

        let old_level = match &self.screen {
            Screen::Dashboard(d) => Some(d.config.log_level.clone()),
            _ => None,
        };
        let mut log_level_changed = false;
        if let Screen::Dashboard(d) = &mut self.screen {
            log_level_changed = old_level.as_ref() != Some(&parsed.log_level);
            apply(d, parsed);
        }
        if let Some(s) = self.settings_state.as_mut() {
            s.status = Some(if log_level_changed {
                "Saved. Log level applies after restart.".to_string()
            } else {
                "Saved.".to_string()
            });
            s.status_is_error = false;
        }
    }

    fn discard_settings(&mut self) {
        let load_raw = self.load_raw_config;
        let dashboard_cfg = match &self.screen {
            Screen::Dashboard(d) => Some(d.config.clone()),
            _ => None,
        };
        let Some(s) = self.settings_state.as_mut() else {
            return;
        };
        let fallback = dashboard_cfg.unwrap_or_else(|| s.baseline.clone());
        let (cfg, raw) = match load_raw() {
            Some(raw) => match GuiConfig::from_toml_str(&raw) {
                Ok(cfg) => (cfg, raw),
                Err(_) => {
                    let raw = fallback.to_toml_string().unwrap_or_default();
                    (fallback.clone(), raw)
                }
            },
            None => {
                let raw = fallback.to_toml_string().unwrap_or_default();
                (fallback.clone(), raw)
            }
        };
        s.config = cfg;
        s.baseline = fallback;
        s.raw_editor = text_editor::Content::with_text(&raw);
        s.raw_error = None;
        s.status = None;
        s.status_is_error = false;
    }

    fn subscription(&self) -> Subscription<Message> {
        let tick = iced::time::every(std::time::Duration::from_secs(1)).map(|_| Message::Tick);

        let window_events = iced::event::listen_with(|event, _status, id| match event {
            iced::Event::Window(window::Event::CloseRequested) => {
                Some(Message::WindowCloseRequested(id))
            }
            iced::Event::Window(window::Event::Closed) => Some(Message::WindowClosed(id)),
            _ => None,
        });

        Subscription::batch(vec![tick, window_events])
    }

    fn title(&self, window: window::Id) -> String {
        if self.settings_window == Some(window) {
            String::from("ByteHive FileSync — Settings")
        } else {
            String::from("ByteHive FileSync")
        }
    }

    fn view(&self, window: window::Id) -> Element<'_, Message> {
        if self.settings_window == Some(window) {
            return match &self.settings_state {
                Some(s) => view_settings(s),
                None => placeholder_view("Settings unavailable."),
            };
        }
        if self.main_window == Some(window) || self.main_window.is_none() {
            match &self.screen {
                Screen::Setup(s) => view_setup(s),
                Screen::Dashboard(d) => view_dashboard(d),
                Screen::ConfigError(s) => view_config_error(s),
            }
        } else {
            placeholder_view("")
        }
    }
}

fn placeholder_view(message: &'static str) -> Element<'static, Message> {
    container(text(message.to_string()).size(13).style(theme::secondary))
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(theme::BG_PRIMARY)),
            ..Default::default()
        })
        .into()
}

fn kicker_label(label: &'static str) -> Element<'static, Message> {
    text(label)
        .size(9.5)
        .font(components::semibold_font())
        .color(theme::TEXT_MUTED)
        .into()
}

fn view_setup(s: &SetupState) -> Element<'_, Message> {
    let step_num = match s.step {
        SetupStep::Server => 1u8,
        SetupStep::Login => 2,
        SetupStep::Shares => 3,
        SetupStep::Review => 4,
    };

    let header = column![
        text("ByteHive FileSync")
            .size(22)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(4),
        text(format!("Setup — Step {step_num} of 4"))
            .size(11.5)
            .font(components::mono_medium_font())
            .color(theme::TEXT_MUTED),
        vspace(12),
        step_dots(step_num),
    ]
    .spacing(0);

    let body: Element<Message> = match s.step {
        SetupStep::Server => view_setup_server(s),
        SetupStep::Login => view_setup_login(s),
        SetupStep::Shares => view_setup_shares(s),
        SetupStep::Review => view_setup_review(s),
    };

    let content = column![header, vspace(20), body].spacing(0).padding(32);

    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_: &Theme| container::Style {
            background: Some(Background::Color(theme::BG_PRIMARY)),
            ..Default::default()
        })
        .into()
}

fn step_dots(active: u8) -> Element<'static, Message> {
    let dots: Vec<Element<Message>> = (1u8..=4)
        .map(|i| {
            let colour = if i <= active {
                theme::AMBER
            } else {
                theme::LINE_STRONG
            };
            container(Space::new().width(0).height(0))
                .width(Length::Fixed(8.0))
                .height(Length::Fixed(8.0))
                .style(move |_: &Theme| container::Style {
                    background: Some(colour.into()),
                    border: iced::Border {
                        radius: 4.0.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .into()
        })
        .collect();
    row(dots).spacing(6).into()
}

fn setup_field_input<'a>(
    placeholder: &'static str,
    value: &'a str,
    on_input: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    text_input(placeholder, value)
        .on_input(on_input)
        .padding(iced::Padding::from([7, 9]))
        .size(12.5)
        .font(Font::MONOSPACE)
        .style(theme::text_input)
        .width(Length::Fill)
        .into()
}

fn view_setup_server(s: &SetupState) -> Element<'_, Message> {
    let sync_hint = if s.sync_addr_auto && !s.sync_addr_input.is_empty() {
        "Auto-filled from the Server URL host with :7878. Edit it if your FileSync server uses another port."
    } else {
        "FileSync sync address (host:port). Auto-fills from the Server URL host as :7878."
    };
    let mut inner = column![
        text("Server Connection")
            .size(17)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(6),
        text("Enter the ByteHive server's web address and the FileSync sync address.")
            .size(12.5)
            .color(theme::TEXT_SECONDARY),
        vspace(18),
        kicker_label("SERVER URL (HTTP)"),
        vspace(6),
        text_input("http://192.168.1.10:9000", &s.server_url_input)
            .on_input(Message::ServerUrlInput)
            .on_submit(Message::SetupNext)
            .padding(iced::Padding::from([7, 9]))
            .size(12.5)
            .font(Font::MONOSPACE)
            .style(theme::text_input),
        vspace(4),
        text("Web address used for sign-in and share discovery.")
            .size(11)
            .color(theme::TEXT_MUTED),
        vspace(14),
        kicker_label("SYNC ADDRESS (HOST:PORT)"),
        vspace(6),
        text_input("192.168.1.10:7878", &s.sync_addr_input)
            .on_input(Message::SyncAddrInput)
            .on_submit(Message::SetupNext)
            .padding(iced::Padding::from([7, 9]))
            .size(12.5)
            .font(Font::MONOSPACE)
            .style(theme::text_input),
        vspace(4),
        text(sync_hint).size(11).color(theme::TEXT_MUTED),
    ]
    .spacing(0);

    if let Some(e) = &s.error {
        inner = inner
            .push(vspace(10))
            .push(text(e.as_str()).size(12).style(theme::red_text));
    }
    inner = inner.push(vspace(22)).push(row![
        hspace_fill(),
        button(
            text("Next \u{2192}")
                .size(12)
                .font(components::semibold_font()),
        )
        .on_press(Message::SetupNext)
        .padding(iced::Padding::from([7, 18]))
        .style(theme::btn_primary),
    ]);
    setup_card(inner.into())
}

fn view_setup_login(s: &SetupState) -> Element<'_, Message> {
    let username_input = text_input("Username", &s.username_input)
        .on_input(Message::UsernameInput)
        .on_submit(Message::SetupLogin)
        .padding(iced::Padding::from([7, 9]))
        .size(12.5)
        .font(Font::MONOSPACE)
        .style(theme::text_input);
    let password_input = text_input("Password", &s.password_input)
        .on_input(Message::PasswordInput)
        .on_submit(Message::SetupLogin)
        .secure(true)
        .padding(iced::Padding::from([7, 9]))
        .size(12.5)
        .font(Font::MONOSPACE)
        .style(theme::text_input);

    let mut sign_in = button(
        text(if s.login_pending {
            "Signing in\u{2026}"
        } else {
            "Sign in"
        })
        .size(12)
        .font(components::semibold_font()),
    )
    .padding(iced::Padding::from([7, 18]))
    .style(theme::btn_primary);
    if !s.login_pending {
        sign_in = sign_in.on_press(Message::SetupLogin);
    }

    let mut inner = column![
        text("Sign In")
            .size(17)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(6),
        text("Sign in with your ByteHive account to see the shares assigned to you.")
            .size(12.5)
            .color(theme::TEXT_SECONDARY),
        vspace(8),
        text(format!("Server: {}", s.server_url_input.trim()))
            .size(11)
            .font(Font::MONOSPACE)
            .color(theme::TEXT_MUTED),
        vspace(18),
        kicker_label("USERNAME"),
        vspace(6),
        username_input,
        vspace(12),
        kicker_label("PASSWORD"),
        vspace(6),
        password_input,
    ]
    .spacing(0);

    if let Some(err) = &s.login_error {
        inner = inner
            .push(vspace(10))
            .push(text(err.as_str()).size(12).style(theme::red_text));
    }
    inner = inner.push(vspace(22)).push(row![
        button(
            text("\u{2190} Back to Server")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::SetupBack)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace_fill(),
        sign_in,
    ]);
    setup_card(inner.into())
}

fn share_option_style(
    selected: bool,
) -> impl Fn(&Theme, iced::widget::button::Status) -> iced::widget::button::Style {
    move |_theme, status| {
        let (background, border_color, text_color) = if selected {
            (
                theme::ACCENT_WASH,
                theme::ACCENT_LINE,
                theme::TEXT_PRIMARY,
            )
        } else {
            match status {
                iced::widget::button::Status::Hovered => (
                    theme::OVERLAY_HOVER,
                    theme::LINE_HOVER,
                    theme::TEXT_PRIMARY,
                ),
                iced::widget::button::Status::Pressed => (
                    theme::OVERLAY_PRESSED,
                    theme::LINE_HOVER,
                    theme::TEXT_PRIMARY,
                ),
                _ => (Color::TRANSPARENT, theme::BORDER, theme::TEXT_PRIMARY),
            }
        };
        iced::widget::button::Style {
            background: Some(Background::Color(background)),
            text_color,
            border: Border {
                color: border_color,
                width: 1.0,
                radius: theme::RADIUS.into(),
            },
            ..Default::default()
        }
    }
}

fn view_setup_shares(s: &SetupState) -> Element<'_, Message> {
    let mut inner = column![
        text("Choose a Share")
            .size(17)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(6),
        text("Pick the share to sync and choose the local folder to sync it with.")
            .size(12.5)
            .color(theme::TEXT_SECONDARY),
        vspace(18),
    ]
    .spacing(0);

    if s.shares_pending {
        inner = inner.push(
            text("Loading shares\u{2026}")
                .size(12.5)
                .color(theme::TEXT_SECONDARY),
        );
        if let Some(e) = &s.error {
            inner = inner
                .push(vspace(10))
                .push(text(e.as_str()).size(12).style(theme::red_text));
        }
        inner = inner.push(vspace(22)).push(row![
            button(
                text("\u{2190} Back")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupBack)
            .padding(iced::Padding::from([7, 14]))
            .style(theme::btn_ghost),
            hspace(8),
            button(
                text("Log out")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupLogout)
            .padding(iced::Padding::from([7, 14]))
            .style(theme::btn_ghost),
        ]);
        return setup_card(inner.into());
    }

    if let Some(err) = &s.shares_error {
        inner = inner.push(text(err.as_str()).size(12.5).style(theme::red_text));
        if let Some(e) = &s.error {
            inner = inner
                .push(vspace(10))
                .push(text(e.as_str()).size(12).style(theme::red_text));
        }
        inner = inner.push(vspace(14)).push(row![
            button(
                text("Retry")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupSharesRetry)
            .padding(iced::Padding::from([6, 13]))
            .style(theme::btn_ghost),
            hspace(8),
            button(
                text("\u{2190} Back")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupBack)
            .padding(iced::Padding::from([6, 13]))
            .style(theme::btn_ghost),
            hspace(8),
            button(
                text("Log out")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupLogout)
            .padding(iced::Padding::from([6, 13]))
            .style(theme::btn_ghost),
        ]);
        return setup_card(inner.into());
    }

    if s.shares.is_empty() {
        inner = inner.push(
            text(
                "No shares are assigned to this account yet. Ask an administrator or the share owner to grant access, then retry.",
            )
            .size(12.5)
            .color(theme::TEXT_SECONDARY),
        );
        if let Some(e) = &s.error {
            inner = inner
                .push(vspace(10))
                .push(text(e.as_str()).size(12).style(theme::red_text));
        }
        inner = inner.push(vspace(14)).push(row![
            button(
                text("Retry")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupSharesRetry)
            .padding(iced::Padding::from([6, 13]))
            .style(theme::btn_ghost),
            hspace(8),
            button(
                text("\u{2190} Back")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupBack)
            .padding(iced::Padding::from([6, 13]))
            .style(theme::btn_ghost),
            hspace(8),
            button(
                text("Log out")
                    .size(12)
                    .font(components::medium_font()),
            )
            .on_press(Message::SetupLogout)
            .padding(iced::Padding::from([6, 13]))
            .style(theme::btn_ghost),
        ]);
        return setup_card(inner.into());
    }

    inner = inner
        .push(kicker_label("VISIBLE SHARES"))
        .push(vspace(6));
    for (index, share) in s.shares.iter().enumerate() {
        let selected = s.selected_share == Some(index);
        let owner = if share.owner.trim().is_empty() {
            "unknown"
        } else {
            share.owner.trim()
        };
        let role = if share.role.trim().is_empty() {
            "unknown"
        } else {
            share.role.trim()
        };
        let label = column![
            text(share.name.as_str())
                .size(13)
                .font(if selected {
                    components::semibold_font()
                } else {
                    components::medium_font()
                })
                .color(theme::TEXT_PRIMARY),
            vspace(3),
            text(format!("owner: {owner}  \u{00b7}  role: {role}"))
                .size(11.5)
                .color(theme::TEXT_SECONDARY),
        ]
        .spacing(0);
        inner = inner
            .push(
                button(label)
                    .on_press(Message::SetupSelectShare(index))
                    .padding(iced::Padding::from([8, 12]))
                    .width(Length::Fill)
                    .style(share_option_style(selected)),
            )
            .push(vspace(6));
    }

    let input_row = row![
        setup_field_input("/home/user/syncfolder", &s.folder_input, Message::FolderInput),
        hspace(8),
        button(text("Browse").size(12).font(components::medium_font()),)
            .on_press(Message::PickFolder)
            .padding(iced::Padding::from([6, 12]))
            .style(theme::btn_ghost),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    inner = inner
        .push(vspace(10))
        .push(kicker_label("LOCAL FOLDER"))
        .push(vspace(6))
        .push(input_row);

    if let Some(share) = s.selected_share() {
        inner = inner.push(vspace(6)).push(
            text(format!("Share name: {}", share.name.trim()))
                .size(11)
                .color(theme::TEXT_MUTED),
        );
    }
    if let Some(e) = &s.error {
        inner = inner
            .push(vspace(10))
            .push(text(e.as_str()).size(12).style(theme::red_text));
    }
    inner = inner.push(vspace(22)).push(row![
        button(
            text("\u{2190} Back")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::SetupBack)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace(8),
        button(
            text("Log out")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::SetupLogout)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace_fill(),
        button(
            text("Next \u{2192}")
                .size(12)
                .font(components::semibold_font()),
        )
        .on_press(Message::SetupNext)
        .padding(iced::Padding::from([7, 18]))
        .style(theme::btn_primary),
    ]);
    setup_card(inner.into())
}

fn view_setup_review(s: &SetupState) -> Element<'_, Message> {
    let share_name = s
        .selected_share()
        .map(|share| share.name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "\u{2014}".to_string());
    let share_owner = s
        .selected_share()
        .map(|share| share.owner.trim().to_string())
        .filter(|owner| !owner.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let share_role = s
        .selected_share()
        .map(|share| share.role.trim().to_string())
        .filter(|role| !role.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let signed_in = match (&s.signed_in_user, &s.signed_in_display_name) {
        (Some(user), Some(display))
            if !display.trim().is_empty() && display.trim() != user.trim() =>
        {
            format!("{user} ({})", display.trim())
        }
        (Some(user), _) => user.clone(),
        _ => "\u{2014}".to_string(),
    };
    let fingerprint = match &s.fingerprint {
        Some(fingerprint) => fingerprint.clone(),
        None => match &s.approval {
            DeviceApprovalState::Idle | DeviceApprovalState::Requesting => {
                "Preparing\u{2026}".to_string()
            }
            _ => "Unavailable".to_string(),
        },
    };
    let approval_user = s
        .approval_user
        .clone()
        .or_else(|| s.signed_in_user.clone())
        .unwrap_or_else(|| "this account".to_string());
    let approval_el: Element<'_, Message> = match &s.approval {
        DeviceApprovalState::Idle | DeviceApprovalState::Requesting => {
            text("Requesting device approval\u{2026}")
                .size(12)
                .color(theme::TEXT_SECONDARY)
                .into()
        }
        DeviceApprovalState::Pending => text(format!(
            "Waiting for an administrator to approve this client for {approval_user}. You can connect now; sync will retry after approval."
        ))
        .size(12)
        .style(theme::yellow_text)
        .into(),
        DeviceApprovalState::Allowed => text(format!(
            "This device is approved for {approval_user}. You can connect now."
        ))
        .size(12)
        .style(theme::green_text)
        .into(),
        DeviceApprovalState::Rejected => text(
            "This device was rejected by an administrator. Ask them to approve it, then retry.",
        )
        .size(12)
        .style(theme::red_text)
        .into(),
        DeviceApprovalState::Unavailable(error) => text(format!(
            "Approval request failed: {}. You can connect now; sync will retry after approval.",
            error.trim_end_matches('.')
        ))
        .size(12)
        .style(theme::yellow_text)
        .into(),
    };

    let mut inner = column![
        text("Review & Connect")
            .size(17)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(6),
        text("Confirm your settings and device approval before connecting.")
            .size(12.5)
            .color(theme::TEXT_SECONDARY),
        vspace(18),
        review_row(
            "SERVER URL",
            s.server_url_input.trim().trim_end_matches('/').to_string(),
        ),
        vspace(8),
        review_row("SYNC ADDRESS", s.sync_addr_input.trim().to_string()),
        vspace(8),
        review_row("SIGNED IN AS", signed_in),
        vspace(8),
        review_row("SHARE", share_name),
        vspace(8),
        review_row("SHARE OWNER", share_owner),
        vspace(8),
        review_row("SHARE ROLE", share_role),
        vspace(8),
        review_row("LOCAL FOLDER", s.folder_input.trim().to_string()),
        vspace(14),
        thin_rule(),
        vspace(12),
        kicker_label("DEVICE APPROVAL"),
        vspace(8),
        review_row("FINGERPRINT", fingerprint),
        vspace(8),
        approval_el,
    ]
    .spacing(0);

    if let Some(e) = &s.error {
        inner = inner
            .push(vspace(10))
            .push(text(e.as_str()).size(12).style(theme::red_text));
    }
    inner = inner.push(vspace(22)).push(row![
        button(
            text("\u{2190} Back")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::SetupBack)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace_fill(),
        button(
            text("Retry approval request")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::RetryApproval)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace(8),
        button(text("Connect").size(12).font(components::semibold_font()),)
            .on_press(Message::SetupConnect)
            .padding(iced::Padding::from([7, 22]))
            .style(theme::btn_primary),
    ]);
    setup_card(inner.into())
}

fn view_config_error(s: &ConfigErrorState) -> Element<'_, Message> {
    let header = column![
        text("ByteHive FileSync")
            .size(22)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(4),
        text("Configuration Error")
            .size(11.5)
            .font(components::mono_medium_font())
            .color(theme::TEXT_MUTED),
    ]
    .spacing(0);

    let mut card = column![
        text("Config file could not be loaded")
            .size(17)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY),
        vspace(6),
        text(
            "Your configuration was left untouched. Fix the file and retry, or back it up before starting setup."
        )
        .size(12.5)
        .color(theme::TEXT_SECONDARY),
        vspace(18),
        kicker_label("CONFIG FILE"),
        vspace(6),
        text(s.path.display().to_string())
            .size(12)
            .font(Font::MONOSPACE)
            .color(theme::TEXT_PRIMARY),
        vspace(12),
        kicker_label("ERROR"),
        vspace(6),
        text(s.message.as_str()).size(12).style(theme::red_text),
    ]
    .spacing(0);

    if !s.raw.is_empty() {
        let raw_preview: String = s.raw.chars().take(4000).collect();
        card = card
            .push(vspace(12))
            .push(kicker_label("FILE CONTENTS (UNCHANGED)"))
            .push(vspace(6))
            .push(
                container(scrollable(
                    text(raw_preview)
                        .size(11)
                        .font(Font::MONOSPACE)
                        .color(theme::TEXT_SECONDARY),
                ))
                .width(Length::Fill)
                .height(Length::Fixed(160.0))
                .padding(10)
                .style(theme::inset_panel),
            );
    }
    if let Some(err) = &s.action_error {
        card = card
            .push(vspace(10))
            .push(text(err.as_str()).size(12).style(theme::red_text));
    }
    card = card.push(vspace(22)).push(row![
        button(
            text("Open config folder")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::ConfigOpenFolder)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace_fill(),
        button(
            text("Retry")
                .size(12)
                .font(components::medium_font()),
        )
        .on_press(Message::ConfigRetry)
        .padding(iced::Padding::from([7, 14]))
        .style(theme::btn_ghost),
        hspace(8),
        button(
            text("Back up & start setup")
                .size(12)
                .font(components::semibold_font()),
        )
        .on_press(Message::ConfigBackupAndSetup)
        .padding(iced::Padding::from([7, 16]))
        .style(theme::btn_primary),
    ]);

    let content = column![header, vspace(20), setup_card(card.into())].spacing(0);
    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(32)
        .style(|_: &Theme| container::Style {
            background: Some(Background::Color(theme::BG_PRIMARY)),
            ..Default::default()
        })
        .into()
}

fn view_dashboard(d: &DashboardState) -> Element<'_, Message> {
    let snap = &d.snapshot;
    let is_paused = d.manager.is_paused();

    let header = components::header::view(selected_share_status(d), is_paused);
    let tabs = share_tabs_for(d);
    let share_bar = components::share_tabs::view(&tabs, &d.selected_share);
    let main_area = main_content(d);
    let log_panel = components::log_panel::view(&snap.log, d.log_expanded);

    let mut root = column![header, divider(), share_bar, divider()];
    if let Some(progress) = dashboard_progress_strip(d) {
        root = root.push(progress).push(divider());
    }
    root = root.push(main_area).push(log_panel);

    container(root)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_| {
            use iced::widget::container;
            container::Style {
                background: Some(Background::Color(theme::BG_PRIMARY)),
                ..Default::default()
            }
        })
        .into()
}

/// Slim progress-only strip for active transfers; `None` when idle so no
/// empty band or extra divider is inserted under the share tabs.
fn dashboard_progress_strip(d: &DashboardState) -> Option<Element<'static, Message>> {
    components::status_panel::view(&d.snapshot)
}

// ─── Settings window view ───────────────────────────────────────────────────

fn settings_section_head(
    title: &'static str,
    meta: Option<&'static str>,
) -> Element<'static, Message> {
    let mut builder = row![
        text(title)
            .size(10)
            .font(components::semibold_font())
            .color(theme::TEXT_PRIMARY)
            .wrapping(text::Wrapping::None),
        Space::new().width(10),
        components::rule(theme::LINE_SOFT),
    ]
    .align_y(Alignment::Center)
    .spacing(0)
    .width(Length::Fill);
    if let Some(meta) = meta {
        builder = builder.push(Space::new().width(10)).push(
            text(meta)
                .size(10.5)
                .color(theme::TEXT_MUTED)
                .wrapping(text::Wrapping::None),
        );
    }
    builder.into()
}

fn settings_input<'a>(
    placeholder: &'static str,
    value: &str,
    on_input: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    text_input(placeholder, value)
        .on_input(on_input)
        .padding(iced::Padding::from([6, 8]))
        .size(12)
        .font(Font::MONOSPACE)
        .style(theme::text_input)
        .width(Length::Fill)
        .into()
}

fn setting_row(
    label: &'static str,
    control: Element<'static, Message>,
) -> Element<'static, Message> {
    row![
        text(label)
            .size(9.5)
            .font(components::semibold_font())
            .color(theme::TEXT_MUTED)
            .width(Length::Fixed(150.0)),
        control,
    ]
    .align_y(Alignment::Center)
    .spacing(0)
    .width(Length::Fill)
    .into()
}

fn settings_small_button(
    label: &'static str,
    message: Message,
    style: fn(&Theme, iced::widget::button::Status) -> iced::widget::button::Style,
) -> Element<'static, Message> {
    button(text(label).size(11.5).font(components::medium_font()))
        .on_press(message)
        .style(style)
        .padding(iced::Padding::from([4, 9]))
        .into()
}

fn settings_level_button(level: &'static str, active: bool) -> Element<'static, Message> {
    button(text(level).size(11.5).font(if active {
        components::semibold_font()
    } else {
        components::medium_font()
    }))
    .on_press(Message::SettingsLogLevel(level.to_string()))
    .style(move |_, status| {
        let bg = if active {
            theme::ACCENT_WASH
        } else {
            match status {
                iced::widget::button::Status::Hovered => theme::OVERLAY_HOVER,
                iced::widget::button::Status::Pressed => theme::OVERLAY_PRESSED,
                _ => Color::TRANSPARENT,
            }
        };
        iced::widget::button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active {
                theme::TEXT_PRIMARY
            } else {
                theme::TEXT_SECONDARY
            },
            border: Border {
                color: if active {
                    theme::ACCENT_LINE
                } else {
                    theme::BORDER
                },
                width: 1.0,
                radius: theme::RADIUS.into(),
            },
            ..Default::default()
        }
    })
    .padding(iced::Padding::from([5, 10]))
    .into()
}

fn settings_server_section(s: &SettingsState) -> Element<'static, Message> {
    let mut items: Vec<Element<'static, Message>> = Vec::new();
    items.push(settings_section_head(
        "SERVER",
        Some("Web address used for sign-in and share discovery"),
    ));
    items.push(Space::new().height(8).into());
    items.push(setting_row(
        "SERVER URL",
        settings_input(
            "http://192.168.1.10:9000",
            &s.config.server_url,
            Message::SettingsServerUrl,
        ),
    ));
    column(items).spacing(0).width(Length::Fill).into()
}

fn settings_shares_section(s: &SettingsState) -> Element<'static, Message> {
    let mut items: Vec<Element<'static, Message>> = Vec::new();
    items.push(settings_section_head(
        "SHARES",
        Some("Applied live on save"),
    ));

    for (index, share) in s.config.shares.iter().enumerate() {
        let local_display = share.local.to_string_lossy().into_owned();
        let header = row![
            text(format!("SHARE {:02}", index + 1))
                .size(9)
                .font(components::mono_medium_font())
                .color(theme::TEXT_MUTED),
            Space::new().width(Length::Fill),
            settings_small_button(
                "Remove",
                Message::SettingsRemoveShare(index),
                theme::btn_danger,
            ),
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let local_row: Element<'static, Message> = row![
            settings_input("/home/user/sync", &local_display, move |v| {
                Message::SettingsShareLocal(index, v)
            }),
            Space::new().width(6),
            settings_small_button(
                "Browse",
                Message::SettingsPickShareFolder(index),
                theme::btn_ghost,
            ),
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill)
        .into();

        let adopt_control: Element<'static, Message> = row![
            checkbox(share.adopt)
                .on_toggle(move |v| Message::SettingsShareAdopt(index, v))
                .size(14)
                .style(theme::checkbox),
            Space::new().width(8),
            text("Adopt local folder into share")
                .size(11.5)
                .color(theme::TEXT_SECONDARY),
        ]
        .align_y(Alignment::Center)
        .spacing(0)
        .into();

        let card = column![
            header,
            Space::new().height(8),
            setting_row(
                "NAME",
                settings_input("Docs", &share.name, move |v| {
                    Message::SettingsShareName(index, v)
                }),
            ),
            Space::new().height(5),
            setting_row(
                "SERVER ADDRESS",
                settings_input("host:7878", &share.server_addr, move |v| {
                    Message::SettingsShareServer(index, v)
                }),
            ),
            Space::new().height(5),
            setting_row("LOCAL FOLDER", local_row),
            Space::new().height(5),
            setting_row(
                "SHARE ID",
                settings_input("optional", &share.share_id, move |v| {
                    Message::SettingsShareId(index, v)
                }),
            ),
            Space::new().height(5),
            setting_row("ADOPT", adopt_control),
        ]
        .spacing(0)
        .width(Length::Fill);

        items.push(
            container(card)
                .width(Length::Fill)
                .padding(10)
                .style(theme::inset_panel)
                .into(),
        );
        items.push(Space::new().height(8).into());
    }

    items.push(settings_small_button(
        "Add share",
        Message::SettingsAddShare,
        theme::btn_ghost,
    ));

    column(items).spacing(0).width(Length::Fill).into()
}

fn settings_patterns_section(s: &SettingsState) -> Element<'static, Message> {
    let mut items: Vec<Element<'static, Message>> = Vec::new();
    items.push(settings_section_head(
        "GLOB EXCLUSIONS",
        Some("Skip paths matching these patterns"),
    ));
    for (index, pattern) in s.config.exclude_patterns.iter().enumerate() {
        let row_el = row![
            settings_input("e.g. node_modules or build/**", pattern, move |v| {
                Message::SettingsPatternInput(index, v)
            }),
            Space::new().width(6),
            settings_small_button(
                "Remove",
                Message::SettingsRemovePattern(index),
                theme::btn_ghost,
            ),
        ]
        .align_y(Alignment::Center)
        .spacing(0)
        .width(Length::Fill);
        items.push(row_el.into());
    }
    items.push(settings_small_button(
        "Add pattern",
        Message::SettingsAddPattern,
        theme::btn_ghost,
    ));
    column(items).spacing(8).width(Length::Fill).into()
}

fn settings_regex_section(s: &SettingsState) -> Element<'static, Message> {
    let mut items: Vec<Element<'static, Message>> = Vec::new();
    items.push(settings_section_head(
        "REGEX EXCLUSIONS",
        Some("Skip paths matching these regular expressions"),
    ));
    for (index, pattern) in s.config.exclude_regex.iter().enumerate() {
        let row_el = row![
            settings_input(r"e.g. \.bak$", pattern, move |v| {
                Message::SettingsRegexInput(index, v)
            }),
            Space::new().width(6),
            settings_small_button(
                "Remove",
                Message::SettingsRemoveRegex(index),
                theme::btn_ghost,
            ),
        ]
        .align_y(Alignment::Center)
        .spacing(0)
        .width(Length::Fill);
        items.push(row_el.into());
    }
    items.push(settings_small_button(
        "Add regex",
        Message::SettingsAddRegex,
        theme::btn_ghost,
    ));
    column(items).spacing(8).width(Length::Fill).into()
}

fn settings_log_section(s: &SettingsState) -> Element<'static, Message> {
    let effective = s.config.log_level.as_deref().unwrap_or("info");
    let levels: Vec<Element<'static, Message>> = ["error", "warn", "info", "debug", "trace"]
        .iter()
        .map(|level| settings_level_button(level, effective == *level))
        .collect();
    column![
        settings_section_head("LOG LEVEL", Some("Applies after restart")),
        row(levels).spacing(6).align_y(Alignment::Center),
        text("Default is info. Use debug or trace only while troubleshooting.")
            .size(11)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(8)
    .width(Length::Fill)
    .into()
}

fn settings_form(s: &SettingsState) -> Element<'static, Message> {
    column![
        settings_server_section(s),
        settings_shares_section(s),
        settings_patterns_section(s),
        settings_regex_section(s),
        settings_log_section(s),
    ]
    .spacing(18)
    .width(Length::Fill)
    .into()
}

fn settings_header() -> Element<'static, Message> {
    column![
        row![
            text("Settings")
                .size(20)
                .font(components::semibold_font())
                .color(theme::TEXT_PRIMARY),
            Space::new().width(10),
            text("BYTEHIVE FILESYNC")
                .size(9.5)
                .font(components::mono_medium_font())
                .color(theme::AMBER),
        ]
        .align_y(Alignment::Center)
        .spacing(0),
        Space::new().height(6),
        row![
            kicker_label("CONFIG FILE"),
            Space::new().width(8),
            text(GuiConfig::config_path().display().to_string())
                .size(11)
                .font(Font::MONOSPACE)
                .color(theme::TEXT_SECONDARY),
        ]
        .align_y(Alignment::Center)
        .spacing(0),
        Space::new().height(8),
        text(
            "Changes are validated before saving. Shares and exclusions apply live; log level applies after restart."
        )
        .size(11.5)
        .color(theme::TEXT_MUTED),
        Space::new().height(10),
        components::rule(theme::BORDER),
    ]
    .spacing(0)
    .into()
}

fn settings_raw_panel(s: &SettingsState) -> Element<'_, Message> {
    let editor = text_editor(&s.raw_editor)
        .on_action(Message::SettingsRawAction)
        .font(Font::MONOSPACE)
        .size(11.5)
        .padding(10)
        .height(Length::Fixed(204.0))
        .style(theme::text_editor);

    let mut raw_col = column![
        settings_section_head(
            "RAW CONFIG",
            Some("Saved exactly as edited — comments are preserved")
        ),
        Space::new().height(8),
        editor,
    ]
    .spacing(0)
    .width(Length::Fill);

    if let Some(err) = &s.raw_error {
        raw_col = raw_col
            .push(Space::new().height(5))
            .push(text(err.clone()).size(11.5).style(theme::red_text));
    }

    container(raw_col)
        .width(Length::Fill)
        .padding(10)
        .style(theme::panel)
        .into()
}

fn settings_footer(s: &SettingsState) -> Element<'static, Message> {
    let status: Element<'static, Message> = match &s.status {
        Some(msg) => text(msg.clone())
            .size(11.5)
            .style(if s.status_is_error {
                theme::red_text
            } else {
                theme::green_text
            })
            .width(Length::Fill)
            .into(),
        None => Space::new().width(Length::Fill).into(),
    };

    row![
        status,
        Space::new().width(12),
        settings_small_button("Close", Message::CloseSettings, theme::btn_ghost),
        Space::new().width(6),
        settings_small_button("Discard", Message::SettingsDiscard, theme::btn_ghost),
        Space::new().width(6),
        button(text("Save").size(11.5).font(components::semibold_font()),)
            .on_press(Message::SettingsSave)
            .style(theme::btn_primary)
            .padding(iced::Padding::from([4, 12])),
    ]
    .align_y(Alignment::Center)
    .spacing(0)
    .into()
}

fn view_settings(s: &SettingsState) -> Element<'_, Message> {
    // Inset the scrollable form content from the overlaid scrollbar on the
    // right (and add a little breathing room at the bottom) so section meta
    // text is never clipped by the scrollbar or window edge.
    let form_content = container(settings_form(s))
        .width(Length::Fill)
        .padding(iced::Padding::ZERO.right(14).bottom(4));
    let form = scrollable(form_content)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::scrollable);

    let content = column![
        settings_header(),
        Space::new().height(12),
        form,
        Space::new().height(10),
        settings_raw_panel(s),
        Space::new().height(10),
        settings_footer(s),
    ]
    .spacing(0)
    .width(Length::Fill)
    .height(Length::Fill);

    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(16)
        .style(|_| container::Style {
            background: Some(Background::Color(theme::BG_PRIMARY)),
            ..Default::default()
        })
        .into()
}

/// File tree (left, 3 parts) + side panel with tabs (right, 2 parts).
fn main_content(d: &DashboardState) -> Element<'_, Message> {
    let tree = components::file_tree::view(&d.file_tree);
    let trash_error = d.trash_error.as_deref();
    let trash_info = d.trash_info.as_deref();
    let side = components::side_panel::view(
        &d.snapshot,
        &d.active_tab,
        &d.trash_dests,
        trash_error,
        trash_info,
    );

    row![
        container(tree)
            .width(Length::FillPortion(3))
            .height(Length::Fill)
            .padding(16),
        container(side)
            .width(Length::FillPortion(2))
            .height(Length::Fill)
            .padding(16),
    ]
    .spacing(0)
    .height(Length::Fill)
    .into()
}

/// Drop cached dest-field edits for trash entries that are no longer listed.
fn prune_trash_dests(d: &mut DashboardState) {
    let live: std::collections::HashSet<&str> =
        d.snapshot.trash.iter().map(|t| t.id.as_str()).collect();
    d.trash_dests.retain(|id, _| live.contains(id.as_str()));
}

/// Resolve the editable dest field into an engine override. Returns `None`
/// when the field is empty or still equals the original path (restore in
/// place); otherwise the trimmed relative path the user typed.
fn dest_input_override(d: &DashboardState, id: &str) -> Option<PathBuf> {
    let typed = d.trash_dests.get(id)?;
    let trimmed = typed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let original = d
        .snapshot
        .trash
        .iter()
        .find(|t| t.id == id)
        .map(|t| t.original_path.as_str())?;
    if trimmed == original {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// Run a restore through the manager and surface the result in the Trash
/// tab. The overwrite guard (`already exists` / 409) never overwrites —
/// it shows a plain message asking the user to pick a different place.
fn do_restore(d: &mut DashboardState, id: &str, dest_override: Option<PathBuf>) {
    let manager = d.manager.clone();
    let share = d.selected_share.clone();
    do_restore_with(d, id, dest_override, |id, dest| {
        if share.is_empty() {
            manager.restore_trash_entry(id, dest)
        } else {
            manager.restore_trash_entry_for(&share, id, dest)
        }
    });
}

fn do_restore_with<F>(d: &mut DashboardState, id: &str, dest_override: Option<PathBuf>, restore: F)
where
    F: FnOnce(&str, Option<&std::path::Path>) -> Result<PathBuf, String>,
{
    let dest_ref = dest_override.as_deref();
    match restore(id, dest_ref) {
        Ok(final_dest) => {
            refresh_selected_snapshot(d);
            prune_trash_dests(d);
            d.trash_error = None;
            d.trash_info = Some(format!("Restored to {}.", final_dest.to_string_lossy()));
        }
        Err(e) => {
            let lower = e.to_lowercase();
            if lower.contains("already exists") || lower.contains("exists") {
                d.trash_error = Some(format!(
                    "That place already has a file or folder ({e}). Nothing was overwritten — pick a different place."
                ));
            } else if lower.contains("not found") || lower.contains("no trash entry") {
                refresh_trash_for_selected(d);
                refresh_selected_snapshot(d);
                prune_trash_dests(d);
                d.trash_error = Some(format!("That item is no longer in the trash ({e})."));
            } else {
                d.trash_error = Some(format!("Could not restore: {e}"));
            }
            d.trash_info = None;
        }
    }
}

/// Turn an absolute dialog pick into a sync-root-relative restore target.
/// Returns `None` when the pick is outside the sync folder.
fn absolute_to_sync_relative(
    picked: &std::path::Path,
    sync_root: &std::path::Path,
) -> Option<PathBuf> {
    match picked.strip_prefix(sync_root) {
        Ok(rel) if !rel.as_os_str().is_empty() => Some(rel.to_path_buf()),
        _ => {
            // A bare file name picked outside the sync folder can still be
            // restored at the top level by name.
            if picked.is_absolute() {
                return None;
            }
            let rel = picked.to_path_buf();
            if rel.as_os_str().is_empty() {
                None
            } else {
                Some(rel)
            }
        }
    }
}

fn toggle_expanded(nodes: &mut Vec<FileNode>, id: usize) {
    for node in nodes.iter_mut() {
        if node.id == id && node.is_dir {
            node.expanded = !node.expanded;
            return;
        }
        toggle_expanded(&mut node.children, id);
    }
}

/// Scans the filesystem at `root` and builds a full tree of [`FileNode`]s.
fn scan_file_tree(root: &std::path::Path) -> Vec<FileNode> {
    let mut next_id: usize = 0;
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| root.to_string_lossy().to_string());

    let children = scan_dir_recursive(root, &mut next_id);
    next_id += 1;
    // Root node starts expanded so the user sees top-level contents.
    vec![FileNode::dir(
        next_id,
        &name,
        &root.to_string_lossy(),
        children,
    )]
}

/// Recursively reads a directory and returns sorted child [`FileNode`]s.
/// Directories are listed before files; both groups are sorted alphabetically.
fn scan_dir_recursive(dir: &std::path::Path, next_id: &mut usize) -> Vec<FileNode> {
    let mut entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return vec![],
    };

    // Directories first, then alphabetical within each group.
    entries.sort_by(|a, b| {
        let a_dir = a.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let b_dir = b.file_type().map(|t| t.is_dir()).unwrap_or(false);
        match (a_dir, b_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.file_name().cmp(&b.file_name()),
        }
    });

    let mut nodes = Vec::new();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        // Skip hidden files/directories.
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let path_str = path.to_string_lossy().to_string();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);

        *next_id += 1;
        let id = *next_id;
        if is_dir {
            let children = scan_dir_recursive(&path, next_id);
            let mut node = FileNode::dir(id, &name, &path_str, children);
            node.expanded = false; // child dirs start collapsed
            nodes.push(node);
        } else {
            nodes.push(FileNode::file(id, &name, &path_str));
        }
    }
    nodes
}

fn setup_card(content: Element<Message>) -> Element<Message> {
    container(content)
        .width(Length::Fill)
        .padding(22)
        .style(theme::panel)
        .into()
}

fn review_row(key: &'static str, value: String) -> Element<'static, Message> {
    row![
        text(key)
            .size(9.5)
            .font(components::semibold_font())
            .color(theme::TEXT_MUTED)
            .width(Length::Fixed(150.0)),
        text(value)
            .size(12)
            .font(Font::MONOSPACE)
            .color(theme::TEXT_PRIMARY),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

fn thin_rule<'a>() -> Element<'a, Message> {
    components::rule(theme::LINE_SOFT)
}

fn divider<'a>() -> Element<'a, Message> {
    container(Space::new().width(Length::Fill).height(0))
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(|_: &Theme| container::Style {
            background: Some(Background::Color(theme::BORDER)),
            ..Default::default()
        })
        .into()
}

fn vspace(pixels: u16) -> Space {
    Space::new().height(Length::Fixed(pixels as f32))
}

fn hspace(pixels: u16) -> Space {
    Space::new().width(Length::Fixed(pixels as f32))
}

fn hspace_fill() -> Space {
    Space::new().width(Length::Fill)
}

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_app.rs"]
mod tests;
