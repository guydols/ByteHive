use crate::gui::config::GuiConfig;
use crate::gui::manager::SyncManager;
use crate::gui::state::{new_shared_state, FileNode, SharedState, SideTab, SyncSnapshot};
use crate::gui::tray::{TrayEvent, TrayHandle};
use crate::gui::{components, theme};

use iced::{
    widget::{button, column, container, row, text, text_editor, text_input, Space},
    window, Alignment, Background, Element, Font, Length, Size, Subscription, Task, Theme,
};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub fn run(tray: TrayHandle) -> iced::Result {
    let tray_arc = Arc::new(Mutex::new(tray));
    iced::application(
        move || FileSyncGui::init(tray_arc.clone()),
        FileSyncGui::update,
        FileSyncGui::view,
    )
    .title(|_: &FileSyncGui| String::from("ByteHive FileSync"))
    .theme(|_: &FileSyncGui| theme::bytehive_theme())
    .subscription(|s: &FileSyncGui| s.subscription())
    .window(window::Settings {
        size: Size::new(1080.0, 760.0),
        min_size: Some(Size::new(800.0, 600.0)),
        resizable: true,
        decorations: true,
        exit_on_close_request: false,
        icon: load_window_icon(),
        ..Default::default()
    })
    .run()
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
    let snapshot = shared.read().clone();
    manager.start(cfg.clone());
    let file_tree = cfg
        .primary_local()
        .map(|p| scan_file_tree(p))
        .unwrap_or_default();
    DashboardState {
        config: cfg,
        manager,
        state: shared,
        snapshot,
        log_expanded: false,
        file_tree,
        active_tab: SideTab::Stats,
        had_conflicts: false,
        last_tree_refresh: Instant::now(),
        trash_dests: HashMap::new(),
        trash_error: None,
        trash_info: None,
    }
}

fn save_gui_config(cfg: &GuiConfig) -> std::io::Result<()> {
    cfg.save()
}

fn open_path_in_file_manager(path: &std::path::Path) {
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

struct SetupState {
    step: SetupStep,
    folder_input: String,
    server_input: String,
    name_input: String,
    available_shares: Vec<String>,
    share_list_error: Option<String>,
    // Step 3: Configure
    /// Raw TOML text being edited by the user.
    config_editor: text_editor::Content,
    /// Validated config produced when the user clicks Next on the Configure step.
    parsed_config: Option<GuiConfig>,
    error: Option<String>,
}

impl Default for SetupState {
    fn default() -> Self {
        Self {
            step: SetupStep::default(),
            folder_input: String::new(),
            server_input: String::new(),
            name_input: "default".to_string(),
            available_shares: Vec::new(),
            share_list_error: None,
            config_editor: text_editor::Content::new(),
            parsed_config: None,
            error: None,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
enum SetupStep {
    #[default]
    Folder,
    Server,
    /// Step 3: exclusions and any future per-install settings.
    Configure,
    Review,
}

struct DashboardState {
    config: GuiConfig,
    manager: Arc<SyncManager>,
    state: SharedState,
    snapshot: SyncSnapshot,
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
}

struct FileSyncGui {
    screen: Screen,
    tray: Arc<Mutex<TrayHandle>>,
    window_id: Option<window::Id>,
    /// Production defaults to true (exit immediately); tests can disable the
    /// hard exit and inspect `exit_requested` instead.
    exit_immediately: bool,
    exit_requested: bool,
    open_path: fn(&std::path::Path),
    save_config: fn(&GuiConfig) -> std::io::Result<()>,
    build_dashboard: fn(GuiConfig) -> DashboardState,
}

#[derive(Debug, Clone)]
pub enum Message {
    // Setup
    FolderInput(String),
    PickFolder,
    FolderPicked(Option<PathBuf>),
    ServerInput(String),
    ShareNameInput(String),
    FetchServerShares,
    ServerSharesFetched(Result<Vec<crate::protocol::ShareListItem>, String>),
    // Configure step
    ConfigEditorAction(text_editor::Action),
    SetupNext,
    SetupBack,
    SetupConnect,

    // Dashboard
    Tick,
    TogglePause,
    ToggleLogPanel,
    OpenSyncFolder,
    AdoptShare(String),
    RetryShare(String),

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

    // Window management
    CaptureWindowId(window::Id),
    HideWindow(window::Id),
    ShowWindow,
    Quit,
}

impl FileSyncGui {
    fn init(tray: Arc<Mutex<TrayHandle>>) -> (Self, Task<Message>) {
        let screen = match GuiConfig::load() {
            Some(cfg) if cfg.is_complete() => Screen::Dashboard(create_dashboard(cfg)),
            _ => Screen::Setup(SetupState::default()),
        };
        (
            FileSyncGui {
                screen,
                tray,
                window_id: None,
                exit_immediately: true,
                exit_requested: false,
                open_path: open_path_in_file_manager,
                save_config: save_gui_config,
                build_dashboard: create_dashboard,
            },
            Task::none(),
        )
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            // Setup messages
            Message::FolderInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.folder_input = v;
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
                    }
                }
                Task::none()
            }

            Message::ServerInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.server_input = v;
                }
                Task::none()
            }

            Message::ShareNameInput(v) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.name_input = v;
                }
                Task::none()
            }

            Message::FetchServerShares => {
                let addr = match &self.screen {
                    Screen::Setup(s) => s.server_input.trim().to_string(),
                    _ => return Task::none(),
                };
                if addr.is_empty() {
                    if let Screen::Setup(s) = &mut self.screen {
                        s.share_list_error = Some("Enter the server address first.".into());
                    }
                    return Task::none();
                }
                if let Screen::Setup(s) = &mut self.screen {
                    s.share_list_error = None;
                }
                Task::perform(
                    async move { crate::gui::manager::fetch_available_shares(&addr) },
                    Message::ServerSharesFetched,
                )
            }

            Message::ServerSharesFetched(result) => {
                if let Screen::Setup(s) = &mut self.screen {
                    match result {
                        Ok(list) => {
                            s.available_shares =
                                list.into_iter().map(|x| x.name).collect();
                            s.share_list_error = if s.available_shares.is_empty() {
                                Some("No shares visible for this client yet.".into())
                            } else {
                                None
                            };
                        }
                        Err(e) => {
                            s.available_shares.clear();
                            s.share_list_error = Some(e);
                        }
                    }
                }
                Task::none()
            }

            Message::ConfigEditorAction(action) => {
                if let Screen::Setup(s) = &mut self.screen {
                    s.config_editor.perform(action);
                }
                Task::none()
            }

            Message::SetupNext => {
                if let Screen::Setup(s) = &mut self.screen {
                    match s.step {
                        SetupStep::Folder => {
                            if s.folder_input.trim().is_empty() {
                                s.error = Some("Please select a sync folder.".into());
                            } else {
                                s.error = None;
                                s.step = SetupStep::Server;
                            }
                        }
                        SetupStep::Server => {
                            if s.server_input.trim().is_empty() {
                                s.error = Some("Please enter the server address.".into());
                            } else if s.name_input.trim().is_empty() {
                                s.error = Some("Please enter a share name.".into());
                            } else {
                                s.error = None;
                                // Regenerate the TOML template from the latest inputs
                                // every time the user advances to Configure.
                                let toml = config_toml_template(
                                    s.folder_input.trim(),
                                    s.server_input.trim(),
                                    s.name_input.trim(),
                                );
                                s.config_editor = text_editor::Content::with_text(&toml);
                                s.step = SetupStep::Configure;
                            }
                        }
                        SetupStep::Configure => {
                            let raw = s.config_editor.text();
                            match toml::from_str::<GuiConfig>(&raw) {
                                Ok(cfg) if cfg.is_complete() => {
                                    s.parsed_config = Some(cfg);
                                    s.error = None;
                                    s.step = SetupStep::Review;
                                }
                                Ok(_) => {
                                    s.error = Some(
                                        "Config is incomplete — each [[shares]] entry needs name, server_addr and local.".into(),
                                    );
                                }
                                Err(e) => {
                                    s.error = Some(format!("Invalid TOML: {e}"));
                                }
                            }
                        }
                        SetupStep::Review => {}
                    }
                }
                Task::none()
            }

            Message::SetupBack => {
                if let Screen::Setup(s) = &mut self.screen {
                    match s.step {
                        SetupStep::Server => s.step = SetupStep::Folder,
                        SetupStep::Configure => s.step = SetupStep::Server,
                        SetupStep::Review => s.step = SetupStep::Configure,
                        _ => {}
                    }
                    s.error = None;
                }
                Task::none()
            }

            Message::SetupConnect => {
                let cfg = match &self.screen {
                    Screen::Setup(s) => match s.parsed_config.clone() {
                        Some(c) => c,
                        None => return Task::none(),
                    },
                    _ => return Task::none(),
                };
                if let Err(e) = (self.save_config)(&cfg) {
                    if let Screen::Setup(s) = &mut self.screen {
                        s.error = Some(format!("Failed to save config: {e}"));
                    }
                    return Task::none();
                }
                let dashboard = (self.build_dashboard)(cfg);
                self.screen = Screen::Dashboard(dashboard);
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
                    d.manager.refresh_trash();
                    d.manager.refresh_share_statuses();
                    d.state
                        .write()
                        .end_sync_activity_if_quiet(std::time::Duration::from_millis(1500));
                    d.snapshot = d.state.read().clone();
                    prune_trash_dests(d);
                    let now_has_conflicts = !d.snapshot.conflicts.is_empty();
                    if now_has_conflicts && !d.had_conflicts {
                        d.active_tab = SideTab::Conflicts;
                    }
                    d.had_conflicts = now_has_conflicts;
                    // Periodically refresh the file tree from disk.
                    if d.last_tree_refresh.elapsed() >= std::time::Duration::from_secs(5) {
                        if let Some(local) = d.config.primary_local() {
                            d.file_tree = refresh_file_tree(&d.file_tree, local);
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
                    if let Some(local) = d.config.primary_local() {
                        (self.open_path)(local);
                    }
                }
                Task::none()
            }

            Message::AdoptShare(name) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.manager.adopt_share(&name);
                    d.snapshot = d.state.read().clone();
                }
                Task::none()
            }

            Message::RetryShare(name) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.manager.retry_share(&name);
                    d.snapshot = d.state.read().clone();
                }
                Task::none()
            }

            // Conflict messages
            Message::OpenConflictFolder(id) => {
                if let Screen::Dashboard(d) = &self.screen {
                    if let Some(conflict) = d.snapshot.conflicts.iter().find(|c| c.id == id) {
                        (self.open_path)(std::path::Path::new(&conflict.folder_path));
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
                    d.snapshot = d.state.read().clone();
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
                    d.snapshot = d.state.read().clone();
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
                    d.snapshot = d.state.read().clone();
                }
                Task::none()
            }

            // Trash messages
            Message::RefreshTrash => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    d.manager.refresh_trash();
                    d.manager.refresh_share_statuses();
                    d.snapshot = d.state.read().clone();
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
                    move |picked| Message::RestoreDestPicked { id: id.clone(), dest: picked },
                )
            }

            Message::RestoreDestPicked { id, dest } => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    let picked = match dest {
                        Some(p) => p,
                        None => return Task::none(),
                    };
                    let Some(local) = d.config.primary_local().cloned() else {
                        return Task::none();
                    };
                    match absolute_to_sync_relative(&picked, &local) {
                        Some(rel) => {
                            // Remember the choice in the editable field too.
                            d.trash_dests
                                .insert(id.clone(), rel.to_string_lossy().into_owned());
                            do_restore(d, &id, Some(rel));
                        }
                        None => {
                            d.trash_error = Some(
                                "Please pick a place inside the sync folder.".to_string(),
                            );
                            d.trash_info = None;
                        }
                    }
                }
                Task::none()
            }

            Message::PurgeTrash(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    match d.manager.purge_trash_entry(&id) {
                        Ok(()) => {
                            d.snapshot = d.state.read().clone();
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
                    let count = d.manager.empty_trash();
                    d.snapshot = d.state.read().clone();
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
                    let count = d.manager.purge_expired_trash();
                    d.snapshot = d.state.read().clone();
                    prune_trash_dests(d);
                    d.trash_error = None;
                    if count == 0 {
                        d.trash_info =
                            Some("No expired items to remove.".to_string());
                    } else {
                        d.trash_info = Some(format!(
                            "Removed {count} expired item(s). Related sync history was cleared."
                        ));
                    }
                }
                Task::none()
            }

            // Window management
            // File tree messages
            Message::ToggleNodeExpanded(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    toggle_expanded(&mut d.file_tree, id);
                }
                Task::none()
            }

            Message::ToggleNodeIncluded(id) => {
                if let Screen::Dashboard(d) = &mut self.screen {
                    toggle_included(&mut d.file_tree, id);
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

            Message::CaptureWindowId(id) => {
                if self.window_id.is_none() {
                    self.window_id = Some(id);
                }
                Task::none()
            }

            Message::HideWindow(id) => {
                self.window_id = Some(id);
                window::set_mode(id, window::Mode::Hidden)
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

    fn do_show_window(&self) -> Task<Message> {
        if let Some(id) = self.window_id {
            Task::batch(vec![
                window::set_mode(id, window::Mode::Windowed),
                window::gain_focus(id),
            ])
        } else {
            Task::none()
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let tick = iced::time::every(std::time::Duration::from_secs(1)).map(|_| Message::Tick);

        let window_events = iced::event::listen_with(|event, _status, id| match event {
            iced::Event::Window(window::Event::CloseRequested) => Some(Message::HideWindow(id)),
            iced::Event::Window(_) => Some(Message::CaptureWindowId(id)),
            _ => None,
        });

        Subscription::batch(vec![tick, window_events])
    }

    fn view(&self) -> Element<'_, Message> {
        match &self.screen {
            Screen::Setup(s) => view_setup(s),
            Screen::Dashboard(d) => view_dashboard(d),
        }
    }
}

fn view_setup(s: &SetupState) -> Element<'_, Message> {
    let step_num = match s.step {
        SetupStep::Folder => 1u8,
        SetupStep::Server => 2,
        SetupStep::Configure => 3,
        SetupStep::Review => 4,
    };

    let header = column![
        text("ByteHive FileSync")
            .size(28)
            .style(|_: &Theme| iced::widget::text::Style {
                color: Some(theme::TEXT_PRIMARY),
            }),
        vspace(4),
        text(format!("Setup  \u{2014}  Step {step_num} of 4"))
            .size(14)
            .style(theme::secondary),
        vspace(16),
        step_dots(step_num),
    ]
    .spacing(0);

    let body: Element<Message> = match s.step {
        SetupStep::Folder => view_setup_folder(s),
        SetupStep::Server => view_setup_server(s),
        SetupStep::Configure => view_setup_configure(s),
        SetupStep::Review => view_setup_review(s),
    };

    let content = column![header, vspace(24), body].spacing(0).padding(40);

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
                theme::TEXT_MUTED
            };
            container(Space::new().width(0).height(0))
                .width(Length::Fixed(10.0))
                .height(Length::Fixed(10.0))
                .style(move |_: &Theme| container::Style {
                    background: Some(colour.into()),
                    border: iced::Border {
                        radius: 5.0.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .into()
        })
        .collect();
    row(dots).spacing(8).into()
}

fn view_setup_folder(s: &SetupState) -> Element<'_, Message> {
    let input_row = row![
        text_input("/home/user/syncfolder", &s.folder_input)
            .on_input(Message::FolderInput)
            .padding(10)
            .size(14)
            .width(Length::Fill),
        hspace(8),
        button("Browse")
            .on_press(Message::PickFolder)
            .padding([10, 18])
            .style(theme::btn_ghost),
    ]
    .align_y(Alignment::Center);

    let mut inner = column![
        text("Sync Folder")
            .size(18)
            .style(|_: &Theme| iced::widget::text::Style {
                color: Some(theme::TEXT_PRIMARY),
            }),
        vspace(8),
        text("Choose the local folder to synchronise with the server.")
            .size(13)
            .style(theme::secondary),
        vspace(20),
        text("Folder path").size(13).style(theme::secondary),
        vspace(6),
        input_row,
    ]
    .spacing(0);

    if let Some(e) = &s.error {
        inner = inner
            .push(vspace(10))
            .push(text(e.as_str()).size(13).style(theme::red_text));
    }
    inner = inner.push(vspace(24)).push(row![
        hspace_fill(),
        button("Next \u{2192}")
            .on_press(Message::SetupNext)
            .padding([10, 24])
            .style(theme::btn_primary),
    ]);
    setup_card(inner.into())
}

fn view_setup_server(s: &SetupState) -> Element<'_, Message> {
    let inner = column![
        text("Server Connection")
            .size(18)
            .style(|_: &Theme| iced::widget::text::Style {
                color: Some(theme::TEXT_PRIMARY),
            }),
        vspace(8),
        text("Enter the server address and the share name to sync.")
            .size(13)
            .style(theme::secondary),
        vspace(20),
        text("Server address  (host:port)")
            .size(13)
            .style(theme::secondary),
        vspace(6),
        text_input("192.168.1.10:7878", &s.server_input)
            .on_input(Message::ServerInput)
            .on_submit(Message::SetupNext)
            .padding(10)
            .size(14),
        vspace(14),
        text("Share name").size(13).style(theme::secondary),
        vspace(6),
        text_input("default", &s.name_input)
            .on_input(Message::ShareNameInput)
            .on_submit(Message::SetupNext)
            .padding(10)
            .size(14),
        vspace(10),
        row![
            button("List shares")
                .on_press(Message::FetchServerShares)
                .padding([8, 14])
                .style(theme::btn_ghost),
            hspace(8),
            text(
                s.available_shares
                    .iter()
                    .map(|n| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
            .size(12)
            .style(theme::secondary),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(0);
    let mut inner = inner;
    for name in s.available_shares.clone() {
        inner = inner.push(vspace(4)).push(
            button(text(format!("Use {name}")))
                .on_press(Message::ShareNameInput(name))
                .padding([4, 10])
                .style(theme::btn_ghost),
        );
    }
    if let Some(err) = &s.share_list_error {
        inner = inner
            .push(vspace(8))
            .push(text(err.as_str()).size(12).style(theme::red_text));
    }

    if let Some(e) = &s.error {
        inner = inner
            .push(vspace(10))
            .push(text(e.as_str()).size(13).style(theme::red_text));
    }
    inner = inner.push(vspace(24)).push(row![
        button("\u{2190} Back")
            .on_press(Message::SetupBack)
            .padding([10, 18])
            .style(theme::btn_ghost),
        hspace_fill(),
        button("Next \u{2192}")
            .on_press(Message::SetupNext)
            .padding([10, 24])
            .style(theme::btn_primary),
    ]);
    setup_card(inner.into())
}

fn view_setup_configure(s: &SetupState) -> Element<'_, Message> {
    let editor = text_editor(&s.config_editor)
        .on_action(Message::ConfigEditorAction)
        .font(Font::MONOSPACE)
        .size(13)
        .padding(12)
        .height(Length::Fill);

    let mut content = column![
        text("Configure Settings")
            .size(18)
            .style(|_: &Theme| iced::widget::text::Style {
                color: Some(theme::TEXT_PRIMARY),
            }),
        vspace(6),
        text(
            "Edit the full configuration that will be saved to disk. \
             The TOML is pre-filled from your earlier inputs — \
             adjust exclusions, log level, or any other field before continuing."
        )
        .size(13)
        .style(theme::secondary),
        vspace(16),
        editor,
    ]
    .spacing(0)
    .height(Length::Fill);

    if let Some(e) = &s.error {
        content = content
            .push(vspace(8))
            .push(text(e.as_str()).size(13).style(theme::red_text));
    }
    content = content.push(vspace(16)).push(row![
        button("\u{2190} Back")
            .on_press(Message::SetupBack)
            .padding([10, 18])
            .style(theme::btn_ghost),
        hspace_fill(),
        button("Next \u{2192}")
            .on_press(Message::SetupNext)
            .padding([10, 24])
            .style(theme::btn_primary),
    ]);

    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(20)
        .style(theme::panel)
        .into()
}

fn view_setup_review(s: &SetupState) -> Element<'_, Message> {
    // Read the validated config produced by the Configure step.
    let cfg = match &s.parsed_config {
        Some(c) => c,
        None => return text("No configuration available.").into(),
    };

    let excl_glob = if cfg.exclude_patterns.is_empty() {
        "None".to_string()
    } else {
        cfg.exclude_patterns.join(", ")
    };
    let excl_regex = if cfg.exclude_regex.is_empty() {
        "None".to_string()
    } else {
        cfg.exclude_regex.join(", ")
    };
    let log_level = cfg
        .log_level
        .as_deref()
        .unwrap_or("info (default)")
        .to_string();

    let mut inner = column![
        text("Review & Connect")
            .size(18)
            .style(|_: &Theme| iced::widget::text::Style {
                color: Some(theme::TEXT_PRIMARY),
            }),
        vspace(8),
        text("Confirm your settings before connecting.")
            .size(13)
            .style(theme::secondary),
        vspace(20),
        review_row(
            "Shares",
            cfg.shares
                .iter()
                .map(|s| format!("{} → {} ({})", s.name, s.server_addr, s.local.display()))
                .collect::<Vec<_>>()
                .join("; "),
        ),
        vspace(10),
        review_row("Glob exclusions", excl_glob),
        vspace(10),
        review_row("Regex exclusions", excl_regex),
        vspace(10),
        review_row("Log level", log_level),
        vspace(16),
        thin_rule(),
    ]
    .spacing(0);

    if let Some(e) = &s.error {
        inner = inner
            .push(vspace(10))
            .push(text(e.as_str()).size(13).style(theme::red_text));
    }
    inner = inner.push(vspace(24)).push(row![
        button("\u{2190} Back")
            .on_press(Message::SetupBack)
            .padding([10, 18])
            .style(theme::btn_ghost),
        hspace_fill(),
        button("Connect")
            .on_press(Message::SetupConnect)
            .padding([10, 28])
            .style(theme::btn_primary),
    ]);
    setup_card(inner.into())
}

fn view_dashboard(d: &DashboardState) -> Element<'_, Message> {
    let snap = &d.snapshot;
    let is_paused = d.manager.is_paused();

    let header = components::header::view(&snap.status);
    let status_panel = components::status_panel::view(snap, is_paused);
    let share_bar = share_status_bar(&snap.shares);
    let main_area = main_content(d);
    let log_panel = components::log_panel::view(&snap.log, d.log_expanded);

    let root = column![
        header,
        divider(),
        status_panel,
        divider(),
        share_bar,
        divider(),
        main_area,
        log_panel,
    ]
    .spacing(0);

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

fn share_status_bar(items: &[crate::gui::state::ShareStatusItem]) -> Element<'_, Message> {
    let mut row_items: Vec<Element<'_, Message>> = Vec::new();
    for item in items {
        let mut col = column![
            text(format!("{} — {}", item.name, item.status_label))
                .size(13)
                .style(theme::secondary),
        ]
        .spacing(2);
        if item.local_only > 0 {
            col = col.push(
                text(format!("{} local-only file(s)", item.local_only))
                    .size(11)
                    .style(theme::muted),
            );
        }
        let mut buttons: Vec<Element<'_, Message>> = Vec::new();
        if item.can_adopt {
            buttons.push(
                button("Adopt")
                    .on_press(Message::AdoptShare(item.name.clone()))
                    .padding([4, 10])
                    .style(theme::btn_primary)
                    .into(),
            );
        }
        if item.can_retry {
            buttons.push(
                button("Retry")
                    .on_press(Message::RetryShare(item.name.clone()))
                    .padding([4, 10])
                    .style(theme::btn_ghost)
                    .into(),
            );
        }
        if !buttons.is_empty() {
            col = col.push(row(buttons).spacing(6));
        }
        row_items.push(container(col).padding([6, 12]).into());
    }
    if row_items.is_empty() {
        return Space::new().height(Length::Fixed(0.0)).into();
    }
    container(row(row_items).spacing(12))
        .width(Length::Fill)
        .padding([6, 16])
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
    do_restore_with(d, id, dest_override, |id, dest| {
        manager.restore_trash_entry(id, dest)
    });
}

fn do_restore_with<F>(
    d: &mut DashboardState,
    id: &str,
    dest_override: Option<PathBuf>,
    restore: F,
) where
    F: FnOnce(&str, Option<&std::path::Path>) -> Result<PathBuf, String>,
{
    let dest_ref = dest_override.as_deref();
    match restore(id, dest_ref) {
        Ok(final_dest) => {
            d.snapshot = d.state.read().clone();
            prune_trash_dests(d);
            d.trash_error = None;
            d.trash_info = Some(format!(
                "Restored to {}.",
                final_dest.to_string_lossy()
            ));
        }
        Err(e) => {
            let lower = e.to_lowercase();
            if lower.contains("already exists") || lower.contains("exists") {
                d.trash_error = Some(format!(
                    "That place already has a file or folder ({e}). Nothing was overwritten — pick a different place."
                ));
            } else if lower.contains("not found") || lower.contains("no trash entry") {
                d.manager.refresh_trash();
                d.snapshot = d.state.read().clone();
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
fn absolute_to_sync_relative(picked: &std::path::Path, sync_root: &std::path::Path) -> Option<PathBuf> {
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

fn toggle_included(nodes: &mut Vec<FileNode>, id: usize) {
    for node in nodes.iter_mut() {
        if node.id == id {
            node.included = !node.included;
            if node.is_dir {
                set_all_included(&mut node.children, node.included);
            }
            return;
        }
        toggle_included(&mut node.children, id);
    }
}

fn set_all_included(nodes: &mut Vec<FileNode>, included: bool) {
    for node in nodes.iter_mut() {
        node.included = included;
        set_all_included(&mut node.children, included);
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

/// Collects per-node user state (expanded, included) keyed by path.
fn collect_tree_state(nodes: &[FileNode], map: &mut HashMap<String, (bool, bool)>) {
    for node in nodes {
        map.insert(node.path.clone(), (node.expanded, node.included));
        collect_tree_state(&node.children, map);
    }
}

/// Applies previously collected user state onto a freshly scanned tree.
fn apply_tree_state(nodes: &mut [FileNode], map: &HashMap<String, (bool, bool)>) {
    for node in nodes {
        if let Some(&(expanded, included)) = map.get(&node.path) {
            node.expanded = expanded;
            node.included = included;
        }
        apply_tree_state(&mut node.children, map);
    }
}

/// Re-scans the filesystem and merges user state from the old tree.
fn refresh_file_tree(old_tree: &[FileNode], root: &std::path::Path) -> Vec<FileNode> {
    let mut state_map = HashMap::new();
    collect_tree_state(old_tree, &mut state_map);
    let mut new_tree = scan_file_tree(root);
    apply_tree_state(&mut new_tree, &state_map);
    new_tree
}

/// Escapes a bare string value for embedding inside a TOML double-quoted string.
fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Generates the pre-filled, commented TOML template shown in the Configure step.
fn config_toml_template(folder: &str, server: &str, name: &str) -> String {
    format!(
        r#"# ByteHive FileSync — client configuration
# Edit any value below, then click Next to validate and continue.

[[shares]]
name        = "{name}"
server_addr = "{server}"
local       = "{folder}"
share_id    = ""
adopt       = false

# ── Exclusions ──────────────────────────────────────────────────────────────
# Glob patterns — files and folders matching these will be skipped during sync.
# Each pattern is matched against the relative path inside the sync root.
# Segments: *  matches anything within one path segment.
#           ** matches across directory boundaries.
# Examples: "*.tmp", "node_modules", "build/**", ".git", "**/.DS_Store"
exclude_patterns = []

# Raw regular expressions for more precise exclusion rules.
# Matched against the forward-slash-separated relative path.
# Examples: "\\.pyc$", "^\\.DS_Store$", "^__pycache__"
exclude_regex = []

# ── Advanced ───────────────────────────────────────────────────────────────
# Minimum log verbosity.  One of: "error", "warn", "info", "debug", "trace"
# log_level = "info"
"#,
        server = toml_escape(server),
        folder = toml_escape(folder),
        name = toml_escape(name),
    )
}

fn setup_card(content: Element<Message>) -> Element<Message> {
    container(content)
        .width(Length::Fill)
        .padding(20)
        .style(theme::panel)
        .into()
}

fn review_row(key: &'static str, value: String) -> Element<'static, Message> {
    row![
        text(key)
            .size(13)
            .width(Length::Fixed(110.0))
            .style(theme::muted),
        text(value)
            .size(13)
            .style(|_: &Theme| iced::widget::text::Style {
                color: Some(theme::TEXT_PRIMARY),
            }),
    ]
    .align_y(Alignment::Center)
    .into()
}

fn thin_rule<'a>() -> Element<'a, Message> {
    container(Space::new().width(Length::Fill).height(0))
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(|_: &Theme| container::Style {
            background: Some(Background::Color(theme::BORDER)),
            ..Default::default()
        })
        .into()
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
