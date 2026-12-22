pub mod app;
pub mod config;
pub mod fs_util;
pub mod handlers;
pub mod local;

pub use app::{NotesApp, NotesState};
pub use config::{
    normalize_folder, NotesConfig, DEFAULT_MAX_NOTE_BYTES, DEFAULT_NOTES_FOLDER,
};
pub use fs_util::hash_content;
pub use local::{LOCAL_NOTES_FILE, LOCAL_SHARE_ID};
