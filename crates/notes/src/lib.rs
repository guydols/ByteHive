pub mod app;
pub mod config;
pub mod fs_util;
pub mod handlers;

pub use app::{NotesApp, NotesState};
pub use config::{
    normalize_folder, NotesConfig, DEFAULT_MAX_NOTE_BYTES, DEFAULT_NOTES_FOLDER,
};
pub use fs_util::hash_content;
