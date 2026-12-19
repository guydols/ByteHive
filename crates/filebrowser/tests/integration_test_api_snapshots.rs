//! Snapshot tests for stable public API JSON payloads.

use bytehive_core::{App, FrameworkConfig};
use bytehive_filebrowser::FileBrowserApp;
use serde_json::json;

#[test]
fn manifest_json_snapshot() {
    let app = FileBrowserApp::new(&FrameworkConfig::default());
    let manifest = app.manifest();

    // AppManifest does not implement Serialize, so map its public fields
    // explicitly into a deterministic JSON payload.
    let payload = json!({
        "name": manifest.name,
        "version": manifest.version,
        "description": manifest.description,
        "http_prefix": manifest.http_prefix,
        "ui_prefix": manifest.ui_prefix,
        "nav_label": manifest.nav_label,
        "nav_icon": manifest.nav_icon,
        "show_in_nav": manifest.show_in_nav,
        "subscriptions": manifest.subscriptions,
        "publishes": manifest.publishes,
    });

    insta::assert_json_snapshot!(payload);
}
