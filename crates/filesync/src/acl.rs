//! Per-share ACL enforcement helpers for the filesync wire protocol.
//!
//! `AccessView` captures a connection's `(fingerprint -> bound_user)` identity
//! on one share: the resolved `AuthContext`, the share id and the effective
//! region map. Outbound helpers filter/translate messages before they are
//! serialised for a peer; inbound helpers gate mutations on `Editor`.

use crate::protocol::*;
use crate::sync_engine::SyncEngine;
use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::AuthContext;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
pub struct AccessView {
    pub store: Arc<ShareStore>,
    pub auth: AuthContext,
    pub share_id: String,
    /// Effective regions snapshot (`prefix -> role`), longest prefix first.
    pub regions: Vec<(String, Role)>,
}

impl AccessView {
    pub fn new(store: Arc<ShareStore>, auth: AuthContext, share_id: impl Into<String>) -> Self {
        let share_id = share_id.into();
        let regions = store.regions_for(&auth, &share_id);
        Self {
            store,
            auth,
            share_id,
            regions,
        }
    }

    /// Recompute the region snapshot from the live `ShareStore`.
    pub fn refresh(&mut self) -> Vec<(String, Role)> {
        self.regions = self.store.regions_for(&self.auth, &self.share_id);
        self.regions.clone()
    }

    pub fn regions(&self) -> &[(String, Role)] {
        &self.regions
    }

    pub fn root_role(&self) -> Role {
        self.store.root_role(&self.auth, &self.share_id)
    }

    pub fn has_any_read(&self) -> bool {
        self.root_role().can_read() || self.regions.iter().any(|(_, r)| r.can_read())
    }

    pub fn has_any_editor(&self) -> bool {
        self.root_role() == Role::Editor || self.regions.iter().any(|(_, r)| r.can_write())
    }

    /// Role at a relative path (`None`/invalid -> `Role::None`).
    pub fn role_at(&self, path: &Path) -> Role {
        let Ok(rp) = RelPath::new(path) else {
            return Role::None;
        };
        self.store.role_at(&self.auth, &self.share_id, &rp)
    }

    pub fn role_at_rel(&self, rp: &RelPath) -> Role {
        self.store.role_at(&self.auth, &self.share_id, rp)
    }

    /// True when `path` is a strict ancestor of a readable region prefix.
    pub fn is_bare_ancestor(&self, path: &Path) -> bool {
        let Ok(rp) = RelPath::new(path) else {
            return false;
        };
        self.regions.iter().any(|(prefix, role)| {
            if !role.can_read() || prefix.is_empty() {
                return false;
            }
            RelPath::parse(prefix)
                .map(|p| p != rp && p.starts_with(&rp))
                .unwrap_or(false)
        })
    }

    /// Manifest visibility: role >= Viewer, or a bare ancestor directory of
    /// a granted prefix.
    pub fn is_visible(&self, path: &Path, is_dir: bool) -> bool {
        if self.role_at(path).can_read() {
            return true;
        }
        is_dir && self.is_bare_ancestor(path)
    }

    pub fn can_read_path(&self, path: &Path) -> bool {
        self.role_at(path).can_read() || self.is_bare_ancestor(path)
    }

    pub fn can_write_path(&self, path: &Path) -> bool {
        self.role_at(path) == Role::Editor
    }

    /// True when any region strictly below `path` is not readable.
    pub fn has_denied_descendant(&self, path: &Path) -> bool {
        let Ok(rp) = RelPath::new(path) else {
            return true;
        };
        self.regions.iter().any(|(prefix, role)| {
            if role.can_read() || prefix.is_empty() {
                return false;
            }
            RelPath::parse(prefix)
                .map(|p| p != rp && p.starts_with(&rp))
                .unwrap_or(false)
        })
    }

    /// Visible region prefixes strictly below (or equal to) `ancestor`.
    pub fn visible_regions_under(&self, ancestor: &Path) -> Vec<PathBuf> {
        let Ok(arp) = RelPath::new(ancestor) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (prefix, role) in &self.regions {
            if !role.can_read() || prefix.is_empty() {
                continue;
            }
            if let Ok(prp) = RelPath::parse(prefix) {
                if prp.starts_with(&arp) {
                    out.push(PathBuf::from(prefix));
                }
            }
        }
        out
    }

    /// Role check for a directory mutation (no-partial rule): requires Editor
    /// at `path` and no existing/granted descendant below Editor.
    pub fn can_edit_dir(&self, path: &Path) -> bool {
        if !self.can_write_path(path) {
            return false;
        }
        let Ok(rp) = RelPath::new(path) else {
            return false;
        };
        !self
            .store
            .has_descendant_below_editor(&self.auth, &self.share_id, &rp)
    }

    /// Directory mutation check when `is_dir` is already known: non-dirs only
    /// need Editor at the path; dirs also enforce the no-partial rule.
    pub fn can_edit(&self, path: &Path, is_dir: bool) -> bool {
        if is_dir {
            self.can_edit_dir(path)
        } else {
            self.can_write_path(path)
        }
    }
}

/// Best-effort directory probe (manifest first, then disk via SafeRoot).
pub fn path_is_dir(engine: &SyncEngine, path: &Path) -> bool {
    if let Some(meta) = engine.get_manifest().files.get(path) {
        return meta.is_dir;
    }
    let Ok(rp) = RelPath::new(path) else {
        return false;
    };
    let Ok(safe) = SafeRoot::open(engine.root()) else {
        return false;
    };
    matches!(safe.kind(&rp), Ok(Some(EntryKind::Dir)))
}

pub fn filter_manifest_outbound(view: &AccessView, manifest: &Manifest) -> Manifest {
    let mut out = Manifest {
        files: Default::default(),
        node_id: manifest.node_id.clone(),
    };
    for (path, meta) in &manifest.files {
        if view.is_visible(path, meta.is_dir) {
            out.files.insert(path.clone(), meta.clone());
        }
    }
    out
}

pub fn filter_bundle_outbound(view: &AccessView, bundle: &FileBundle) -> Option<FileBundle> {
    let files: Vec<FileData> = bundle
        .files
        .iter()
        .filter(|fd| view.is_visible(&fd.metadata.rel_path, fd.metadata.is_dir))
        .cloned()
        .collect();
    if files.is_empty() {
        None
    } else {
        Some(FileBundle {
            files,
            bundle_id: bundle.bundle_id,
        })
    }
}

pub fn filter_ledger_outbound(
    view: &AccessView,
    entries: Vec<TombstoneDto>,
) -> Vec<TombstoneDto> {
    entries
        .into_iter()
        .filter(|e| view.can_read_path(&e.path))
        .collect()
}

/// Inbound ledger merge only admits `Editor` entries; returns
/// `(kept, dropped_count)`.
pub fn filter_ledger_inbound(
    view: &AccessView,
    entries: Vec<TombstoneDto>,
) -> (Vec<TombstoneDto>, usize) {
    let mut kept = Vec::with_capacity(entries.len());
    let mut dropped = 0usize;
    for e in entries {
        if view.can_write_path(&e.path) {
            kept.push(e);
        } else {
            dropped += 1;
        }
    }
    (kept, dropped)
}

fn push_unique(out: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, p: PathBuf) {
    if seen.insert(p.clone()) {
        out.push(p);
    }
}

fn prune_descendant_dupes(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::with_capacity(paths.len());
    for p in paths {
        let covered = out.iter().any(|anc| p != *anc && p.starts_with(anc));
        if !covered {
            out.retain(|anc| !(anc != &p && anc.starts_with(&p)));
            out.push(p);
        }
    }
    out
}

/// Translate an outbound `Delete` for one peer: visible paths stay, an
/// ancestor of readable regions expands to those prefixes, otherwise drop.
pub fn translate_delete_paths(view: &AccessView, paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in paths {
        if view.role_at(p).can_read() {
            push_unique(&mut out, &mut seen, p.clone());
            continue;
        }
        let under = view.visible_regions_under(p);
        if !under.is_empty() {
            for rp in under {
                push_unique(&mut out, &mut seen, rp);
            }
        }
    }
    prune_descendant_dupes(out)
}

enum RenamePiece {
    Rename(PathBuf, PathBuf),
    Delete(PathBuf),
    Bundle(PathBuf),
}

fn classify_rename_piece(
    view: &AccessView,
    engine: &SyncEngine,
    old: PathBuf,
    new: PathBuf,
) -> Option<RenamePiece> {
    let old_vis = view.role_at(&old).can_read();
    let new_vis = view.role_at(&new).can_read();
    match (old_vis, new_vis) {
        (true, true) => {
            // Partial directories are expanded per visible entry by caller;
            // a non-partial pair forwards as Rename.
            if path_is_dir(engine, &new)
                && (view.has_denied_descendant(&old) || view.has_denied_descendant(&new))
            {
                None
            } else {
                Some(RenamePiece::Rename(old, new))
            }
        }
        (true, false) => Some(RenamePiece::Delete(old)),
        (false, true) => Some(RenamePiece::Bundle(new)),
        (false, false) => None,
    }
}

fn paths_under_manifest(engine: &SyncEngine, root: &Path) -> Vec<PathBuf> {
    let m = engine.get_manifest();
    let mut v: Vec<PathBuf> = m
        .files
        .keys()
        .filter(|k| *k == root || k.starts_with(root))
        .cloned()
        .collect();
    v.sort();
    v
}

fn map_old_to_new(old: &Path, from: &Path, to: &Path) -> Option<PathBuf> {
    if old == from {
        Some(to.to_path_buf())
    } else {
        old.strip_prefix(from).ok().map(|s| to.join(s))
    }
}

fn map_new_to_old(new: &Path, from: &Path, to: &Path) -> Option<PathBuf> {
    if new == to {
        Some(from.to_path_buf())
    } else {
        new.strip_prefix(to).ok().map(|s| from.join(s))
    }
}

fn bundle_messages_for_peer(
    engine: &Arc<SyncEngine>,
    view: &AccessView,
    paths: Vec<PathBuf>,
) -> Vec<Message> {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for bundle in engine.create_bundles(&paths) {
        if let Some(filtered) = filter_bundle_outbound(view, &bundle) {
            out.push(Message::Bundle(filtered));
        }
    }
    out
}

/// Translate an outbound `Rename` for a peer per §3.5:
/// both visible -> Rename; only-from -> Delete; only-to -> Bundle; neither ->
/// drop; partial directory -> per-visible entries.
pub fn translate_rename_for_peer(
    engine: &Arc<SyncEngine>,
    view: &AccessView,
    from: &PathBuf,
    to: &PathBuf,
    action_ms: u64,
) -> Vec<Message> {
    let from_dir = path_is_dir(engine, from);
    let to_dir = path_is_dir(engine, to);
    let partial = (from_dir && view.has_denied_descendant(from))
        || (to_dir && view.has_denied_descendant(to))
        || (from_dir
            && view
                .visible_regions_under(from)
                .len()
                > 0
            && !view.role_at(from).can_read())
        || (to_dir
            && view.visible_regions_under(to).len() > 0
            && !view.role_at(to).can_read());

    if !partial {
        match classify_rename_piece(view, engine, from.clone(), to.clone()) {
            Some(RenamePiece::Rename(a, b)) => {
                return vec![Message::Rename {
                    from: a,
                    to: b,
                    action_ms,
                }]
            }
            Some(RenamePiece::Delete(p)) => {
                let paths = translate_delete_paths(view, &[p]);
                if paths.is_empty() {
                    return Vec::new();
                }
                return vec![Message::Delete {
                    paths,
                    deleted_at_ms: action_ms,
                    deleter: engine.node_id().to_string(),
                }];
            }
            Some(RenamePiece::Bundle(p)) => {
                return bundle_messages_for_peer(engine, view, vec![p]);
            }
            None => return Vec::new(),
        }
    }

    // Partial directory: emit per-visible pieces from manifest entries under
    // `from`/`to` (plus a region-prefix fallback when the manifest is stale).
    let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen_old: HashSet<PathBuf> = HashSet::new();
    let mut seen_new: HashSet<PathBuf> = HashSet::new();

    for new in paths_under_manifest(engine, to) {
        if let Some(old) = map_new_to_old(&new, from, to) {
            seen_old.insert(old.clone());
            seen_new.insert(new.clone());
            pairs.push((old, new));
        }
    }
    for old in paths_under_manifest(engine, from) {
        if seen_old.contains(&old) {
            continue;
        }
        if let Some(new) = map_old_to_new(&old, from, to) {
            if seen_new.insert(new.clone()) {
                pairs.push((old, new));
            }
        }
    }

    if pairs.is_empty() {
        // Fallback via readable region prefixes.
        for old in view.visible_regions_under(from) {
            if let Some(new) = map_old_to_new(&old, from, to) {
                pairs.push((old, new));
            }
        }
        for new in view.visible_regions_under(to) {
            if let Some(old) = map_new_to_old(&new, from, to) {
                if !pairs.iter().any(|(_, n)| n == &new) {
                    pairs.push((old, new));
                }
            }
        }
    }

    let mut renames: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut deletes: Vec<PathBuf> = Vec::new();
    let mut bundles: Vec<PathBuf> = Vec::new();
    let mut seen_renames: HashSet<(PathBuf, PathBuf)> = HashSet::new();
    let mut seen_deletes: HashSet<PathBuf> = HashSet::new();
    let mut seen_bundles: HashSet<PathBuf> = HashSet::new();

    for (old, new) in pairs {
        // Skip directory roots that themselves (on either side) have denied
        // descendants; the per-entry children carry the visible subset.
        if path_is_dir(engine, &new)
            && (view.has_denied_descendant(&new) || view.has_denied_descendant(&old))
        {
            continue;
        }
        match classify_rename_piece(view, engine, old.clone(), new.clone()) {
            Some(RenamePiece::Rename(a, b)) => {
                if seen_renames.insert((a.clone(), b.clone())) {
                    renames.push((a, b));
                }
            }
            Some(RenamePiece::Delete(p)) => {
                if seen_deletes.insert(p.clone()) {
                    deletes.push(p);
                }
            }
            Some(RenamePiece::Bundle(p)) => {
                if seen_bundles.insert(p.clone()) {
                    bundles.push(p);
                }
            }
            None => {}
        }
    }

    let mut out = Vec::new();
    for (a, b) in renames {
        out.push(Message::Rename {
            from: a,
            to: b,
            action_ms,
        });
    }
    if !deletes.is_empty() {
        let paths = prune_descendant_dupes(deletes);
        if !paths.is_empty() {
            out.push(Message::Delete {
                paths,
                deleted_at_ms: action_ms,
                deleter: engine.node_id().to_string(),
            });
        }
    }
    out.extend(bundle_messages_for_peer(engine, view, bundles));
    out
}

/// Filter/translate one outbound message for a particular peer (`vec![]`
/// means the peer must not see this message at all).
pub fn filter_message_for_peer(
    engine: &Arc<SyncEngine>,
    view: &AccessView,
    msg: &Message,
) -> Vec<Message> {
    match msg {
        Message::ManifestExchange(m) => {
            vec![Message::ManifestExchange(filter_manifest_outbound(view, m))]
        }
        Message::Bundle(b) => filter_bundle_outbound(view, b)
            .map(Message::Bundle)
            .into_iter()
            .collect(),
        Message::LargeFileStart { metadata, .. } => {
            if view.is_visible(&metadata.rel_path, metadata.is_dir) {
                vec![msg.clone()]
            } else {
                Vec::new()
            }
        }
        Message::LargeFileChunk { path, .. } | Message::LargeFileEnd { path, .. } => {
            if view.role_at(path).can_read() {
                vec![msg.clone()]
            } else {
                Vec::new()
            }
        }
        Message::Delete {
            paths,
            deleted_at_ms,
            deleter,
        } => {
            let translated = translate_delete_paths(view, paths);
            if translated.is_empty() {
                Vec::new()
            } else {
                vec![Message::Delete {
                    paths: translated,
                    deleted_at_ms: *deleted_at_ms,
                    deleter: deleter.clone(),
                }]
            }
        }
        Message::Rename {
            from,
            to,
            action_ms,
        } => translate_rename_for_peer(engine, view, from, to, *action_ms),
        Message::LedgerExchange { entries } => vec![Message::LedgerExchange {
            entries: filter_ledger_outbound(view, entries.clone()),
        }],
        other => vec![other.clone()],
    }
}

/// Inbound bundle admission: split editor-allowed entries from denied ones.
pub fn filter_bundle_inbound(
    view: &AccessView,
    _engine: &SyncEngine,
    bundle: &FileBundle,
) -> (FileBundle, Vec<PathBuf>) {
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for fd in &bundle.files {
        let p = &fd.metadata.rel_path;
        if view.can_edit(p, fd.metadata.is_dir) {
            allowed.push(fd.clone());
        } else {
            denied.push(p.clone());
        }
    }
    (
        FileBundle {
            files: allowed,
            bundle_id: bundle.bundle_id,
        },
        denied,
    )
}

/// Inbound delete admission: split editor-allowed paths from denied ones.
/// Directory deletes are blocked when any existing descendant is < Editor.
pub fn filter_delete_inbound(
    view: &AccessView,
    engine: &SyncEngine,
    paths: &[PathBuf],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for p in paths {
        let is_dir = path_is_dir(engine, p);
        if view.can_edit(p, is_dir) {
            allowed.push(p.clone());
        } else {
            denied.push(p.clone());
        }
    }
    (allowed, denied)
}

/// Inbound rename admission: both ends need Editor and no partial directory
/// descendants below Editor.
pub fn rename_inbound_allowed(
    view: &AccessView,
    engine: &SyncEngine,
    from: &Path,
    to: &Path,
) -> bool {
    let from_dir = path_is_dir(engine, from);
    let to_dir = path_is_dir(engine, to);
    if !view.can_write_path(from) || !view.can_write_path(to) {
        return false;
    }
    if (from_dir || to_dir)
        && (!view.can_edit_dir(from) || !view.can_edit_dir(to))
    {
        return false;
    }
    // Also reject a directory rename whose grant regions are only partial.
    if (from_dir || to_dir)
        && (view.has_denied_descendant(from) || view.has_denied_descendant(to))
    {
        return false;
    }
    true
}

/// True when a path may be served via `RequestChunks` to this peer.
pub fn can_serve_chunks(view: &AccessView, path: &Path) -> bool {
    view.role_at(path).can_read()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef};
    use bytehive_core::users::{AuthContext, AuthMethod};

    fn auth(user: &str, groups: &[&str]) -> AuthContext {
        AuthContext {
            username: user.into(),
            display_name: user.into(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            method: AuthMethod::DevMode,
        }
    }

    fn store(grants: Vec<GrantDef>) -> Arc<ShareStore> {
        ShareStore::from_config(
            &FrameworkConfig {
                shares: vec![ShareDef {
                    id: "s1".into(),
                    name: "Docs".into(),
                    path: "/tmp/none".into(),
                    owner: "owner".into(),
                }],
                grants,
                ..Default::default()
            },
            None,
        )
    }

    fn grant(pt: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
        GrantDef {
            share_id: "s1".into(),
            principal_type: pt.into(),
            principal: principal.into(),
            role: role.into(),
            prefix: prefix.into(),
        }
    }

    #[test]
    fn visibility_bare_ancestors_and_roles() {
        let s = store(vec![grant("user", "alice", "viewer", "team/docs")]);
        let v = AccessView::new(s, auth("alice", &["user"]), "s1");
        assert!(v.is_visible(Path::new("team/docs/a.txt"), false));
        assert!(v.is_visible(Path::new("team/docs"), true));
        assert!(v.is_visible(Path::new("team"), true));
        assert!(!v.is_visible(Path::new("team"), false));
        assert!(!v.is_visible(Path::new("team/other"), true));
        assert!(v.is_bare_ancestor(Path::new("team")));
        assert!(!v.can_write_path(Path::new("team/docs/a.txt")));
        assert_eq!(v.role_at(Path::new("team/docs/a.txt")), Role::Viewer);
    }

    #[test]
    fn delete_translation_expands_ancestor_to_prefix() {
        let s = store(vec![
            grant("user", "alice", "editor", "team/docs"),
            grant("user", "alice", "viewer", "team/pics"),
        ]);
        let v = AccessView::new(s, auth("alice", &["user"]), "s1");
        let out = translate_delete_paths(&v, &[PathBuf::from("team")]);
        assert_eq!(
            out,
            vec![PathBuf::from("team/docs"), PathBuf::from("team/pics")]
        );
        // Fully unrelated deletes are dropped.
        assert!(translate_delete_paths(&v, &[PathBuf::from("other")]).is_empty());
        // Directly visible path stays as-is.
        assert_eq!(
            translate_delete_paths(&v, &[PathBuf::from("team/docs/a.txt")]),
            vec![PathBuf::from("team/docs/a.txt")]
        );
    }

    #[test]
    fn inbound_ledger_filter_only_editor() {
        let s = store(vec![
            grant("user", "alice", "editor", "edit"),
            grant("user", "alice", "viewer", "read"),
        ]);
        let v = AccessView::new(s, auth("alice", &["user"]), "s1");
        let mk = |p: &str| TombstoneDto {
            path: PathBuf::from(p),
            deleted_at_ms: 1,
            deleter_node: "n".into(),
            prev_hash: None,
            prev_mtime_ms: None,
            alive: false,
        };
        let (kept, dropped) = filter_ledger_inbound(
            &v,
            vec![mk("edit/a"), mk("read/b"), mk("nope/c")],
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, PathBuf::from("edit/a"));
        assert_eq!(dropped, 2);
    }
}
