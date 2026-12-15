//! Multi-share + ACL core (Phase 3).
//!
//! `ShareStore` owns the configured `[[shares]]`, `[[grants]]` and `[spaces]`
//! state, evaluates prefix roles (`role_at`) and persists changes through
//! [`ConfigStore::splice_shares_grants`].
//!
//! Visibility / role semantics (§3.2):
//! * `admin` group membership -> `Editor`, uncuttable (even an explicit `none`
//!   grant cannot reduce it);
//! * share owner -> `Editor`;
//! * otherwise the longest matching grant prefix wins;
//! * at that prefix level a direct `user` grant beats `group` grants;
//! * among matching group grants the maximum role wins (`none < viewer < editor`);
//! * no matching grant -> `none`.

use crate::config::{FrameworkConfig, GrantDef, ShareDef, SpacesConfig};
use crate::config_store::ConfigStore;
use crate::error::CoreError;
use crate::safefs::{
    read_marker, write_marker, EntryKind, MarkerState, RelPath, SafeRoot, ShareMarker,
};
use crate::users::AuthContext;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

/// Share identifiers are UUID strings (or legacy configured ids).
pub type ShareId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[serde(rename = "none")]
    None,
    Viewer,
    Editor,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::None => "none",
            Role::Viewer => "viewer",
            Role::Editor => "editor",
        }
    }

    pub fn can_read(self) -> bool {
        self >= Role::Viewer
    }

    pub fn can_write(self) -> bool {
        self == Role::Editor
    }
}

impl Default for Role {
    fn default() -> Self {
        Role::None
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Role::None),
            "viewer" => Ok(Role::Viewer),
            "editor" => Ok(Role::Editor),
            other => Err(format!(
                "invalid role {other:?} (expected none, viewer or editor)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareError {
    NotFound(String),
    Invalid(String),
    Conflict(String),
    Io(String),
    Persist(String),
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShareError::NotFound(m) => write!(f, "not found: {m}"),
            ShareError::Invalid(m) => write!(f, "invalid: {m}"),
            ShareError::Conflict(m) => write!(f, "conflict: {m}"),
            ShareError::Io(m) => write!(f, "io error: {m}"),
            ShareError::Persist(m) => write!(f, "persist error: {m}"),
        }
    }
}

impl std::error::Error for ShareError {}

impl From<CoreError> for ShareError {
    fn from(e: CoreError) -> Self {
        ShareError::Persist(e.to_string())
    }
}

/// Result of a user/group cascade cleanup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CascadeReport {
    pub grants_removed: usize,
    pub shares_reowned: usize,
}

#[derive(Debug, Clone, Default)]
struct ShareState {
    shares: Vec<ShareDef>,
    grants: Vec<GrantDef>,
    spaces: SpacesConfig,
}

pub struct ShareStore {
    state: RwLock<ShareState>,
    config: Option<ConfigStore>,
}

fn is_unsafe_label_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Validate a share name: trim, reject control/bidi chars, max 64 chars,
/// reject `/`, `\`, `..`, a leading `.`, and empty names.
pub fn validate_share_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("share name must not be empty".into());
    }
    if name.chars().any(is_unsafe_label_char) {
        return Err("share name must not contain control characters".into());
    }
    if name.chars().count() > 64 {
        return Err("share name must be at most 64 characters".into());
    }
    if name.contains('/') || name.contains('\\') {
        return Err("share name must not contain '/' or '\\'".into());
    }
    if name.contains("..") {
        return Err("share name must not contain '..'".into());
    }
    if name.starts_with('.') {
        return Err("share name must not start with '.'".into());
    }
    Ok(name.to_string())
}

/// Normalise a grant prefix.
///
/// * `""` (or whitespace only) means the whole share.
/// * Leading `./`-style absolute paths are rejected.
/// * `..`, `.`, `.bh_filesync` components and control characters are rejected.
/// * Trailing `/` and duplicate separators are normalised away.
pub fn normalize_prefix(prefix: &str) -> Result<String, String> {
    let raw = prefix.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.chars().any(|c| is_unsafe_label_char(c) || c == '\0') {
        return Err("prefix must not contain control characters".into());
    }
    if raw.starts_with('/') {
        return Err("prefix must be relative (absolute prefixes are not allowed)".into());
    }
    let mut out: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            // Collapse repeated/trailing separators and skip '.' components.
            continue;
        }
        if part == ".." {
            return Err("prefix must not contain '..'".into());
        }
        if part == ".bh_filesync" {
            return Err("prefix must not reference .bh_filesync".into());
        }
        out.push(part);
    }
    Ok(out.join("/"))
}

fn parse_role(raw: &str) -> Role {
    Role::from_str(raw).unwrap_or(Role::None)
}

fn normalize_principal_type(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn normalize_abs_path(raw: &Path) -> Result<PathBuf, String> {
    let s = raw
        .to_str()
        .ok_or_else(|| "path must be valid UTF-8".to_string())?;
    if s.contains('\0') || raw.to_string_lossy().contains('\0') {
        return Err("path must not contain NUL".into());
    }
    if !raw.is_absolute() {
        return Err("path must be absolute".into());
    }
    let mut out = PathBuf::from("/");
    for part in s.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return Err("path must be normalised (no '.' or '..' components)".into());
        }
        out.push(part);
    }
    Ok(out)
}

fn reject_bh_components(path: &Path) -> Result<(), String> {
    for c in path.components() {
        if let Component::Normal(name) = c {
            if name == ".bh_filesync" {
                return Err("path must not contain .bh_filesync".into());
            }
        }
    }
    Ok(())
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn apply_prefix(prefix: &str, path: Option<&RelPath>) -> Option<usize> {
    // Returns the prefix depth when the prefix matches `path` (None = root).
    let norm = normalize_prefix(prefix).ok()?;
    if norm.is_empty() {
        return Some(0);
    }
    let Some(path) = path else {
        // Non-empty prefixes never match the share root itself.
        return None;
    };
    let rp = RelPath::parse(&norm).ok()?;
    if path.starts_with(&rp) {
        Some(rp.as_path().components().count())
    } else {
        None
    }
}

fn grant_matches_principal(g: &GrantDef, auth: &AuthContext) -> Option<GrantKind> {
    match normalize_principal_type(&g.principal_type).as_str() {
        "user" => {
            if g.principal.trim() == auth.username {
                Some(GrantKind::User)
            } else {
                None
            }
        }
        "group" => {
            if auth.groups.iter().any(|gr| gr == g.principal.trim()) {
                Some(GrantKind::Group)
            } else {
                None
            }
        }
        _ => None,
    }
}

enum GrantKind {
    User,
    Group,
}

fn role_at_inner(
    shares: &[ShareDef],
    grants: &[GrantDef],
    auth: &AuthContext,
    share_id: &str,
    path: Option<&RelPath>,
) -> Role {
    let Some(share) = shares.iter().find(|s| s.id == share_id) else {
        return Role::None;
    };
    if auth.is_admin() || auth.username == share.owner {
        return Role::Editor;
    }

    let mut best_depth: Option<usize> = None;
    let mut user_role: Option<Role> = None;
    let mut group_roles: Vec<Role> = Vec::new();

    for g in grants.iter().filter(|g| g.share_id == share_id) {
        let Some(kind) = grant_matches_principal(g, auth) else {
            continue;
        };
        let Some(depth) = apply_prefix(&g.prefix, path) else {
            continue;
        };
        let role = parse_role(&g.role);
        match best_depth {
            Some(d) if depth < d => continue,
            Some(d) if depth == d => match kind {
                GrantKind::User => user_role = Some(role),
                GrantKind::Group => group_roles.push(role),
            },
            _ => {
                best_depth = Some(depth);
                user_role = None;
                group_roles.clear();
                match kind {
                    GrantKind::User => user_role = Some(role),
                    GrantKind::Group => group_roles.push(role),
                }
            }
        }
    }

    if best_depth.is_none() {
        return Role::None;
    }
    if let Some(r) = user_role {
        return r;
    }
    group_roles.into_iter().max().unwrap_or(Role::None)
}

/// Free-function form of the ACL role evaluation. `ShareStore::role_at`
/// delegates here; exposed for tests and callers that only have defs.
pub fn role_at(
    shares: &[ShareDef],
    grants: &[GrantDef],
    auth: &AuthContext,
    share_id: &str,
    path: &RelPath,
) -> Role {
    role_at_inner(shares, grants, auth, share_id, Some(path))
}

fn role_at_root_inner(
    shares: &[ShareDef],
    grants: &[GrantDef],
    auth: &AuthContext,
    share_id: &str,
) -> Role {
    role_at_inner(shares, grants, auth, share_id, None)
}

impl ShareStore {
    /// Associated form of the [`normalize_prefix`] helper.
    pub fn normalize_prefix(prefix: &str) -> Result<String, String> {
        normalize_prefix(prefix)
    }

    /// Build a store from the framework config text/state. When `config_path`
    /// is `Some`, all mutations persist through
    /// [`ConfigStore::splice_shares_grants`].
    pub fn from_config(cfg: &FrameworkConfig, config_path: Option<PathBuf>) -> Arc<Self> {
        let mut grants = cfg.grants.clone();
        for g in &mut grants {
            if let Ok(p) = normalize_prefix(&g.prefix) {
                g.prefix = p;
            } else {
                log::warn!("shares: ignoring invalid grant prefix {:?}", g.prefix);
            }
            g.principal_type = normalize_principal_type(&g.principal_type);
            g.principal = g.principal.trim().to_string();
            if let Ok(role) = Role::from_str(&g.role) {
                g.role = role.as_str().to_string();
            }
        }
        let state = ShareState {
            shares: cfg.shares.clone(),
            grants,
            spaces: cfg.spaces.clone(),
        };
        let config = config_path.map(ConfigStore::new);
        Arc::new(Self {
            state: RwLock::new(state),
            config,
        })
    }

    pub fn shares(&self) -> Vec<ShareDef> {
        self.state.read().shares.clone()
    }

    pub fn get_share(&self, id: &str) -> Option<ShareDef> {
        self.state.read().shares.iter().find(|s| s.id == id).cloned()
    }

    pub fn share_by_name(&self, name: &str) -> Option<ShareDef> {
        let name = name.trim();
        let guard = self.state.read();
        guard
            .shares
            .iter()
            .find(|s| s.name == name)
            .or_else(|| {
                guard
                    .shares
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(name))
            })
            .cloned()
    }

    pub fn grants_for_share(&self, share_id: &str) -> Vec<GrantDef> {
        self.state
            .read()
            .grants
            .iter()
            .filter(|g| g.share_id == share_id)
            .cloned()
            .collect()
    }

    pub fn spaces(&self) -> SpacesConfig {
        self.state.read().spaces.clone()
    }

    pub fn root_role(&self, auth: &AuthContext, share_id: &str) -> Role {
        let guard = self.state.read();
        role_at_root_inner(&guard.shares, &guard.grants, auth, share_id)
    }

    pub fn role_at(&self, auth: &AuthContext, share_id: &str, path: &RelPath) -> Role {
        let guard = self.state.read();
        role_at_inner(&guard.shares, &guard.grants, auth, share_id, Some(path))
    }

    /// Effective region map for a caller on one share: each matching grant
    /// prefix with its effective role at that exact prefix. Admin/owner get
    /// one root `("", Editor)` region. Sorted longest-prefix first.
    pub fn regions_for(&self, auth: &AuthContext, share_id: &str) -> Vec<(String, Role)> {
        let guard = self.state.read();
        let Some(share) = guard.shares.iter().find(|s| s.id == share_id) else {
            return Vec::new();
        };
        if auth.is_admin() || auth.username == share.owner {
            return vec![(String::new(), Role::Editor)];
        }
        use std::collections::BTreeMap;
        // prefix -> (direct user role, group roles)
        let mut map: BTreeMap<String, (Option<Role>, Vec<Role>)> = BTreeMap::new();
        for g in guard.grants.iter().filter(|g| g.share_id == share_id) {
            let Some(kind) = grant_matches_principal(g, auth) else {
                continue;
            };
            let Ok(prefix) = normalize_prefix(&g.prefix) else {
                continue;
            };
            let role = parse_role(&g.role);
            let entry = map.entry(prefix).or_insert((None, Vec::new()));
            match kind {
                GrantKind::User => entry.0 = Some(role),
                GrantKind::Group => entry.1.push(role),
            }
        }
        let mut out: Vec<(String, Role)> = map
            .into_iter()
            .map(|(prefix, (user_role, group_roles))| {
                let role = user_role
                    .unwrap_or_else(|| group_roles.into_iter().max().unwrap_or(Role::None));
                (prefix, role)
            })
            .collect();
        // Longest prefix first, then lexicographically for determinism.
        out.sort_by(|a, b| {
            let da = if a.0.is_empty() { 0 } else { a.0.split('/').count() };
            let db = if b.0.is_empty() { 0 } else { b.0.split('/').count() };
            db.cmp(&da).then_with(|| a.0.cmp(&b.0))
        });
        out
    }

    /// True when any applicable grant strictly below `path` resolves to a
    /// role lower than Editor. Used for the atomic 409 no-partial rule on
    /// directory mutations.
    pub fn has_descendant_below_editor(
        &self,
        auth: &AuthContext,
        share_id: &str,
        path: &RelPath,
    ) -> bool {
        let guard = self.state.read();
        let Some(share) = guard.shares.iter().find(|s| s.id == share_id) else {
            return false;
        };
        if auth.is_admin() || auth.username == share.owner {
            return false;
        }
        let mut checked: std::collections::HashSet<String> = std::collections::HashSet::new();
        for g in guard.grants.iter().filter(|g| g.share_id == share_id) {
            if grant_matches_principal(g, auth).is_none() {
                continue;
            }
            let Ok(prefix) = normalize_prefix(&g.prefix) else {
                continue;
            };
            if prefix.is_empty() || !checked.insert(prefix.clone()) {
                continue;
            }
            let Ok(prefix_rp) = RelPath::parse(&prefix) else {
                continue;
            };
            // Strict descendant: path is an ancestor of prefix.
            if prefix_rp == *path {
                continue;
            }
            if !prefix_rp.starts_with(path) {
                continue;
            }
            let role = role_at_inner(
                &guard.shares,
                &guard.grants,
                auth,
                share_id,
                Some(&prefix_rp),
            );
            if role < Role::Editor {
                return true;
            }
        }
        false
    }

    fn persist_state(&self, state: &ShareState) -> Result<(), ShareError> {
        if let Some(store) = &self.config {
            store
                .splice_shares_grants(&state.shares, &state.grants, &state.spaces)
                .map_err(|e| ShareError::Persist(e.to_string()))?;
        }
        Ok(())
    }

    fn validate_share_path(
        &self,
        state: &ShareState,
        raw_path: &Path,
        exclude_share_id: Option<&str>,
        allow_create: bool,
    ) -> Result<PathBuf, ShareError> {
        let target = normalize_abs_path(raw_path).map_err(ShareError::Invalid)?;
        reject_bh_components(&target).map_err(ShareError::Invalid)?;

        // Never allow a share root that is (or contains) the config directory.
        if let Some(store) = &self.config {
            let cfg_path = store.path();
            let parent = cfg_path.parent().unwrap_or_else(|| Path::new("."));
            let parent = if parent.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                parent.to_path_buf()
            };
            let dir = if parent.is_absolute() {
                parent
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(parent)
            };
            let dir = normalize_abs_path(&dir).unwrap_or(dir);
            if target == dir || dir.starts_with(&target) {
                return Err(ShareError::Invalid(
                    "share path must not be (or contain) the config directory".into(),
                ));
            }
        }

        // Must live under a configured base_dir, no symlink components, and
        // if it exists it must be a real directory.
        let mut found_base = None;
        for base_raw in &state.spaces.base_dirs {
            let base = normalize_abs_path(Path::new(base_raw))
                .map_err(|e| ShareError::Invalid(format!("invalid base_dir {base_raw:?}: {e}")))?;
            reject_bh_components(&base).map_err(ShareError::Invalid)?;
            if !target.starts_with(&base) {
                continue;
            }
            found_base = Some(base);
            break;
        }
        let base = found_base.ok_or_else(|| {
            ShareError::Invalid("share path must be under a configured [spaces] base_dirs entry".into())
        })?;

        // Base directory itself must be a real, symlink-free directory.
        let base_safe = SafeRoot::open(&base).map_err(|e| {
            ShareError::Invalid(format!("base_dir {:?} is not a valid directory: {e}", base))
        })?;

        let rel = target.strip_prefix(&base).map_err(|_| {
            ShareError::Invalid("share path must be under a configured base_dirs entry".into())
        })?;
        if !rel.as_os_str().is_empty() {
            let rel_rp = RelPath::new(rel).map_err(|e| ShareError::Invalid(e.to_string()))?;
            // Check every existing prefix component for symlinks/non-dirs.
            let mut pending = PathBuf::new();
            let mut missing = false;
            for comp in rel_rp.as_path().components() {
                let Component::Normal(part) = comp else {
                    return Err(ShareError::Invalid("unsafe share path".into()));
                };
                pending.push(part);
                let cur = RelPath::new(&pending).map_err(|e| ShareError::Invalid(e.to_string()))?;
                match base_safe.kind(&cur) {
                    Ok(Some(EntryKind::Symlink)) => {
                        return Err(ShareError::Invalid(
                            "share path must not contain symlinks".into(),
                        ))
                    }
                    Ok(Some(EntryKind::Dir)) => continue,
                    Ok(Some(_)) => {
                        return Err(ShareError::Invalid(
                            "share path must be a directory (found a non-directory component)".into(),
                        ))
                    }
                    Ok(None) => {
                        missing = true;
                        break;
                    }
                    Err(e) => {
                        return Err(ShareError::Invalid(format!(
                            "share path is not safe: {e}"
                        )))
                    }
                }
            }
            if missing {
                if !allow_create {
                    return Err(ShareError::Invalid(
                        "share path does not exist (adopt requires an existing directory with a marker)"
                            .into(),
                    ));
                }
                // All existing prefixes were validated as real dirs above.
                base_safe
                    .create_dir_all(&rel_rp)
                    .map_err(|e| ShareError::Io(format!("cannot create share path: {e}")))?;
            }
        }
        // Re-open the final path strictly: must be a real directory with no
        // symlink components.
        SafeRoot::open(&target).map_err(|e| {
            ShareError::Invalid(format!("share path is not a valid directory: {e}"))
        })?;

        // Non-overlap with existing shares in both directions.
        for existing in &state.shares {
            if exclude_share_id == Some(existing.id.as_str()) {
                continue;
            }
            let ep = normalize_abs_path(Path::new(&existing.path))
                .unwrap_or_else(|_| PathBuf::from(&existing.path));
            if paths_overlap(&target, &ep) {
                return Err(ShareError::Conflict(format!(
                    "share path overlaps existing share '{}'",
                    existing.name
                )));
            }
        }

        Ok(target)
    }

    fn check_name_unique(state: &ShareState, name: &str) -> Result<(), ShareError> {
        let lower = name.to_lowercase();
        if state
            .shares
            .iter()
            .any(|s| s.name.to_lowercase() == lower)
        {
            return Err(ShareError::Conflict(format!(
                "share name '{name}' is already in use"
            )));
        }
        Ok(())
    }

    fn marker_binding_then_bound(path: &Path, id: &str) -> Result<(), ShareError> {
        let binding = ShareMarker {
            share_id: id.to_string(),
            state: MarkerState::Binding,
        };
        write_marker(path, &binding)
            .map_err(|e| ShareError::Io(format!("cannot write share marker: {e}")))?;
        let bound = ShareMarker {
            share_id: id.to_string(),
            state: MarkerState::Bound,
        };
        if let Err(e) = write_marker(path, &bound) {
            let _ = remove_marker_file(path);
            return Err(ShareError::Io(format!(
                "cannot finalize share marker: {e}"
            )));
        }
        Ok(())
    }

    /// Create a new share with a fresh UUID. The data directory is created if
    /// missing (only after path validation, never through symlinks), and the
    /// marker is written `binding` then `bound`.
    pub fn create_share(
        &self,
        name: &str,
        path: &Path,
        owner: &str,
    ) -> Result<ShareDef, ShareError> {
        let name = validate_share_name(name).map_err(ShareError::Invalid)?;
        let owner = owner.trim();
        if owner.is_empty() {
            return Err(ShareError::Invalid("share owner must not be empty".into()));
        }
        let mut guard = self.state.write();
        let mut next = guard.clone();
        Self::check_name_unique(&next, &name)?;
        let target = self.validate_share_path(&next, path, None, true)?;
        let id: ShareId = Uuid::new_v4().to_string();
        Self::marker_binding_then_bound(&target, &id)?;
        let def = ShareDef {
            id: id.clone(),
            name,
            path: target.to_string_lossy().into_owned(),
            owner: owner.to_string(),
        };
        next.shares.push(def.clone());
        if let Err(e) = self.persist_state(&next) {
            let _ = remove_marker_file(&target);
            return Err(e);
        }
        *guard = next;
        Ok(def)
    }

    /// Adopt an existing marker id + path. Refuses a missing/foreign marker,
    /// a path outside base_dirs, or an id belonging to another configured
    /// share. Derives a safe share name from the id (the HTTP layer uses
    /// [`Self::adopt_share_named`] when the admin supplied a name).
    pub fn adopt_share(&self, id: &str, path: &Path) -> Result<ShareDef, ShareError> {
        let safe_id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(40)
            .collect();
        let derived = if safe_id.is_empty() {
            format!("share-{}", &Uuid::new_v4().simple().to_string()[..8])
        } else {
            format!("share-{safe_id}")
        };
        let name = validate_share_name(&derived).unwrap_or_else(|_| "share".into());
        self.adopt_share_named(id, &name, path, "admin")
    }

    /// Like [`Self::adopt_share`] but with an explicit name/owner (used by
    /// `POST /spaces {name,path,adopt_id}`).
    pub fn adopt_share_named(
        &self,
        id: &str,
        name: &str,
        path: &Path,
        owner: &str,
    ) -> Result<ShareDef, ShareError> {
        let id = id.trim();
        if id.is_empty() {
            return Err(ShareError::Invalid("adopt id must not be empty".into()));
        }
        let name = validate_share_name(name).map_err(ShareError::Invalid)?;
        let owner = owner.trim();
        if owner.is_empty() {
            return Err(ShareError::Invalid("share owner must not be empty".into()));
        }
        let mut guard = self.state.write();
        let mut next = guard.clone();

        let existing_same_id = next.shares.iter().find(|s| s.id == id).cloned();
        let exclude = existing_same_id.as_ref().and_then(|s| {
            let ep = normalize_abs_path(Path::new(&s.path)).ok();
            let requested = normalize_abs_path(path).ok();
            if ep.is_some() && ep == requested {
                Some(s.id.as_str())
            } else {
                None
            }
        });
        let target = self.validate_share_path(&next, path, exclude, false)?;

        if let Some(existing) = &existing_same_id {
            let ep = normalize_abs_path(Path::new(&existing.path))
                .unwrap_or_else(|_| PathBuf::from(&existing.path));
            if ep != target {
                return Err(ShareError::Conflict(format!(
                    "share id '{id}' belongs to another configured share"
                )));
            }
        }

        let marker = read_marker(&target)
            .map_err(|e| ShareError::Io(format!("cannot read share marker: {e}")))?;
        let Some(marker) = marker else {
            return Err(ShareError::Invalid(
                "share marker is missing; cannot adopt".into(),
            ));
        };
        if marker.share_id != id {
            return Err(ShareError::Invalid(format!(
                "share marker id '{}' does not match requested id '{id}'",
                marker.share_id
            )));
        }

        // Ensure bound state.
        if marker.state != MarkerState::Bound {
            write_marker(
                &target,
                &ShareMarker {
                    share_id: id.to_string(),
                    state: MarkerState::Bound,
                },
            )
            .map_err(|e| ShareError::Io(format!("cannot write share marker: {e}")))?;
        }

        if let Some(existing) = existing_same_id {
            return Ok(existing);
        }

        Self::check_name_unique(&next, &name)?;
        let def = ShareDef {
            id: id.to_string(),
            name,
            path: target.to_string_lossy().into_owned(),
            owner: owner.to_string(),
        };
        next.shares.push(def.clone());
        if let Err(e) = self.persist_state(&next) {
            return Err(e);
        }
        *guard = next;
        Ok(def)
    }

    /// Delete a share definition: keeps the data directory, removes the
    /// marker (`.bh_filesync/share-id`) and all grants, and persists.
    pub fn delete_share(&self, id: &str) -> Result<ShareDef, ShareError> {
        let removed = {
            let mut guard = self.state.write();
            let mut next = guard.clone();
            let idx = next
                .shares
                .iter()
                .position(|s| s.id == id)
                .ok_or_else(|| ShareError::NotFound(format!("share '{id}'")))?;
            let removed = next.shares.remove(idx);
            next.grants.retain(|g| g.share_id != id);
            self.persist_state(&next)?;
            *guard = next;
            removed
        };
        remove_marker_file(Path::new(&removed.path));
        Ok(removed)
    }

    /// Add a grant. `(share_id, principal_type, principal, prefix)` is unique
    /// after prefix normalisation.
    pub fn add_grant(
        &self,
        share_id: &str,
        principal_type: &str,
        principal: &str,
        role: Role,
        prefix: &str,
    ) -> Result<GrantDef, ShareError> {
        let share_id = share_id.trim();
        let pt = normalize_principal_type(principal_type);
        if pt != "user" && pt != "group" {
            return Err(ShareError::Invalid(
                "principal_type must be 'user' or 'group'".into(),
            ));
        }
        let principal = principal.trim();
        if principal.is_empty() {
            return Err(ShareError::Invalid("principal must not be empty".into()));
        }
        if principal.chars().any(is_unsafe_label_char) {
            return Err(ShareError::Invalid(
                "principal must not contain control characters".into(),
            ));
        }
        let prefix = normalize_prefix(prefix).map_err(ShareError::Invalid)?;

        let mut guard = self.state.write();
        let mut next = guard.clone();
        if !next.shares.iter().any(|s| s.id == share_id) {
            return Err(ShareError::NotFound(format!("share '{share_id}'")));
        }
        let duplicate = next.grants.iter().any(|g| {
            g.share_id == share_id
                && normalize_principal_type(&g.principal_type) == pt
                && g.principal.trim() == principal
                && normalize_prefix(&g.prefix).ok().as_deref() == Some(prefix.as_str())
        });
        if duplicate {
            return Err(ShareError::Conflict(format!(
                "grant for {pt} '{principal}' at prefix '{prefix}' already exists"
            )));
        }
        let def = GrantDef {
            share_id: share_id.to_string(),
            principal_type: pt,
            principal: principal.to_string(),
            role: role.as_str().to_string(),
            prefix,
        };
        next.grants.push(def.clone());
        self.persist_state(&next)?;
        *guard = next;
        Ok(def)
    }

    pub fn remove_grant(
        &self,
        share_id: &str,
        principal_type: &str,
        principal: &str,
        prefix: &str,
    ) -> Result<GrantDef, ShareError> {
        let share_id = share_id.trim();
        let pt = normalize_principal_type(principal_type);
        if pt != "user" && pt != "group" {
            return Err(ShareError::Invalid(
                "principal_type must be 'user' or 'group'".into(),
            ));
        }
        let principal = principal.trim();
        let prefix = normalize_prefix(prefix).map_err(ShareError::Invalid)?;
        let mut guard = self.state.write();
        let mut next = guard.clone();
        if !next.shares.iter().any(|s| s.id == share_id) {
            return Err(ShareError::NotFound(format!("share '{share_id}'")));
        }
        let idx = next.grants.iter().position(|g| {
            g.share_id == share_id
                && normalize_principal_type(&g.principal_type) == pt
                && g.principal.trim() == principal
                && normalize_prefix(&g.prefix).ok().as_deref() == Some(prefix.as_str())
        });
        let Some(idx) = idx else {
            return Err(ShareError::NotFound(format!(
                "grant for {pt} '{principal}' at prefix '{prefix}'"
            )));
        };
        let removed = next.grants.remove(idx);
        self.persist_state(&next)?;
        *guard = next;
        Ok(removed)
    }

    /// Remove a deleted user's direct grants and reassign ownership of their
    /// shares to `admin` (admin is implicitly Editor anyway; reassigning the
    /// stored owner prevents a later same-named account from inheriting it).
    pub fn remove_user_cascade(&self, username: &str) -> Result<CascadeReport, ShareError> {
        let username = username.trim();
        let mut guard = self.state.write();
        let mut next = guard.clone();
        let before = next.grants.len();
        next.grants.retain(|g| {
            !(normalize_principal_type(&g.principal_type) == "user"
                && g.principal.trim() == username)
        });
        let grants_removed = before - next.grants.len();
        let mut shares_reowned = 0;
        for share in &mut next.shares {
            if share.owner == username {
                share.owner = "admin".to_string();
                shares_reowned += 1;
            }
        }
        if grants_removed > 0 || shares_reowned > 0 {
            self.persist_state(&next)?;
            *guard = next;
        }
        Ok(CascadeReport {
            grants_removed,
            shares_reowned,
        })
    }

    /// Remove all grants for a deleted group.
    pub fn remove_group_cascade(&self, group: &str) -> Result<usize, ShareError> {
        let group = group.trim();
        let mut guard = self.state.write();
        let mut next = guard.clone();
        let before = next.grants.len();
        next.grants.retain(|g| {
            !(normalize_principal_type(&g.principal_type) == "group"
                && g.principal.trim() == group)
        });
        let removed = before - next.grants.len();
        if removed > 0 {
            self.persist_state(&next)?;
            *guard = next;
        }
        Ok(removed)
    }
}

fn remove_marker_file(path: &Path) -> bool {
    let rel = match RelPath::parse(".bh_filesync/share-id") {
        Ok(r) => r,
        Err(_) => return false,
    };
    match SafeRoot::open(path) {
        Ok(safe) => match safe.remove_file(&rel) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                log::warn!("shares: cannot remove marker in {:?}: {e}", path);
                false
            }
        },
        Err(e) => {
            log::warn!("shares: cannot open {:?} to remove marker: {e}", path);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::{AuthContext, AuthMethod, GROUP_ADMIN};

    fn auth(username: &str, groups: &[&str]) -> AuthContext {
        AuthContext {
            username: username.into(),
            display_name: username.into(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            method: AuthMethod::DevMode,
        }
    }

    fn store_with(grants: Vec<GrantDef>) -> Arc<ShareStore> {
        let cfg = FrameworkConfig {
            shares: vec![ShareDef {
                id: "s1".into(),
                name: "Docs".into(),
                path: "/tmp/docs".into(),
                owner: "owner".into(),
            }],
            grants,
            ..Default::default()
        };
        ShareStore::from_config(&cfg, None)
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
    fn role_ordering_parse_display() {
        assert!(Role::None < Role::Viewer);
        assert!(Role::Viewer < Role::Editor);
        assert_eq!("Viewer".parse::<Role>().unwrap(), Role::Viewer);
        assert_eq!(Role::Editor.to_string(), "editor");
        assert_eq!(serde_json::to_string(&Role::None).unwrap(), "\"none\"");
    }

    #[test]
    fn role_at_prefix_longest_and_principal_precedence() {
        let s = store_with(vec![
            grant("group", "family", "viewer", ""),
            grant("user", "alice", "editor", "team"),
            grant("group", "family", "editor", "team/sub"),
            grant("user", "alice", "none", "team/secret"),
        ]);
        let alice = auth("alice", &["family"]);
        let bob = auth("bob", &["family"]);
        let p = |x: &str| RelPath::parse(x).unwrap();
        // Longest prefix wins.
        assert_eq!(s.role_at(&alice, "s1", &p("other/x")), Role::Viewer);
        assert_eq!(s.role_at(&alice, "s1", &p("team/x")), Role::Editor);
        // Group grant deeper than user grant wins (longest prefix first).
        assert_eq!(s.role_at(&alice, "s1", &p("team/sub/x")), Role::Editor);
        // Direct user grant beats group at same level (explicit deny).
        assert_eq!(s.role_at(&alice, "s1", &p("team/secret/x")), Role::None);
        // Component boundary: "teammate" is not under "team".
        assert_eq!(s.role_at(&alice, "s1", &p("teammate/x")), Role::Viewer);
        // Bob only has group grants.
        assert_eq!(s.role_at(&bob, "s1", &p("other")), Role::Viewer);
        assert_eq!(s.role_at(&bob, "s1", &p("team/secret/x")), Role::Viewer);
    }

    #[test]
    fn role_at_admin_and_owner_are_uncuttable_editor() {
        let s = store_with(vec![grant("user", "admin", "none", ""), grant("user", "owner", "none", "")]);
        let admin = auth("admin", &[GROUP_ADMIN]);
        let owner = auth("owner", &[]);
        let loner = auth("loner", &[]);
        let p = RelPath::parse("a/b").unwrap();
        assert_eq!(s.role_at(&admin, "s1", &p), Role::Editor);
        assert_eq!(s.role_at(&owner, "s1", &p), Role::Editor);
        assert_eq!(s.role_at(&loner, "s1", &p), Role::None);
        assert_eq!(s.role_at(&loner, "nope", &p), Role::None);
    }

    #[test]
    fn role_at_groups_max_and_none_lowest() {
        let s = store_with(vec![
            grant("group", "g1", "none", "a"),
            grant("group", "g2", "viewer", "a"),
            grant("group", "g3", "editor", "a"),
        ]);
        let u = auth("u", &["g1", "g2"]);
        let p = RelPath::parse("a/x").unwrap();
        assert_eq!(s.role_at(&u, "s1", &p), Role::Viewer);
        let u2 = auth("u", &["g1"]);
        assert_eq!(s.role_at(&u2, "s1", &p), Role::None);
        let u3 = auth("u", &["g1", "g3"]);
        assert_eq!(s.role_at(&u3, "s1", &p), Role::Editor);
    }

    #[test]
    fn regions_for_combines_and_orders() {
        let s = store_with(vec![
            grant("group", "g", "editor", ""),
            grant("user", "u", "viewer", "sub"),
            grant("group", "g", "viewer", "deep/nested"),
        ]);
        let u = auth("u", &["g"]);
        let regions = s.regions_for(&u, "s1");
        assert_eq!(
            regions,
            vec![
                ("deep/nested".to_string(), Role::Viewer),
                ("sub".to_string(), Role::Viewer),
                ("".to_string(), Role::Editor),
            ]
        );
        let admin = auth("admin", &[GROUP_ADMIN]);
        assert_eq!(s.regions_for(&admin, "s1"), vec![(String::new(), Role::Editor)]);
    }

    #[test]
    fn descendant_below_editor_detection() {
        let s = store_with(vec![
            grant("user", "e", "editor", ""),
            grant("user", "v", "viewer", "dir/sub"),
            grant("group", "g", "none", "dir/gdeny"),
            grant("user", "other", "viewer", "dir/ignored"),
        ]);
        let e = auth("e", &["g"]);
        let p = |x: &str| RelPath::parse(x).unwrap();
        assert!(s.has_descendant_below_editor(&e, "s1", &p("dir")));
        assert!(!s.has_descendant_below_editor(&e, "s1", &p("dir/sub")));
        assert!(!s.has_descendant_below_editor(&e, "s1", &p("dir/ignored")));
        assert!(!s.has_descendant_below_editor(&auth("e", &[]), "s1", &p("dir")));
    }

    #[test]
    fn normalize_prefix_rejects_unsafe() {
        assert_eq!(normalize_prefix("").unwrap(), "");
        assert_eq!(normalize_prefix(" team/ ").unwrap(), "team");
        assert_eq!(normalize_prefix("team//sub/").unwrap(), "team/sub");
        assert!(normalize_prefix("/abs").is_err());
        assert!(normalize_prefix("a/../b").is_err());
        assert!(normalize_prefix("..").is_err());
        assert_eq!(normalize_prefix("a/./b").unwrap(), "a/b");
        assert!(normalize_prefix(".bh_filesync").is_err());
        assert!(normalize_prefix("a/.bh_filesync/x").is_err());
        assert!(normalize_prefix("a\nb").is_err());
    }

    #[test]
    fn validate_share_name_rules() {
        assert_eq!(validate_share_name("  Docs  ").unwrap(), "Docs");
        assert!(validate_share_name("").is_err());
        assert!(validate_share_name("a/b").is_err());
        assert!(validate_share_name("a\\b").is_err());
        assert!(validate_share_name(".hidden").is_err());
        assert!(validate_share_name("a..b").is_err());
        assert!(validate_share_name("bad\nname").is_err());
        assert!(validate_share_name(&"x".repeat(65)).is_err());
    }
}
