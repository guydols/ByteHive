pub use crate::crypto::VerifyError;
use crate::crypto::{constant_eq as crypto_constant_eq, hash_password as argon2_hash};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const GROUP_ADMIN: &str = "admin";
pub const GROUP_USER: &str = "user";
const PROTECTED_GROUPS: &[&str] = &[GROUP_ADMIN, GROUP_USER];
/// Idle (sliding) session lifetime: 8 hours.
pub const SESSION_IDLE_TTL_MS: u64 = 8 * 3600 * 1000;
/// Absolute session lifetime regardless of activity: 7 days.
pub const SESSION_ABSOLUTE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub username: String,

    pub password_hash: String,
    #[serde(default)]
    pub display_name: String,
    /// Stable opaque user identifier (UUID); assigned for legacy entries.
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKey {
    pub name: String,
    pub key: String,
    #[serde(default)]
    pub as_user: String,
    #[serde(default)]
    pub expires_ms: Option<u64>,
    #[serde(default)]
    pub created_at: u64,
}

impl ApiKey {
    pub fn is_expired(&self) -> bool {
        self.expires_ms.map(|e| now_ms() > e).unwrap_or(false)
    }
    pub fn effective_username(&self) -> String {
        let user = self.as_user.trim();
        if user.is_empty() {
            format!("api-{}", self.name)
        } else {
            user.to_string()
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiKeyInfo {
    pub name: String,
    pub as_user: String,
    pub expires_ms: Option<u64>,
    pub created_at: u64,
    pub expired: bool,
}

impl From<&ApiKey> for ApiKeyInfo {
    fn from(k: &ApiKey) -> Self {
        ApiKeyInfo {
            name: k.name.clone(),
            as_user: k.effective_username(),
            expires_ms: k.expires_ms,
            created_at: k.created_at,
            expired: k.is_expired(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum AuthMethod {
    Session,
    ApiKey { key_name: String },
    DevMode,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthContext {
    pub username: String,
    pub display_name: String,
    pub groups: Vec<String>,
    pub method: AuthMethod,
}

impl AuthContext {
    pub fn is_admin(&self) -> bool {
        self.groups.iter().any(|g| g == GROUP_ADMIN)
    }
    /// Whether this context grants write access (admin or user group).
    ///
    /// # Examples
    ///
    /// ```
    /// use bytehive_core::users::{AuthContext, AuthMethod};
    ///
    /// let viewer = AuthContext {
    ///     username: "alice".into(),
    ///     display_name: "Alice".into(),
    ///     groups: vec!["readonly".into()],
    ///     method: AuthMethod::Session,
    /// };
    /// assert!(!viewer.is_admin());
    /// assert!(!viewer.can_write());
    ///
    /// let admin = AuthContext::dev_admin();
    /// assert!(admin.is_admin());
    /// assert!(admin.can_write());
    /// ```
    pub fn can_write(&self) -> bool {
        self.groups
            .iter()
            .any(|g| g == GROUP_ADMIN || g == GROUP_USER)
    }
    pub fn in_group(&self, name: &str) -> bool {
        self.groups.iter().any(|g| g == name)
    }

    pub fn dev_admin() -> Self {
        AuthContext {
            username: "admin".into(),
            display_name: "Admin (dev)".into(),
            groups: vec![GROUP_ADMIN.into(), GROUP_USER.into()],
            method: AuthMethod::DevMode,
        }
    }
    fn for_api_key(key: &ApiKey, groups: Vec<String>) -> Self {
        AuthContext {
            username: key.effective_username(),
            display_name: format!("API Key: {}", key.name),
            groups,
            method: AuthMethod::ApiKey {
                key_name: key.name.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub token: String,
    pub username: String,
    pub display_name: String,
    /// Sliding idle expiry (8h from last activity, capped by `created_ms`).
    pub expires_ms: u64,
    /// Creation time used for the absolute 7-day session lifetime.
    #[serde(default)]
    pub created_ms: u64,
}

impl Session {
    pub fn absolute_expiry_ms(&self) -> u64 {
        self.created_ms.saturating_add(SESSION_ABSOLUTE_TTL_MS)
    }

    pub fn idle_expired(&self, now: u64) -> bool {
        now >= self.expires_ms
    }

    pub fn hard_expired(&self, now: u64) -> bool {
        now >= self.absolute_expiry_ms()
    }

    pub fn ttl_secs(&self) -> u64 {
        let now = now_ms();
        let expiry = self.expires_ms.min(self.absolute_expiry_ms());
        if expiry > now {
            (expiry - now) / 1000
        } else {
            0
        }
    }

    /// `Max-Age` for the browser session cookie: remaining absolute session
    /// lifetime (up to 7 days). The server still enforces the 8-hour sliding
    /// idle expiry independently, so active session cookies do not vanish
    /// after 8 hours while the server still accepts them.
    pub fn cookie_max_age_secs(&self) -> u64 {
        let now = now_ms();
        self.absolute_expiry_ms()
            .saturating_sub(now)
            .saturating_add(999)
            / 1000
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UserInfo {
    pub username: String,
    pub display_name: String,
    pub groups: Vec<String>,
}

pub struct UserStore {
    users: RwLock<Vec<UserEntry>>,
    groups: RwLock<Vec<Group>>,
    api_keys: RwLock<Vec<ApiKey>>,
    sessions: RwLock<HashMap<String, Session>>,
    mutation_lock: Mutex<()>,
    session_ttl_ms: u64,
    config_path: Option<PathBuf>,
    raw_config: RwLock<String>,
}

#[derive(Clone)]
struct PersistedState {
    users: Vec<UserEntry>,
    groups: Vec<Group>,
    api_keys: Vec<ApiKey>,
    sessions: HashMap<String, Session>,
}

impl UserStore {
    pub fn new(
        mut users: Vec<UserEntry>,
        groups: Vec<Group>,
        api_keys: Vec<ApiKey>,
        config_path: Option<PathBuf>,
        raw_config: String,
    ) -> Arc<Self> {
        let mut ids_changed = false;
        let mut seen_ids: HashSet<String> = HashSet::new();
        for user in &mut users {
            if user.id.trim().is_empty() || !seen_ids.insert(user.id.clone()) {
                let new_id = loop {
                    let candidate = Uuid::new_v4().to_string();
                    if seen_ids.insert(candidate.clone()) {
                        break candidate;
                    }
                };
                user.id = new_id;
                ids_changed = true;
            }
        }
        let migrate_ids = ids_changed && config_path.is_some();
        let mut groups = groups;
        // At most the two built-in groups (admin, user) are appended below.
        groups.reserve(2);
        for (name, desc) in [
            (
                GROUP_ADMIN,
                "Administrators — full access and ops dashboard",
            ),
            (GROUP_USER, "Standard users — read/write access to app APIs"),
        ] {
            if !groups.iter().any(|g| g.name == name) {
                groups.push(Group {
                    name: name.into(),
                    description: desc.into(),
                    members: vec![],
                });
            }
        }
        let store = Arc::new(Self {
            users: RwLock::new(users),
            groups: RwLock::new(groups),
            api_keys: RwLock::new(api_keys),
            sessions: RwLock::new(HashMap::new()),
            mutation_lock: Mutex::new(()),
            session_ttl_ms: SESSION_IDLE_TTL_MS,
            config_path,
            raw_config: RwLock::new(raw_config),
        });
        if migrate_ids {
            if let Err(e) = store.persist() {
                log::error!("persist migrated user ids: {e}");
            }
        }
        store
    }

    /// Create an in-memory user store with no users or persisted config.
    ///
    /// # Examples
    ///
    /// ```
    /// use bytehive_core::users::UserStore;
    ///
    /// let store = UserStore::empty();
    /// assert!(store.needs_setup());
    /// assert!(!store.has_users());
    /// ```
    pub fn empty() -> Arc<Self> {
        Self::new(vec![], vec![], vec![], None, String::new())
    }

    pub fn has_users(&self) -> bool {
        !self.users.read().is_empty()
    }

    pub fn needs_setup(&self) -> bool {
        self.users.read().is_empty()
    }

    pub fn complete_setup(&self, password: &str) -> Result<(), String> {
        if !self.needs_setup() {
            return Err("setup has already been completed".into());
        }
        if password.len() < 8 {
            return Err("password must be at least 8 characters".into());
        }

        // Compute the expensive Argon2 hash (and acquire the global hashing
        // slot) before taking any store locks. Concurrent setup attempts may
        // both hash, but the write-lock re-check below lets only one commit.
        let password_hash = Self::hash_password(password);

        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            // Re-check emptiness under the write lock so concurrent setup
            // requests cannot create two admin accounts: exactly one wins.
            let mut users = self.users.write();
            if !users.is_empty() {
                return Err("setup has already been completed".into());
            }
            let mut groups = self.groups.write();

            users.push(UserEntry {
                username: "admin".into(),
                display_name: "Administrator".into(),
                password_hash,
                id: Uuid::new_v4().to_string(),
            });

            for g in groups.iter_mut() {
                if g.name == GROUP_ADMIN || g.name == GROUP_USER {
                    if !g.members.contains(&"admin".to_string()) {
                        g.members.push("admin".into());
                    }
                }
            }
        }

        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        log::info!("first-run setup complete — admin user created");
        Ok(())
    }

    pub fn hash_password(password: &str) -> String {
        // Every Argon2 hash goes through the process-wide concurrency cap.
        let _slot = crate::ratelimit::password_hash_slot();
        argon2_hash(password)
    }

    pub fn verify_password(stored_hash: &str, password: &str) -> Result<bool, VerifyError> {
        // Every Argon2 verify goes through the process-wide concurrency cap.
        let _slot = crate::ratelimit::password_hash_slot();
        crate::crypto::verify_password(stored_hash, password)
    }

    pub fn login(&self, username: &str, password: &str) -> Option<Session> {
        // Copy the hash and release the users lock before running Argon2 so
        // password verification never holds a store lock.
        let password_hash = {
            let users = self.users.read();
            let user = users.iter().find(|u| u.username == username)?;
            user.password_hash.clone()
        };

        match Self::verify_password(&password_hash, password) {
            Ok(true) => {}
            Ok(false) => {
                log::warn!("login: wrong password for '{username}'");
                return None;
            }
            Err(VerifyError::LegacyHash) => {
                log::error!(
                    "login: user '{username}' has a legacy SHA-256 password hash. \
                     Reset their password via the admin panel or \
                     `bytehive hash-password <new-password>`."
                );
                return None;
            }
            Err(VerifyError::InvalidFormat) => {
                log::error!("login: user '{username}' has an unrecognised password_hash format");
                return None;
            }
        }

        let now = now_ms();
        // Re-check the password hash under the users lock and insert the
        // session before releasing it: a concurrent password rotation must
        // either see the session when it revokes sessions, or invalidate this
        // login (never leave a session for the old password alive).
        let session = {
            let users = self.users.read();
            let user = users.iter().find(|u| u.username == username)?;
            if user.password_hash != password_hash {
                log::warn!("login: password for '{username}' changed during verification");
                return None;
            }
            let display_name = if user.display_name.is_empty() {
                user.username.clone()
            } else {
                user.display_name.clone()
            };
            let session = Session {
                token: Uuid::new_v4().to_string(),
                username: user.username.clone(),
                display_name,
                expires_ms: now.saturating_add(self.session_ttl_ms),
                created_ms: now,
            };
            self.sessions
                .write()
                .insert(session.token.clone(), session.clone());
            session
        };
        Some(session)
    }

    pub fn validate(&self, token: &str) -> Option<Session> {
        let now = now_ms();
        let mut sessions = self.sessions.write();
        let expired = match sessions.get(token) {
            Some(s) => s.idle_expired(now) || s.hard_expired(now),
            None => return None,
        };
        if expired {
            sessions.remove(token);
            return None;
        }
        sessions.get(token).cloned()
    }

    pub fn refresh(&self, token: &str) {
        let now = now_ms();
        let mut sessions = self.sessions.write();
        let expired = match sessions.get(token) {
            Some(s) => s.idle_expired(now) || s.hard_expired(now),
            None => return,
        };
        if expired {
            sessions.remove(token);
            return;
        }
        if let Some(s) = sessions.get_mut(token) {
            let idle_until = now.saturating_add(self.session_ttl_ms);
            s.expires_ms = idle_until.min(s.absolute_expiry_ms());
        }
    }

    pub fn logout(&self, token: &str) {
        self.sessions.write().remove(token);
    }

    pub fn authenticate_credential(&self, credential: &str) -> Option<AuthContext> {
        if let Some(sess) = self.validate(credential) {
            self.refresh(credential);
            let groups = self.groups_for_user(&sess.username);
            return Some(AuthContext {
                username: sess.username,
                display_name: sess.display_name,
                groups,
                method: AuthMethod::Session,
            });
        }
        let key = {
            let keys = self.api_keys.read();
            keys.iter()
                .find(|k| crypto_constant_eq(&k.key, credential) && !k.is_expired())
                .cloned()
        };
        if let Some(key) = key {
            // API keys act as a real user label: their group memberships
            // come from the actual user/group tables, never an implicit
            // admin grant.
            let groups = self.groups_for_user(&key.effective_username());
            return Some(AuthContext::for_api_key(&key, groups));
        }
        None
    }

    pub fn list_users(&self) -> Vec<UserEntry> {
        self.users.read().clone()
    }

    pub fn user_id_for_username(&self, username: &str) -> Option<String> {
        self.users
            .read()
            .iter()
            .find(|u| u.username == username)
            .map(|u| u.id.clone())
    }

    pub fn find_user_by_id(&self, id: &str) -> Option<UserEntry> {
        if id.trim().is_empty() {
            return None;
        }
        self.users
            .read()
            .iter()
            .find(|u| u.id == id)
            .cloned()
    }

    fn snapshot_state(&self) -> PersistedState {
        PersistedState {
            users: self.users.read().clone(),
            groups: self.groups.read().clone(),
            api_keys: self.api_keys.read().clone(),
            sessions: self.sessions.read().clone(),
        }
    }

    fn restore_state(&self, state: PersistedState) {
        *self.users.write() = state.users;
        *self.groups.write() = state.groups;
        *self.api_keys.write() = state.api_keys;
        // Roll back sessions created during the uncommitted mutation window
        // (e.g. a login against a new/changed password that failed to persist).
        *self.sessions.write() = state.sessions;
    }

    pub fn add_user(&self, mut entry: UserEntry) -> Result<(), String> {
        if entry.id.trim().is_empty() {
            entry.id = Uuid::new_v4().to_string();
        }
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut users = self.users.write();
            if users.iter().any(|u| u.username == entry.username) {
                return Err(format!("user '{}' already exists", entry.username));
            }
            if users.iter().any(|u| !u.id.is_empty() && u.id == entry.id) {
                return Err(format!("user id '{}' already exists", entry.id));
            }
            users.push(entry);
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(())
    }

    pub fn remove_user(&self, username: &str) -> Result<(), String> {
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut users = self.users.write();
            let before = users.len();
            users.retain(|u| u.username != username);
            if users.len() == before {
                return Err(format!("user '{username}' not found"));
            }
            let mut keys = self.api_keys.write();
            keys.retain(|k| k.as_user.trim() != username);
            let mut groups = self.groups.write();
            for g in groups.iter_mut() {
                g.members.retain(|m| m != username);
            }
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        self.sessions
            .write()
            .retain(|_, s| s.username != username);
        Ok(())
    }

    pub fn update_user(
        &self,
        username: &str,
        new_display_name: Option<String>,
        new_password: Option<&str>,
    ) -> Result<(), String> {
        // Verify existence first so a missing user does not trigger hashing.
        if !self.users.read().iter().any(|u| u.username == username) {
            return Err(format!("user '{username}' not found"));
        }
        // Hash the new password before taking the mutation/users locks so
        // Argon2 never runs while holding a store lock.
        let new_hash = new_password.map(Self::hash_password);
        let password_changed = new_hash.is_some();

        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut users = self.users.write();
            let user = users
                .iter_mut()
                .find(|u| u.username == username)
                .ok_or_else(|| format!("user '{username}' not found"))?;
            if let Some(name) = new_display_name {
                user.display_name = name;
            }
            if let Some(hash) = new_hash {
                user.password_hash = hash;
            }
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        if password_changed {
            self.sessions
                .write()
                .retain(|_, s| s.username != username);
        }
        Ok(())
    }

    pub fn list_groups(&self) -> Vec<Group> {
        self.groups.read().clone()
    }

    pub fn add_group(&self, group: Group) -> Result<(), String> {
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut groups = self.groups.write();
            if groups.iter().any(|g| g.name == group.name) {
                return Err(format!("group '{}' already exists", group.name));
            }
            groups.push(group);
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(())
    }

    pub fn remove_group(&self, name: &str) -> Result<(), String> {
        if PROTECTED_GROUPS.contains(&name) {
            return Err(format!("group '{name}' is protected and cannot be removed"));
        }
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut groups = self.groups.write();
            let before = groups.len();
            groups.retain(|g| g.name != name);
            if groups.len() == before {
                return Err(format!("group '{name}' not found"));
            }
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(())
    }

    pub fn add_member_to_group(&self, group_name: &str, username: &str) -> Result<(), String> {
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut groups = self.groups.write();
            let group = groups
                .iter_mut()
                .find(|g| g.name == group_name)
                .ok_or_else(|| format!("group '{group_name}' not found"))?;
            if !group.members.contains(&username.to_string()) {
                group.members.push(username.to_string());
            }
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(())
    }

    pub fn remove_member_from_group(&self, group_name: &str, username: &str) -> Result<(), String> {
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut groups = self.groups.write();
            let group = groups
                .iter_mut()
                .find(|g| g.name == group_name)
                .ok_or_else(|| format!("group '{group_name}' not found"))?;
            group.members.retain(|m| m != username);
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(())
    }

    pub fn groups_for_user(&self, username: &str) -> Vec<String> {
        self.groups
            .read()
            .iter()
            .filter(|g| g.members.contains(&username.to_string()))
            .map(|g| g.name.clone())
            .collect()
    }

    pub fn list_api_keys(&self) -> Vec<ApiKeyInfo> {
        self.api_keys.read().iter().map(ApiKeyInfo::from).collect()
    }

    /// Raw config snapshot (current file if configured, else the startup
    /// snapshot). Used by config export to include non-auth sections.
    pub fn raw_config_snapshot(&self) -> String {
        if let Some(path) = &self.config_path {
            if let Ok(raw) = crate::config_store::ConfigStore::new(path).read_raw() {
                return raw;
            }
        }
        self.raw_config.read().clone()
    }

    pub fn create_api_key(
        &self,
        name: impl Into<String>,
        as_user: impl Into<String>,
        expires_ms: Option<u64>,
    ) -> Result<String, String> {
        let name = name.into();
        let as_user = as_user.into();
        let as_user = as_user.trim().to_string();
        if as_user.is_empty() {
            return Err(
                "as_user must be a non-empty user label (empty as_user is not allowed)".into(),
            );
        }
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        let raw = {
            let mut keys = self.api_keys.write();
            if keys.iter().any(|k| k.name == name) {
                return Err(format!("API key '{name}' already exists"));
            }
            let raw = Uuid::new_v4().to_string();
            keys.push(ApiKey {
                name,
                key: raw.clone(),
                as_user,
                expires_ms,
                created_at: now_ms(),
            });
            raw
        };
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(raw)
    }

    pub fn revoke_api_key(&self, name: &str) -> Result<(), String> {
        let _mutation = self.mutation_lock.lock();
        let previous = self.snapshot_state();
        {
            let mut keys = self.api_keys.write();
            let before = keys.len();
            keys.retain(|k| k.name != name);
            if keys.len() == before {
                return Err(format!("API key '{name}' not found"));
            }
        }
        if let Err(e) = self.persist() {
            self.restore_state(previous);
            return Err(e);
        }
        Ok(())
    }

    pub fn gc(&self) {
        let _mutation = self.mutation_lock.lock();
        let now = now_ms();
        self.sessions
            .write()
            .retain(|_, s| !s.idle_expired(now) && !s.hard_expired(now));
        let previous_keys = self.api_keys.read().clone();
        let changed = {
            let mut keys = self.api_keys.write();
            let before = keys.len();
            keys.retain(|k| !k.expires_ms.map(|e| e < now).unwrap_or(false));
            keys.len() != before
        };
        if changed {
            if let Err(e) = self.persist() {
                *self.api_keys.write() = previous_keys;
                log::error!("gc: persist failed: {e}");
            }
        }
    }

    fn persist(&self) -> Result<(), String> {
        let Some(path) = &self.config_path else {
            return Ok(());
        };

        let users = self.users.read().clone();
        let groups = self.groups.read().clone();
        let api_keys = self.api_keys.read().clone();

        let fresh_auth = serialize_auth_sections(&users, &groups, &api_keys);

        // Splice into the file as it is *now*, not the startup snapshot in
        // `raw_config`. Other writers (e.g. filesync's [[filesync_known_clients]]
        // block) update the file independently; basing the write on a stale
        // snapshot would silently revert their changes. Only fall back to the
        // snapshot when the file does not exist yet. ConfigStore holds the
        // process-wide lock and writes atomically (tmp + fsync + rename).
        let snapshot = self.raw_config.read().clone();
        let store = crate::config_store::ConfigStore::new(path);
        let result = store.with_locked_mut_or(&snapshot, |base| {
            let output = splice_auth_sections(base, &fresh_auth);
            Ok((output.clone(), output))
        });

        match result {
            Ok(output) => {
                *self.raw_config.write() = output;
                log::debug!("config persisted to {:?}", path);
                Ok(())
            }
            Err(e) => {
                log::error!("persist: {:?}: {e}", path);
                Err(format!("persist {:?}: {e}", path))
            }
        }
    }
}

/// Shared lock for config-file read-modify-write cycles.
///
/// Kept for compatibility; new code should use
/// [`crate::config_store::ConfigStore`] directly.
pub fn config_file_lock() -> &'static Mutex<()> {
    crate::config_store::config_file_lock()
}

#[derive(serde::Serialize)]
struct UsersSection {
    users: Vec<UserEntry>,
}
#[derive(serde::Serialize)]
struct GroupsSection {
    groups: Vec<Group>,
}
#[derive(serde::Serialize)]
struct ApiKeysSection {
    api_keys: Vec<ApiKey>,
}

fn serialize_auth_sections(users: &[UserEntry], groups: &[Group], keys: &[ApiKey]) -> String {
    let mut out = String::new();

    if !users.is_empty() {
        match toml::to_string_pretty(&UsersSection {
            users: users.to_vec(),
        }) {
            Ok(s) => {
                out.push_str(&s);
                out.push('\n');
            }
            Err(e) => log::error!("persist: serialize users: {e}"),
        }
    }
    if !groups.is_empty() {
        match toml::to_string_pretty(&GroupsSection {
            groups: groups.to_vec(),
        }) {
            Ok(s) => {
                out.push_str(&s);
                out.push('\n');
            }
            Err(e) => log::error!("persist: serialize groups: {e}"),
        }
    }
    if !keys.is_empty() {
        match toml::to_string_pretty(&ApiKeysSection {
            api_keys: keys.to_vec(),
        }) {
            Ok(s) => {
                out.push_str(&s);
                out.push('\n');
            }
            Err(e) => log::error!("persist: serialize api_keys: {e}"),
        }
    }

    out
}

/// Prefix used by [`UserStore`] errors caused by failing to persist state to
/// the config file. HTTP handlers map these to 500 Internal Server Error while
/// validation/not-found/conflict errors keep their 4xx statuses.
pub const PERSIST_ERROR_PREFIX: &str = "persist ";

/// True when a [`UserStore`] error string represents a persistence failure.
pub fn is_persist_error(message: &str) -> bool {
    message.starts_with(PERSIST_ERROR_PREFIX)
}

fn splice_auth_sections(original: &str, fresh_auth: &str) -> String {
    crate::config_store::splice_sections(
        original,
        &["users", "groups", "api_keys"],
        fresh_auth,
    )
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_users.rs"]
mod unit_tests;
