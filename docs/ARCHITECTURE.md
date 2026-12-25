# ByteHive Architecture

> **Architecture reference for the ByteHive personal cloud framework.**
> This document describes the modules, protocols, data flows, and extension
> points of the current codebase.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Workspace Layout](#2-workspace-layout)
3. [High-Level Component Diagram](#3-high-level-component-diagram)
4. [Core Modules](#4-core-modules)
   - [app.rs — The Plugin Contract](#41-apprs--the-plugin-contract)
   - [bus.rs — Message Bus](#42-busrs--message-bus)
   - [registry.rs — App Lifecycle & Catalog](#43-registryrs--app-lifecycle--catalog)
   - [http.rs — HTTP Server & Authentication](#44-httprs--http-server--authentication)
   - [config.rs — Configuration Model](#45-configrs--configuration-model)
   - [config_store.rs — Single Config Writer](#46-config_storers--single-config-writer)
   - [users.rs — Users, Groups, Sessions & API Keys](#47-usersrs--users-groups-sessions--api-keys)
   - [ratelimit.rs — Brute-Force Protection & Hash Slots](#48-ratelimitrs--brute-force-protection--hash-slots)
   - [shares.rs — Shares, Spaces & ACL Grants](#49-sharesrs--shares-spaces--acl-grants)
   - [settings.rs — Per-User Settings](#410-settingsrs--per-user-settings)
   - [audit.rs — Audit Events](#411-auditrs--audit-events)
   - [logging.rs — Log Persistence & Rotation](#412-loggingrs--log-persistence--rotation)
   - [log_query.rs — Log Query API](#413-log_queryrs--log-query-api)
   - [trash.rs — Per-Share Trash](#414-trashrs--per-share-trash)
   - [html.rs — Embedded Assets](#415-htmlrs--embedded-assets)
   - [error.rs — CoreError](#416-errorrs--coreerror)
5. [Bundled Apps](#5-bundled-apps)
6. [The Main Binary](#6-the-main-binary)
7. [Data Flow: Startup Sequence](#7-data-flow-startup-sequence)
8. [Data Flow: HTTP Request](#8-data-flow-http-request)
9. [Data Flow: Sync Protocol & Client Approval](#9-data-flow-sync-protocol--client-approval)
10. [Data Flow: Message Bus & Audit](#10-data-flow-message-bus--audit)
11. [Logging & Log Query API](#11-logging--log-query-api)
12. [Complete HTTP Route Map](#12-complete-http-route-map)
13. [Access Model](#13-access-model)
14. [Adding a New App](#14-adding-a-new-app)

---

## 1. Overview

ByteHive is a self-hosted, single-binary personal cloud framework. It provides
a plugin architecture (the **App** trait) with a built-in message bus, HTTP
API server, authentication, audit logging, and three bundled applications:

| App | Crate | Purpose |
|-----|-------|---------|
| **FileSyncApp** | `crates/filesync` | Bidirectional file synchronisation over mutual TLS 1.3 (plus standalone `filesync-gui`) |
| **FileBrowserApp** | `crates/filebrowser` | Multi-share web file manager, local access grants, public links, per-share trash |
| **NotesApp** | `crates/notes` | Markdown notes stored in a share folder or local `notes.json` |

All web assets are embedded into the binary via `include_str!`/`include_bytes!`.
The production web UI is a single-page application in
`crates/core/assets/app.html` with `app-core.js`, `app-ops.js`, `app-files.js`
and `app-notes.js`. It is served at `/` and `/admin` (the latter requires the
admin group); `/setup` serves the standalone `setup.html` first-run password
page, and `/apps/notes` serves `notes.html`. File Browser has no standalone
HTML UI: `/apps/filebrowser` redirects to `/#files`.

---

## 2. Workspace Layout

```text
bytehive/
|-- crates/
|   |-- core/                  # Framework: App trait, bus, registry, HTTP, ratelimit, shares, logging
|   |   |-- assets/            # app.html, app-*.js, setup.html, notes.html, shared.css, share pages, icons
|   |   |-- src/               # app, audit, bus, config, config_store, crypto, error,
|   |   |                      # html, http, log_query, logging, ratelimit, registry,
|   |   |                      # safefs, settings, shares, trash, users
|   |   +-- tests/
|   |-- filesync/              # Bidirectional sync, mTLS, known clients, standalone GUI
|   |   |-- src/               # protocol, server, client, sync_engine, manifest, ledger,
|   |   |                      # action_journal, tripwire, acl, policy, quarantine, watcher, gui/
|   |   +-- tests/
|   |-- filebrowser/           # Multi-share web file manager, public links, trash
|   |   |-- src/               # app, config, crypto, file_type, fs_util, handlers, http_util, response, share
|   |   +-- tests/
|   |-- notes/                 # Markdown notes app (share-backed or local JSON)
|   |   |-- src/
|   |   +-- tests/
|-- bin/
|   +-- bytehive/              # Main binary — wires everything together
|       +-- src/main.rs
|-- config.toml                # Example framework + app config
|-- client_config.toml         # Example framework FileSync client config
+-- docs/
    |-- ARCHITECTURE.md        # This file
    +-- USAGE.md               # Setup and usage guide
```

---

## 3. High-Level Component Diagram

```mermaid
graph TB
    subgraph "bin/bytehive — main.rs"
        MAIN["main()"]
    end

    subgraph "crates/core"
        HTTP["http.rs<br/>Axum ApiServer"]
        REG["registry.rs<br/>AppRegistry + catalog"]
        BUS["bus.rs<br/>MessageBus"]
        USR["users.rs<br/>UserStore + sessions + API keys"]
        RATE["ratelimit.rs<br/>login limiter + hash slots"]
        SHARES["shares.rs<br/>ShareStore + ACL"]
        CFG["config.rs<br/>FrameworkConfig"]
        CSTORE["config_store.rs<br/>locked atomic writer"]
        LOG["logging.rs<br/>server.log + bus.jsonl"]
        LQ["log_query.rs<br/>events/server queries"]
        AUDIT["audit.rs<br/>bus + audit log line"]
        SET["settings.rs<br/>per-user settings"]
        HTML["html.rs<br/>embedded assets"]
    end

    subgraph "crates/filesync"
        FS["FileSyncApp"]
        SRV["Server (per-share engines)"]
        CLI["Client (per-share bindings)"]
        GUI["filesync-gui<br/>standalone GUI"]
    end

    subgraph "crates/filebrowser"
        FB["FileBrowserApp"]
        LINKS["PUBLIC LINKS<br/>filebrowser_links.json"]
    end

    subgraph "crates/notes"
        NOTES["NotesApp"]
    end

    MAIN -->|loads| CFG
    MAIN -->|init| LOG
    MAIN -->|creates| BUS
    MAIN -->|creates| USR
    MAIN -->|creates| SHARES
    MAIN -->|creates| REG
    MAIN -->|defines catalog + registers| FS
    MAIN -->|registers| FB
    MAIN -->|registers| NOTES
    MAIN -->|binds + starts| HTTP

    REG -->|wires lifecycle + subscriptions| BUS
    REG -->|routes HTTP| HTTP
    HTTP -->|auth via| USR
    HTTP -->|throttling via| RATE
    HTTP -->|SSE from| BUS
    HTTP -->|log queries| LQ
    LOG -->|rotates/logs| LQ
    HTTP -->|audit| AUDIT
    CSTORE -->|persists| CFG
    USR -->|persist| CSTORE
    SHARES -->|persist| CSTORE
    REG -->|persist app/framework config| CSTORE
    FS -->|persist known clients| CSTORE
    FB -->|persist public links| LINKS
    FS -->|publish events| BUS
    FB -->|publish events| BUS
    NOTES -->|publish events| BUS
    BUS -->|JSONL logging| LOG

    BROWSER["Browser / API Client"] -->|HTTP + SSE| HTTP
    SYNCCLIENT["Sync Client / filesync-gui"] -->|mutual TLS 1.3| SRV
    GUI -->|login + spaces-defs + client-requests| HTTP
    GUI -->|mutual TLS 1.3| SRV
```

---

## 4. Core Modules

### 4.1 `app.rs` — The Plugin Contract

The `App` trait is the central abstraction. It is object-safe
(`Send + Sync + 'static`) so apps are stored as `Arc<dyn App>`.

```rust
pub trait App: Send + Sync + 'static {
    fn manifest(&self) -> AppManifest;
    fn start(&self, ctx: AppContext) -> Result<(), CoreError>;
    fn stop(&self);

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        None
    }
    fn on_message(&self, msg: &Arc<BusMessage>) {}
}
```

#### `AppManifest`

| Field | Type | Purpose |
|-------|------|---------|
| `name` | `&'static str` | Unique app identifier |
| `version` | `&'static str` | Semantic version |
| `description` | `&'static str` | Human-readable summary |
| `http_prefix` | `Option<&'static str>` | API route prefix (e.g. `/api/filesync`) |
| `ui_prefix` | `Option<&'static str>` | UI route prefix (e.g. `/apps/notes`) |
| `nav_label` | `&'static str` | Navigation label |
| `nav_icon` | `&'static str` | Navigation icon |
| `show_in_nav` | `bool` | Whether `/api/auth/me/apps` advertises it |
| `subscriptions` | `&'static [&'static str]` | Bus topic patterns the app subscribes to |
| `publishes` | `&'static [&'static str]` | Bus topics the app publishes (documentation) |

#### `AppContext`

Cloneable context injected into `start()`:

| Field | Type | Purpose |
|-------|------|---------|
| `bus` | `Arc<MessageBus>` | Shared message bus |
| `config` | `AppConfig` | App config from `[apps.<name>]` |
| `shutdown` | `Receiver<()>` (crossbeam) | Shutdown signal (also used for SIGTERM-like stops) |
| `auth_service` | `Arc<UserStore>` | Credential validation and group lookup |
| `config_path` | `PathBuf` | Path to `config.toml` |
| `shares` | `Arc<ShareStore>` | Shared multi-share definitions and ACL grants |

Methods: `config_dir()`, `publish(app_name, topic, payload)`,
`authenticate(credential) -> Option<AuthContext>`.

---

### 4.2 `bus.rs` — Message Bus

The message bus is ByteHive's inter-app communication backbone. Apps never call
each other directly; they publish JSON events to named topics and subscribe to
topic patterns.

- `BUS_QUEUE_DEPTH = 256` — default bounded channel capacity per subscriber.
- `BusMessage` fields: `id` (atomic counter starting at 1), `source`,
  `topic`, `payload` (`serde_json::Value`), `timestamp_ms`.
- `BusReceiver` wraps a crossbeam `Receiver<Arc<BusMessage>>` with an
  `Arc`/`Weak` liveness token and a per-subscriber `dropped` counter.

| Method | Behaviour |
|--------|-----------|
| `new()` | Empty bus |
| `subscribe(pattern, queue)` | Subscribe with explicit queue depth |
| `sub(pattern)` | Subscribe with `BUS_QUEUE_DEPTH` |
| `publish(source, topic, payload)` | Create `BusMessage`, fan out to matching subscribers via non-blocking `try_send`; drops are counted per subscriber and logged at WARN; disconnected subscribers are pruned automatically |
| `patterns()` | List active subscription patterns |
| `gc()` | Remove dead subscribers whose `Weak` token no longer upgrades |

Topic matching:

| Pattern | Matches |
|---------|---------|
| `"*"` | Every topic |
| `"filesync.transfer"` | Exact match only |
| `"filesync.*"` | `"filesync.<anything>"` **and** `"filesync"` itself |

Every published message is also consumed by the bus logger (queue depth
65,536), persisted to `logs/bus/bus.jsonl` with credential-like values redacted.
`/api/core/events` bridges a `"*"` subscription to SSE; SSE bridge threads exit
when the client disconnects, drop their receiver, and call `bus.gc()`.

---

### 4.3 `registry.rs` — App Lifecycle & Catalog

`AppRegistry` owns the app catalog, running app slots, and app lifecycle.

- `AppFactory = Arc<dyn Fn(&FrameworkConfig) -> Arc<dyn App> + Send + Sync>`
- `CatalogEntry { manifest, factory }` — built-in app definitions registered
  with `define_app(factory)`. The manifest is derived from an instance built
  with the startup config; the factory runs with the current framework config
  when the app is started.
- `AppStatus`: `running`, `stopped`, `failed`, `not_configured` (lowercase
  JSON).

`AppInfo` (admin API): `name`, `version`, `description`, `http_prefix`,
`ui_prefix`, `nav_label`, `nav_icon`, `show_in_nav`, `subscriptions`,
`publishes`, `status`, `status_detail`, `config_toml`, `config_json`,
`uptime_secs`.

Internal `Slot`: `app`, `manifest`, `stop_tx`, `config`, `status`,
`status_detail`, `started_at`. `AppRegistry` fields: `slots`, `catalog`,
`bus`, startup `config`, `user_store`, `config_path`, `shares`.

| Method | Behaviour |
|--------|-----------|
| `register(app)` | Validate unique name, read current config section, wire subscription threads, create `AppContext` (with `shares`), call `app.start()`, store slot. A start failure still stores a `failed` slot with detail. |
| `start_app(name)` | Start a stopped/failed slot, or instantiate+register a catalog app if `[apps.<name>]` is configured |
| `stop_app(name)` | Signal shutdown, call `app.stop()`, mark stopped; no-op for stopped or unstarted catalog apps |
| `restart_app(name)` | Stop, wait 300 ms, start; catalog app with no slot is just started |
| `update_config(name, toml)` | Parse TOML, persist under `[apps.<name>]` via `ConfigStore`, update live slot config (restart required to apply) |
| `clear_app_config(name)` | Remove `[apps.<name>]` sections; stop and remove an existing slot |
| `available_app_infos()` | Merge running/registered slots with unconfigured catalog entries for `/api/core/status` & `/api/core/apps` |
| `available_app_info(name)` | Single slot or catalog info (`/api/core/apps/:name`) |
| `all_app_infos()` | Slot-only snapshot used by `/api/auth/me/apps` |
| `get(name)` / `manifests()` | Raw app lookup / manifests |
| `route_http(req)` | Iterate running slots; if path matches `http_prefix` or `ui_prefix` via `path_matches()`, delegate to `handle_http()`; fallback 404 |
| `stop_all()` | Stop apps in **reverse** registration order |
| `framework_section()` / `update_framework_config()` | Read/save `[framework]` via `ConfigStore` |
| `current_framework_config()` | Reload current config from disk, falling back to startup config |

Subscription wiring: for each manifest pattern, subscribe on the bus and spawn
a named thread `"{name}-sub-{pattern}"` running a crossbeam `select!` between
messages (`app.on_message`) and the app's shutdown signal.

`path_matches(prefix, path)` is true when the path starts with the prefix and
the remainder is empty, begins with `/`, or begins with `?`.

Framework/app config mutations (`update_config`, `clear_app_config`,
`update_framework_config`) persist through `ConfigStore`'s process-wide lock,
so concurrent saves cannot clobber each other.

---

### 4.4 `http.rs` — HTTP Server & Authentication

Built on **Axum**. `ApiServer` holds the bind address, `AppRegistry` (shared),
`MessageBus`, `UserStore`, `ShareStore`, `SettingsStore`, and login/per-IP
`AttemptLimiter`s. `ApiState` is the router state.

- Spawns a thread named `"http-api"` with a Tokio multi-thread runtime;
  default **8 worker threads**, overridable via `BYTEHIVE_HTTP_WORKERS` (must
  be ≥2).
- `dispatch_to_registry` offloads synchronous `registry.route_http()` calls
  via `tokio::task::spawn_blocking` so blocking filesystem/ZIP work cannot
  starve async workers.
- Same-origin only: **no CORS layer** is installed.
- Request body limit: **512 MiB**. Body read errors return **413** for the
  size limit and **400** for malformed/disconnected bodies without invoking
  handlers.
- Cookie: `cc_session` (HttpOnly, SameSite=Lax; `Secure` added when
  `X-Forwarded-Proto: https` or `Forwarded: proto=https`; `Max-Age` is the
  remaining absolute session lifetime, up to 7 days, while server-side idle
  expiry stays 8 hours).
- Client IP attribution: the TCP peer (`ConnectInfo`) is authoritative.
  Forwarding headers are trusted only when the peer is loopback or listed in
  the comma-separated `BYTEHIVE_TRUSTED_PROXIES` env var (invalid entries
  ignored). For trusted peers, `X-Forwarded-For` is parsed right-to-left
  skipping trusted-proxy entries and invalid values (first valid non-proxy IP
  wins), with `X-Real-IP` fallback; untrusted peers' headers are ignored.
  `client_ip_middleware` overwrites any client-supplied internal
  `x-bytehive-client-ip` header with the resolved value (used for login and
  public-link throttling).
- Dispatch logs redact public share link tokens in `/api/filebrowser/s/<token>`
  paths (only an 8-character prefix is logged).
- `start`, `start_with_listener`, and graceful-shutdown variants are exposed;
  production binds a `TcpListener` synchronously and fails closed on bind
  errors.

#### `HttpRequest` / `HttpResponse`

`HttpRequest { method, path, query, headers: HashMap<String,String>, body,
auth: Option<AuthContext> }` with `json<T>()`. `HttpResponse { status,
content_type, headers, body }` with helpers `ok_json`, `ok_html`, `ok_text`,
`not_found`, `unauthorized`, `forbidden`, `bad_request`, `conflict` (409),
`internal_error`, and `with_header`.

#### Middleware

**`auth_middleware`** (used for `/api/auth` authenticated routes, `/api/*`
proxy, `/apps/*` proxy):

1. If `users.needs_setup()` (no users), redirect `302` to `/setup`.
2. Resolve auth context: `cc_session` cookie session first, then
   `Authorization: Bearer <token>` via `UserStore::authenticate_credential`
   (session or API key). Query-string credentials (`?token=`) are **not**
   accepted, and there is no static admin token.
3. Refresh session expiry on valid session-authenticated requests (idle TTL
   capped by the absolute TTL).
4. Inject `x-bytehive-user` and `x-bytehive-role` (`admin` / `user` /
   `readonly`) headers and attach `AuthContext` to request extensions.
5. If unauthenticated: `/apps/*` gets a `302` to `/?redirect=<path>`;
   everything else gets `401`.

**`admin_middleware`** (used for `/api/core/*` and `/admin`):

1. Same setup check (`302 /setup`).
2. Requires an authenticated context with `is_admin()` (member of the
   `admin` group). Authenticated non-admins get `403` on `/api/core/*`; `/admin`
   redirects to `/?redirect=/admin`. Unauthenticated `/admin` also redirects to
   the login SPA; unauthenticated `/api/core/*` gets `401`.

#### Public handlers and assets

- `GET /` → `PORTAL_HTML` (`app.html`); redirects to `/setup` when setup is
  needed.
- `GET /admin` → `ADMIN_DASHBOARD_HTML` (the same `app.html` SPA); admin role
  required.
- `GET /setup` → `SETUP_HTML` (`setup.html`); redirects to `/` once setup is
  complete. `setup.html` posts to `/api/auth/setup` and then redirects to `/`,
  where admins see the onboarding wizard.
- Embedded route assets: `/bytehive-icon.svg`, `/bytehive-logo-full.svg`,
  `/bytehive_icon_32x32.png`, `/bytehive_icon_64x64.png`,
  `/bytehive-app-core.js`, `/bytehive-app-ops.js`, `/bytehive-app-files.js`,
  `/bytehive-app-notes.js`.
- `share_handler` maps `/s/:token` to the registry path
  `/api/filebrowser/s/:token` without authentication (public share links).
- The former `/web/*` static route and `web_root` setting have been removed.

#### SSE (`/api/core/events`)

Subscribes to `"*"` on the bus, bridges crossbeam → Tokio MPSC on a
`"sse-bridge"` thread, and streams each event as JSON data:
`{"id","source","topic","payload","ts"}` (`ts` in epoch ms). Keep-alive is
enabled. The bridge exits on client disconnect, drops its receiver, and calls
`bus.gc()`; `MessageBus::publish` also prunes disconnected subscribers
automatically.

#### Auth endpoints

- `POST /api/auth/login` `{username,password}` → username validation (non-empty,
  ≤128 bytes, no control chars) before limiter/hashing; throttled with a
  **per-IP aggregate 50 attempts / 15 min checked first** and **5 failed
  attempts / 15 min per client IP + username** (atomic pre-verify counting:
  blocked calls are not counted; 429 + `Retry-After`; success clears only the
  per-account counter). Creates an 8 h idle / 7-day absolute session
  (`cookie_max_age_secs` = remaining absolute lifetime), sets `cc_session`,
  emits `auth.login`; failures emit `auth.login_failed` (401). Argon2
  verification runs off the async workers under the process-wide hash-slot
  cap (2 concurrent) and without holding user locks.
- `POST /api/auth/setup` `{password}` (public, only when no users; concurrent
  requests are serialized under the mutation lock with an emptiness re-check
  so exactly one admin can be created; hashing offloaded and slot-capped) →
  creates `admin` user in `admin`+`user` groups, auto-logs-in, emits
  `auth.setup_completed`.
- `GET /api/auth/me` → current user `{ok,user:{username,display_name,groups}}`;
  `/api/auth/logout` POST clears cookie/session and emits `auth.logout`.
- `GET /api/auth/me/apps` → registered apps with `show_in_nav && ui_prefix`,
  returning name/version/description/nav fields/status (no config or secrets).
- `GET /api/auth/me/settings` / `PATCH /api/auth/me/settings` → per-user
  settings via `SettingsStore`; successful patch emits
  `core.settings.updated` with changed keys.
- User/group/API-key mutation persistence failures return **HTTP 500** (other
  validation/conflict/not-found errors keep 4xx); mutations restore the full
  in-memory snapshot including sessions, and failed mutations never leave a
  session from uncommitted credentials.

#### Log query handlers

`GET /api/core/logs/events` and `/api/core/logs/server` resolve the logs root
from `registry.current_framework_config().logging`, run `log_query` in
`spawn_blocking`, and return JSON pages (see §11).

---

### 4.5 `config.rs` — Configuration Model

`FrameworkConfig` sections:

| Section | Fields / types |
|---------|----------------|
| `[framework]` | `FrameworkSection { http_addr, log_level }` |
| `[[users]]` | `UserEntry { username, password_hash, display_name }` |
| `[[groups]]` | `Group { name, description, members }` |
| `[[api_keys]]` | `ApiKey { name, key, as_user, expires_ms?, created_at }` |
| `[apps.<name>]` | Arbitrary per-app TOML passed as `AppConfig` |
| `[logging]` | `LoggingConfig` (all fields have defaults) |
| `[spaces]` | `SpacesConfig { base_dirs: Vec<String> }` (deserialization alias `shares_settings`) |
| `[[shares]]` | `ShareDef { id, name, path, owner }` |
| `[[grants]]` | `GrantDef { share_id, principal_type, principal, role, prefix }` |

- `GrantDef`: `principal_type` is `user` or `group`; `principal` is a
  username/group name; `role` is `viewer`/`editor`; `prefix` is normalized
  (trimmed, repeated `/` collapsed, `""` = whole share; rejects `..`,
  absolute prefixes and `.bh_filesync`).
- `LoggingConfig` defaults: `dir = None` (`<binary dir>/logs`),
  `max_file_mb = 10`, `max_files = 5`, `retention_days = 14`,
  `max_total_mb = 500`, `cleanup_interval_secs = 3600`.
- `FrameworkSection::normalized()` trims `http_addr`/`log_level`;
  `validate()` enforces non-empty `host:port` (IPv4, hostname, or bracketed
  IPv6; port 1..=65535) and log level in `trace|debug|info|warn|error`.
  Legacy `http_token`/`web_root` keys are ignored on load and never persisted.
- `FrameworkConfig::from_toml` / `normalize_and_validate` trims every
  `api_keys[*].as_user` and rejects any empty `as_user` (fail-closed at
  startup and on every write).
- `AppConfig` wraps a `toml::Value` with `empty()`, `get<T>()`, `raw()`.

---

### 4.6 `config_store.rs` — Single Config Writer

All persisted edits to `config.toml` go through `ConfigStore`:

- Process-wide `CONFIG_FILE_LOCK` serializes read-modify-write cycles.
- Writes validate the full resulting text as `FrameworkConfig` before
  replacing the file (fail-closed).
- Atomic write: unique sibling temp file created `0600` from the start while
  content is written + `fsync` + `rename` + best-effort parent-directory
  fsync. Config, config-backup, and other secret files (e.g. public-link and
  identity stores) stay owner-only `0600` (config contains password hashes and
  plaintext API keys). General `SafeRoot` atomic writes stage `0600` then
  apply the destination mode for existing regular files or `0644` for new
  general files before rename.
- The last known-good file is kept as `<config>.bak` (a corrupt current file
  never overwrites a valid backup). `restore_backup()` is an explicit recovery
  operation; normal `load()` never falls back.
- Section splicing replaces only targeted top-level sections (or all
  `apps.<name>` and nested `apps.<name>.*` sections) while preserving
  comments and every unrelated section verbatim.

Key methods: `load`, `read_raw`, `read_raw_or`, `with_locked_mut`,
`with_locked_mut_or`, `splice_sections`, `save_app_config`,
`remove_app_config`, `save_framework_section`, `splice_shares_grants`,
`restore_backup`, `write_raw`, plus pure helpers
`serialize_framework_section`, `serialize_shares_grants`, `serialize_app_config`,
`splice_app_sections`, `splice_sections`.

---

### 4.7 `users.rs` — Users, Groups, Sessions & API Keys

Built-in groups `admin` and `user` are auto-created if absent and cannot be
deleted. Access is determined by group membership, not a role field.

Core types:

- `UserEntry { username, password_hash, display_name }`
- `Group { name, description, members }`
- `ApiKey { name, key, as_user, expires_ms?, created_at }` with
  `is_expired()` and `effective_username()` (`as_user` if set, otherwise
  `api-{name}`).
- `AuthMethod`: `Session`, `ApiKey { key_name }`, `DevMode`.
- `AuthContext { username, display_name, groups, method }` with:
  - `is_admin()` — member of `admin`
  - `can_write()` — member of `admin` or `user`
  - `in_group(name)`
  - `dev_admin()` constructor.
- `Session { token, username, display_name, expires_ms, created_ms }` with
  sliding idle expiry (8 h) capped by absolute expiry (7 days from
  `created_ms`). `cookie_max_age_secs()` returns the remaining absolute
  lifetime for the browser cookie while server-side idle expiry still applies.

`UserStore` fields: `users` (`UserEntry` includes stable `id` UUID),
`groups`, `api_keys`, in-memory `sessions`, `session_ttl_ms` (**8 hours idle**;
absolute TTL 7 days), optional `config_path`, raw config snapshot,
`mutation_lock`.

| Method | Behaviour |
|--------|-----------|
| `needs_setup()` | True when no users exist |
| `complete_setup(password)` | Min 8 chars; hashes before taking store locks (slot-capped Argon2), then serialized under `mutation_lock` with emptiness re-check so only one concurrent setup wins; creates `admin` display "Administrator", adds it to `admin`/`user` groups, persists; rolls back and errors if persist fails |
| `hash_password` / `verify_password` | Argon2id (`OsRng`) through the 2-slot global concurrency cap; legacy SHA-256 hashes are rejected with `VerifyError::LegacyHash` |
| `login(username, password)` | Verifies password without holding user locks; creates 8 h idle / 7-day absolute session token under a password-hash re-check so a concurrent rotation cannot leave a session for the old password |
| `validate(token)` / `refresh(token)` / `logout(token)` | Session lookup/expiry (idle + hard), extend idle expiry capped at absolute expiry, remove |
| `authenticate_credential(cred)` | Constant-time checks: session token → non-expired API key. API key groups are resolved from `groups_for_user(key.effective_username())` — **never an implicit admin grant** |
| `list_users` / `add_user` / `update_user` / `remove_user` | User CRUD serialized with full-state rollback (users, groups, API keys, sessions) on save failure; `update_user` hashes before taking locks; `remove_user` also drops API keys, sessions and group memberships; password changes revoke the user's sessions |
| `list_groups` / `add_group` / `remove_group` / `add_member_to_group` / `remove_member_from_group` | Group operations serialized with rollback on save failure; built-in groups protected |
| `groups_for_user(username)` | Names of groups whose members include `username` |
| `list_api_keys` | Redacted `ApiKeyInfo` (no raw key; includes `expired`) |
| `create_api_key(name, as_user, expires_ms)` | Admin-only at HTTP layer; requires non-empty trimmed `as_user`; generates UUID v4, returns the raw key once (caller must display once). Keys are stored in plaintext in `config.toml` by design |
| `revoke_api_key(name)` | Remove key |
| `persist()` | Splice `[[users]]`, `[[groups]]`, `[[api_keys]]` into the current config via `ConfigStore`; errors prefixed `persist ` map to HTTP 500 |
| `gc()` | Drop expired sessions and API keys; persist if keys removed |

---

### 4.8 `ratelimit.rs` — Brute-Force Protection & Hash Slots

Shared throttling primitives used by core login and File Browser public-link
passwords:

- `LOGIN_MAX_ATTEMPTS = 5`, `LOGIN_WINDOW_MS = 15 minutes`,
  `LOGIN_IP_MAX_ATTEMPTS = 50` (per-IP aggregate across usernames, checked
  first), `MAX_LIMITER_KEYS = 4096`, `PASSWORD_HASH_CONCURRENCY = 2`.
- `AttemptLimiter::check_and_record(key)` is an atomic fixed-window counter:
  up to `max_attempts` calls succeed; blocked calls return seconds until reset,
  are not counted, and never grow the stored count. `clear(key)` forgets
  attempts after successful authentication (login clears only the per-account
  key, not the per-IP aggregate). The map is bounded to `MAX_LIMITER_KEYS`:
  on insert at capacity it evicts expired entries first, then the oldest
  `start_ms` entry (deterministic tie-break).
- `password_hash_slot()` returns an RAII guard blocking until one of the 2
  process-wide Argon2 hash/verify slots is free; applies to login, setup, user
  create/update, and public-link password hashing/verification. Async handlers
  offload Argon2 work via `spawn_blocking` and core user mutations hash
  outside store locks.

---

### 4.9 `shares.rs` — Shares, Spaces & ACL Grants

`ShareStore` owns `[[shares]]`, `[[grants]]`, and `[spaces] base_dirs` state and
persists every mutation through `ConfigStore::splice_shares_grants`.

- `Role` ordering: `None < Viewer < Editor`; `viewer` = read, `editor` =
  read + write.
- `ShareDef`: `id` (UUID or legacy id), `name` (validated; unique
  case-insensitively), `path`, `owner` (username).
- `GrantDef`: `share_id`, `principal_type` (`user`/`group`), `principal`,
  `role` (`viewer`/`editor`), `prefix`.
- `SpacesConfig.base_dirs`: normalized absolute, existing real directories
  (no symlinks) under which shares may be created; missing directories are
  created safely by `set_spaces`. Shares must not overlap each other, contain
  `.bh_filesync`, or be/contain the config directory.
- Creating a share writes `.bh_filesync/share-id` marker (`binding` then
  `bound`); adoption verifies an existing marker id and path; deleting a share
  removes its config entry, marker and grants but keeps files on disk.
- `remove_user_cascade` removes that user's direct grants and reassigns their
  owned shares to `admin`; `remove_group_cascade` removes group grants.
- `rename_prefixes(share_id, from, to)` rewrites exact/descendant grant
  prefixes under a renamed path (merging collisions with the stronger role);
  `revoke_prefixes` removes grants equal to or under deleted paths. Both
  persist atomically and keep in-memory state unchanged on persistence
  failure; called by File Browser, Notes, and FileSync sync-applied
  renames/deletes.

Role evaluation (`role_at` / `role_at_root` / `regions_for`):

1. `admin` group members and the share `owner` are implicit **Editor**.
2. Otherwise, only grants matching the caller (username for `user` grants, any
   group membership for `group` grants) apply.
3. The **longest matching prefix** wins (empty prefix = whole share; non-empty
   prefixes match the path or its descendants, not the share root itself).
4. At that prefix, a direct **user grant beats group grants**; among matching
   group grants the maximum role wins.
5. No matching grant → `Role::None` (implicit deny; there is no explicit deny
   grant). Anything not granted is inaccessible.

`regions_for` returns the effective `(prefix, role)` map (longest prefix
first). `has_descendant_below_editor` supports the "no partial mutation" rule
for directory operations in File Browser.

---

### 4.10 `settings.rs` — Per-User Settings

`UserSettings` fields and defaults: `theme` (`dark`), `language` (`en`),
`files_view` (`grid`/`list`), `notes_default_share` (empty),
`notes_default_folder` (empty). `UserSettingsPatch` is the partial PATCH
body (`deny_unknown_fields`).

`SettingsStore` stores one file per user at
`<config_dir>/users/<username>.toml`. Writes are serialized by a process lock
and atomic (temp + fsync + rename + directory fsync). Validation rejects
invalid theme/view values, control characters, path separators, `..`,
`.bh_filesync`, and values over field limits (language ≤16, share name ≤64,
folder ≤255). Missing settings files load defaults.

---

### 4.11 `audit.rs` — Audit Events

Small helper used by core HTTP handlers. `audit::info(bus, topic, actor,
payload)` and `audit::warn(...)`:

1. Insert/attach `actor` into the event payload (wrap if non-object).
2. Publish a bus event with source `"core"`.
3. Write a matching log record with target `"audit"` at info/warn level:
   `actor=<actor> topic=<topic> <json>` (the JSON is the redacted-safe event
   payload; callers must never pass secrets such as passwords, raw API keys,
   or tokens).

FileBrowser and FileSync similarly publish their events and write
`audit`-target log lines with the acting user (and share id where relevant).
The audit log lines land in the server log file and are queryable through the
server-log API.

---

### 4.12 `logging.rs` — Log Persistence & Rotation

`[logging]` controls two persisted streams under the logs root (default
`<directory of the bytehive binary>/logs`; `dir` overrides):

```text
logs/server/server.log        active server log (mirrors stderr records)
logs/server/server.log.1..N   rotated copies (newest = .1)
logs/bus/bus.jsonl            active bus log, one JSON object per line
logs/bus/bus.jsonl.1..N       rotated copies
```

- **Server log:** `logging::init` wraps the env_logger (configured from
  `log_level` via `RUST_LOG`) in a `TeeLogger`; every record that passes the
  stderr filter is written to stderr and to `server.log` in the format
  `<UTC ISO-8601 ms> <LEVEL> [<target>] <message>\n`.
- **Bus JSONL:** `spawn_bus_logger` subscribes to `"*"` with a 65,536-message
  queue and appends one JSON line per message:
  `{"timestamp":"<UTC ISO ms>","id":N,"source":"...","topic":"...","payload":{...}}`.
  Payloads are redacted before writing: object keys normalized to lowercase
  alphanumerics are redacted if they contain `password`, `passwd`, `secret`,
  `token`, `apikey`, `authorization`, `cookie`, `credential`, or exactly match
  `login`, `auth`, `pass`, `pwd`, `key`, `session`, `sessionid`; string values
  starting with `Bearer ` or `Basic ` (case-insensitive) are replaced with
  `[REDACTED]`.
- **Rotation:** when a file would exceed `max_file_mb` it shifts
  `name → name.1 → … → name.<max_files>` and deletes the oldest; with
  `max_files = 0` the active file is removed instead of keeping numbered
  copies (`max_file_mb = 0` disables size rotation).
- **Failure handling:** I/O errors never panic; the server keeps running with
  stderr/active logs; the first failure and recovery are reported once to
  stderr; lost records are counted. Bus-logger drops are logged at WARN.
- **Cleanup:** `spawn_cleanup` runs once at startup then every
  `cleanup_interval_secs` (0 = startup only). It is shallow-recursive under
  the logs root and **only deletes rotated files** (`*.log.N`, `*.jsonl.N`):
  1. delete rotated files older than `retention_days` (0 = keep forever);
  2. if total size still exceeds `max_total_mb`, delete rotated files
     oldest-first until under the cap (0 = no cap).
  Active files are never deleted; if active files alone exceed the cap, the
  cleanup report/log warns.

---

### 4.13 `log_query.rs` — Log Query API

Read-only queries over the persisted log files. Missing files yield empty
results; malformed lines/records are skipped. Queries resolve the logs root
from the current framework `[logging]` config.

#### Bus events — `query_events(root, query)`

- Query params: `since`/`until` (epoch ms, inclusive bounds: skip `< since` or
  `> until`), `before_id` (return only `id < before_id`), `limit` (default
  200, clamped 1..=1000), `topic` (substring match), `source` (exact match),
  `q` (case-insensitive substring across topic, source and serialized payload).
- Reads active + rotated `bus.jsonl*`, newest first by `id` (tie-break `ts`).
- Response `EventsPage`:
  `{events:[{id,ts,source,topic,payload}], has_more, next_before_id}`.
  `next_before_id` is the last returned event id when `has_more` is true.

#### Server log — `query_server(root, query)`

- Query params: `since`/`until`, `before` (opaque cursor
  `v1:<rotation>:<line_idx>`), `limit` (default 200, clamped 1..=1000),
  `level` (case-insensitive exact level match), `q` (case-insensitive
  substring across message and target).
- Reads active + rotated `server.log*` newest-line-first. `ServerLine` parses
  `<ts> LEVEL [target] message`, skipping malformed lines.
- Response `ServerPage`:
  `{lines:[{ts,level,target,message,raw}], has_more, next_cursor}`.
  An invalid cursor returns an error (HTTP 400); `next_cursor` is present
  only when `has_more`.

---

### 4.14 `trash.rs` — Per-Share Trash

`TrashManager` is created per share root (File Browser keeps one per share;
FileSync engines each own one). Layout:

```text
<share>/.bh_filesync/trash/<entry_id>/<original relative path>
<share>/.bh_filesync/trash/index.json
```

`TrashEntry` records `id`, `original_path`, `trash_rel_path`,
`deleted_at_ms`, `size`, `is_dir`, `deleted_by`. Operations:

- `move_to_trash`: moves a file/directory into trash atomically, validates
  relative paths (rejects traversal, absolute paths, `.bh_filesync`,
  symlinks), updates `index.json` atomically. A failed index save rolls the
  move back and returns an error (source preserved, not silently lost). The
  cross-device fallback streams via `SafeRoot::copy_file_atomic` and verifies
  the copied tree/file byte-for-byte (recursively, in 64 KiB chunks) before
  removing the source; on failure the source stays untouched and partial
  destination is cleaned up.
- `restore_entry_with_dest(id, dest?)`: restores to the original path or an
  explicit relative destination; returns `TrashRestoreError::DestinationExists`
  if occupied; file-browser restore additionally requires write access on both
  the original path and destination.
- `purge_entry` / `empty` / `purge_expired`: permanently remove entries;
  expiry uses `expiry_days` (`None`/0 = keep forever); index updates persist
  first so failures keep index and payload consistent. Index parsing skips
  invalid/unsafe entries; reads/writes go through `SafeRoot`.
- All `TrashManager` instances for the same share root share one process-wide
  index lock (`ROOT_LOCKS`), so File Browser, FileSync and Notes cannot lose
  each other's updates. A corrupt/unparseable `index.json` is preserved by
  copying it to `index.corrupt-<unix_ms>.json` (never overwriting an existing
  backup) before treating the index as empty.

---

### 4.15 `html.rs` — Embedded Assets

All web assets are compiled into the binary:

| Constant | Source | Purpose |
|----------|--------|---------|
| `SETUP_HTML` | `assets/setup.html` | First-run admin password page (`/setup`) |
| `PORTAL_HTML` | `assets/app.html` | Main SPA (`/`) |
| `ADMIN_DASHBOARD_HTML` | `assets/app.html` | Same SPA (`/admin`, admin only) |
| `APP_CORE_JS` | `assets/app-core.js` | SPA core, login, events store/console, shell |
| `APP_OPS_JS` | `assets/app-ops.js` | Operations UI + setup wizards |
| `APP_FILES_JS` | `assets/app-files.js` | Files (File Browser) UI |
| `APP_NOTES_JS` | `assets/app-notes.js` | Notes UI |
| `NOTES_HTML` | `assets/notes.html` | Standalone notes page (`/apps/notes`) |
| `FLAT_KIT_CSS` | `assets/shared.css` | Shared stylesheet |
| `SHARE_ERROR` | `assets/share_error.html` | Public link error page |
| `PASSWORD_SHARE` | `assets/password_share.html` | Password-protected link prompt |
| `PASSWORD_SHARE_ERROR` | inline | Password error fragment |
| `BYTEHIVE_ICON_32_PNG` / `BYTEHIVE_ICON_64_PNG` | `assets/*.png` | PNG icons |
| `DODECAHEDRON_SVG` | inline SVG | Brand mark |

`http.rs` additionally embeds `bytehive-icon.svg` and `bytehive-logo-full.svg`.

---

### 4.16 `error.rs` — CoreError

```rust
enum CoreError {
    Io(std::io::Error),
    Config(String),
    AppAlreadyRegistered(String),
    AppNotFound(String),
    BusClosed,
    Http(String),
    App(String),
}
```

Implements `Display`, `std::error::Error`, and `From<io::Error>`.

---

## 5. Bundled Apps

### 5.1 FileSyncApp (`crates/filesync`)

- Manifest: `name = "filesync"`, `http_prefix = /api/filesync`,
  `ui_prefix = /apps/filesync`, `show_in_nav = false`.
- Subscribes to: `core.user.deleted`, `core.group.created`,
  `core.group.deleted`, `core.group.member_added`,
  `core.group.member_removed`, `share.created`, `share.deleted`, `grant_added`,
  `grant_revoked`.
- Publishes: filesync file/stats events (sync-applied `file_deleted` /
  `file_renamed` include `share_id`), `filesync.client_joined`, and
  `security.known_client.pending/approved/resync_approved/rejected/revoked/updated`.
- Config: `mode` (`server`/`client`), `bind_addr` (server), client
  `shares[]` (`name`, `server_addr`, `local`, `share_id`, `adopt`),
  `exclude_patterns`, `exclude_regex`, `trash_expiry_days`,
  `full_scan_interval_secs`.
- Server mode builds one `SyncEngine` per framework share (from
  `AppContext.shares`), enforces share markers/ACL through the bound client
  user, loads `KnownClients` from `[[filesync_known_clients]]` and persists
  changes via `ConfigStore`, and serves `/api/filesync/*`.
- Client mode validates per-share bindings, starts one `Client` thread per
  share, caches the bound `share_id` back into `[[apps.filesync.shares]]`,
  and exposes adopt/retry/trash APIs.
- TLS is mutual TLS 1.3 only; certificates and private keys are persisted
  under `<config_dir>/filesync/` (`0600` files, `0700` dirs). Fingerprints are
  BLAKE3 hashes of certificate DER. Protocol version is **12**; `FileData` and
  `LargeFileStart` carry optional `base_hash` for stale-base conflict copies.
  `base_hash == manifest` still checks on-disk divergence (unsynced local edit)
  before treating a write as clean. Synced hashes persist in
  `.bh_filesync/synced-hashes.json` with serialized snapshot+write updates.
  Handshake/connect timeouts apply, pre-approval frames are limited to 16 KiB
  wire / 64 KiB decompressed, and connections are capped at 32 per IP; clients
  raise to full frame limits only after `Hello` is accepted.
- Known clients: pending entries cap at 100 with 7-day expiry; records add
  `last_sync_ms`, `resync_required`, and `resync_approved_ms`; legacy allowed
  clients migrate `last_sync_ms = last_seen_ms` at load. Stale devices
  (offline >90 days or flagged) are rejected with `ResyncRequired` until admin
  `POST /api/filesync/known-clients/:fp/approve-resync` (one-shot, consumed by
  successful initial sync). `POST /api/filesync/client-requests` lets any
  authenticated user register/update a pending record within ownership rules.
- Deletion ledger load errors suspend share sync (`sync_suspended` /
  `ledger_error`; bind rejected, rescan 503, corrupt file preserved). A
  missing/unopenable share root is an error/suspension; only a missing ledger
  file under an existing root loads as empty. Held tripwire tombstones are
  hidden from normal paths and preserved until resolved. Holds persist in
  `<share>/.bh_filesync/holds.json` with serialized writes/restore at startup
  (corrupt files backed up and reconciled from legacy held tombstones);
  `live-delete` sliding-window holds count effective deleted manifest entries
  (directories expand their subtree), include ledger-exchange deletes, absorb
  deletes on any actively held path (stopping journal ack), and keep only
  their currently held batch in `paths`/`count`. Resolution is delivered once
  to the target device then expires. All server delete-commit paths publish
  `filesync.file_deleted` with `share_id`/paths and revoke grants (normal
  client delete emits no duplicate); server-rescan Confirm applies local
  deletes (removing recreated files), broadcasts, and revokes grants. Watcher
  overflow/watch failures trigger an immediate rescan; unknown-client discard
  resolutions clear paths across restart.
- Standalone `filesync-gui` has its own config
  (`<platform config dir>/bytehive-filesync/config.toml`), wizard, device
  approval flow, and dashboard; it does not read framework config.
- Full protocol/API details live in
  [`crates/filesync/README.md`](../crates/filesync/README.md).

### 5.2 FileBrowserApp (`crates/filebrowser`)

- Manifest: `name = "filebrowser"`, `http_prefix = /api/filebrowser`,
  `ui_prefix = /apps/filebrowser`, `show_in_nav = true`, `nav_label = Files`.
- Subscribes to: `core.user.created`, `core.user.deleted`,
  `filesync.file_deleted`, `filesync.file_renamed`, `notes.deleted`,
  `notes.renamed`.
- Publishes: `security.share.created`, `security.share.revoked`,
  `share.created`, `share.deleted`, `grant_added`, `grant_revoked`,
  `filebrowser.upload`, `filebrowser.download`, `filebrowser.mkdir`,
  `filebrowser.delete`, `filebrowser.rename`, `filebrowser.write`,
  `filebrowser.copy`, `filebrowser.restore`.
- Config: only `max_upload_mb` (default 200) and `allow_delete` (default
  true). App-level `root` keys are ignored; the app serves framework
  `[[shares]]` exclusively.
- Starts successfully with no shares; share-scoped endpoints return 409
  `{"error":"no shares configured"}` until at least one share exists.
- UI: `GET /apps/filebrowser*` → `302 /#files`; no legacy HTML UI.
- All operations resolve a share (explicit `share` param/header or the only
  accessible/configured share) and enforce `ShareStore` roles (viewer read,
  editor write; admin/owner implicit editor; directory mutation refuses if a
  descendant is below editor). `/spaces`, `/spaces/:id/adopt`, `/spaces/:id`,
  `/space-grants`, `/principals`, `/spaces-defs` manage shares and grants.
- File responses stream bodies and support single HTTP `Range` requests
  (206/416 with `Accept-Ranges`); ZIPs are spooled to temp files and streamed,
  and ZIP pre-scan applies ACL filtering before counting/statting so hidden
  entries don't trigger limits or leak sizes. User content carries
  `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`;
  preview/thumb force `attachment` for HTML/XHTML/SVG/XML. Uploads reject
  `.bh_filesync` names; overwrite is allowed only when `allow_delete` and
  moves the old file to trash first (409 otherwise); rename uses
  `RENAME_NOREPLACE` (409 on existing destination). Editor conflict inspection
  streams files in 64 KiB chunks to hash/size/validate UTF-8 incrementally,
  retaining `current_content` only when UTF-8 and ≤2 MiB; `/read` returns
  `hash` + `is_binary` (`content: null` for non-UTF-8); `/write` requires a
  matching `base_hash` for existing files (409 conflict codes with current
  content/hash) and binary files are read-only. Per-(share, path) locks
  serialize editor writes, upload overwrite, rename, delete/batch-delete, and
  trash restore. Search filters ACL during traversal before the result limit.
- Delete/share-prune revocation persistence failures return 500: files remain
  trashed, links are fail-closed revoked in memory, grants stay unchanged on
  ShareStore error; external-event link persistence failures are logged with
  links left revoked.
- Public links (`/api/filebrowser/share`, `/batch-share`, `/shares`,
  `DELETE /share`) are persisted in `<config_dir>/filebrowser_links.json`
  (atomic, 0600, rollback on write failure, expired/legacy pruned, Argon2id
  password hashes never returned). Links store stable `created_user_id`
  (UUID / `label:<username>` / legacy fallback) with startup migration and
  reconciliation; label links are revoked/invalidated once a real user with
  that username exists/is created/is deleted (subscribes
  `core.user.created` + `core.user.deleted`). Legacy mismatched `prefix`/`path`
  are canonicalized on load when safe; list/access require read on both served
  path and differing non-empty prefix (fail closed). `GET /shares` lists only
  links the caller can manage, with `can_manage`; hidden links are omitted.
  `/s/:token` streams a file (with ranges) or ACL-filtered streamed ZIP after
  re-resolving the creator's current identity and role; password attempts are
  rate-limited per token + client IP (5/15 min), hashing uses the shared slot
  cap, and password POST accepts JSON or
  `application/x-www-form-urlencoded`. Links are revoked on creator deletion,
  moved on renames, and revoked on deletes from handlers and external
  FileSync/Notes events; grants are moved/revoked likewise.
- Deletions move to the per-share `TrashManager`; trash endpoints list,
  restore (writer required on original + destination), purge, and
  purge-expired; `[apps.filesync].trash_expiry_days` is honored.
- Full API reference: [`crates/filebrowser/README.md`](../crates/filebrowser/README.md).

### 5.3 NotesApp (`crates/notes`)

- Manifest: `name = "notes"`, `http_prefix = /api/notes`,
  `ui_prefix = /apps/notes`, `show_in_nav = true`, `nav_label = Notes`.
- Config: `[apps.notes] share_id`, `folder` (default `"Notes"` relative to the
  share root), `max_note_bytes` (default 1,000,000). Empty `share_id` selects
  local JSON mode (`<config_dir>/notes.json`); otherwise notes are `.md` files
  under `<share>/<folder>` with ShareStore ACL checks.
- UI: `GET /apps/notes` and `/apps/notes/*` serve embedded `notes.html`.
- API: GET `/list?prefix=`, `/read?path=`, `/search?q=`; POST `/write`,
  `/mkdir`, `/rename`; DELETE `/delete?path=`. All require a signed-in user.
- In share-backed mode, delete moves the note to the share trash (restorable
  via File Browser; trash failure returns 500 and preserves the note) and
  revokes grant prefixes under it; if grant revocation persistence fails, the
  note is restored from trash (attempted), 500 is returned, and no event is
  emitted.
  Rename uses atomic `rename_noreplace` (collision → 409); if grant-prefix
  rename persistence fails, the filesystem rename is rolled back, 500 is
  returned, and no event is emitted. Local JSON mode deletes permanently (no
  share root or trash). Query/path percent-decoding uses the shared core UTF-8
  decoder.
- Publishes `notes.created`, `notes.updated`, `notes.deleted`,
  `notes.renamed` with `share_id`, `path`, `share_path` (plus
  `old_share_path`/`old_path` on renames), `user` (local mode uses
  `share_id = "local"`).
- Registered at startup only when `[apps.notes]` exists.

---

## 6. The Main Binary

**File:** `bin/bytehive/src/main.rs`

- CLI: `-c` / `--config` (default `config.toml`).
- `load_config`: a missing file starts with built-in defaults and a notice;
  an unreadable/corrupt/invalid file refuses to start (`exit(1)`), never
  rewriting the file.
- Startup sequence:

```mermaid
sequenceDiagram
    participant Main as main()
    participant Cfg as ConfigStore / FrameworkConfig
    participant Log as logging.rs
    participant Bus as MessageBus
    participant US as UserStore
    participant Shares as ShareStore
    participant Reg as AppRegistry
    participant Apps as Bundled apps
    participant HTTP as ApiServer

    Main->>Cfg: load config (fail-closed) + read_raw
    Main->>Log: init RUST_LOG + TeeLogger (stderr + server.log)
    Main->>Bus: new()
    Main->>Log: spawn_bus_logger + spawn_cleanup
    Main->>US: new(users, groups, api_keys, config_path, raw)
    Main->>Shares: from_config(cfg, config_path)
    Main->>Reg: new(bus, cfg, user_store, config_path, shares)
    Main->>Reg: define_app catalog (filesync, filebrowser, notes)
    alt [apps.filesync] configured
        Main->>Reg: register FileSyncApp
    end
    alt [apps.filebrowser] or [apps.filesync] configured
        Main->>Reg: register FileBrowserApp
    end
    alt [apps.notes] configured
        Main->>Reg: register NotesApp
    end
    Note over Reg,Apps: register() creates AppContext (incl. shares),<br/>wires subscriptions, calls app.start()
    Main->>Main: bind TcpListener (fail-closed)
    Main->>HTTP: start_with_listener
    Main->>Main: sleep loop (60 s)
```

- App registration is gated by config sections: `filesync` requires
  `[apps.filesync]`; `notes` requires `[apps.notes]`; `filebrowser` registers
  when `[apps.filebrowser]` or `[apps.filesync]` is present (it serves
  framework shares only).
- Unconfigured catalog apps appear in `/api/core/status` and `/api/core/apps`
  with status `not_configured` so the setup wizard can configure and start
  them.

---

## 7. Data Flow: Startup Sequence

See the sequence diagram in §6. Three points are worth emphasizing:

1. **Logging comes first** so startup errors are visible and persisted.
2. **ShareStore is constructed once** and shared with core HTTP, FileBrowser,
   FileSync and Notes through `AppContext.shares`.
3. **App start happens during `register()`**; a failing app leaves a `failed`
   slot with `status_detail` instead of crashing the server.

---

## 8. Data Flow: HTTP Request

```mermaid
sequenceDiagram
    participant Client as Browser / API Client
    participant Axum as Axum Router
    participant AuthMW as auth_middleware / admin_middleware
    participant Handler as Core handler / SSE / log query
    participant Proxy as proxy_handler / share_handler
    participant Reg as AppRegistry
    participant App as App.handle_http

    Client->>Axum: HTTP request
    alt Public route (/setup, /api/auth/login, /api/auth/setup, /s/:token, static assets)
        Axum->>Handler: Handle without auth (or share_handler → registry)
    else Authenticated route (/api/auth/me*, /api/auth/logout, /api/*, /apps/*)
        Axum->>AuthMW: auth_middleware
        AuthMW->>AuthMW: needs_setup → 302 /setup
        AuthMW->>AuthMW: resolve identity (cc_session, then Bearer)
        AuthMW->>AuthMW: refresh session; inject x-bytehive-user/role
        alt no auth
            AuthMW-->>Client: 401 (or 302 /?redirect= for /apps/*)
        else authenticated
            AuthMW->>Proxy: proceed
            Proxy->>Reg: route_http(HttpRequest)
            Reg->>Reg: match running slots by http_prefix/ui_prefix
            Reg->>App: handle_http(req)
            App-->>Reg: HttpResponse or None
            Reg-->>Proxy: HttpResponse or 404
            Proxy-->>Client: HTTP response
        end
    else Admin route (/admin, /api/core/*)
        Axum->>AuthMW: auth_middleware then admin_middleware
        AuthMW->>AuthMW: require ctx.is_admin()
        alt not admin
            AuthMW-->>Client: 403 (or 302 /?redirect=/admin)
        else admin
            AuthMW->>Handler: core handler (config, users, shares, logs, etc.)
            Handler-->>Client: JSON / SSE / file
        end
    end
```

`dispatch_to_registry` performs registry routing inside `spawn_blocking`,
reads the request body with a 512 MiB limit (body errors map to 413/400
without invoking handlers), and records timing/body-size log lines with public
share-link tokens redacted. Public share links (`/s/:token`) are rewritten to
`/api/filebrowser/s/:token` and dispatched through the same registry path
without an auth context.

---

## 9. Data Flow: Sync Protocol & Client Approval

### Sync session (mutual TLS 1.3)

```mermaid
sequenceDiagram
    participant Client as Sync Client / GUI
    participant TLS as TLS 1.3 Layer
    participant Server as FileSync Server
    participant KC as KnownClients
    participant ACL as ShareStore ACL
    participant Bus as MessageBus

    Client->>TLS: TCP connect + mutual TLS 1.3 handshake (ECDSA P-384)
    Client->>Server: Hello node_id, protocol_version 12 (credential ignored)
    Server->>Server: Verify version 12; fingerprint = BLAKE3(client cert DER)
    Server->>KC: Lookup/upsert client status
    alt not allowed / no client record
        Server-->>Client: ApprovalPending (unknown) or Rejected(code)
        Note over KC,Bus: new unknown → Pending + security.known_client.pending
        Client->>Client: retry 30 s (pending) / 300 s (rejected)
    else allowed
        Server-->>Client: Hello
        Client->>Server: ShareListRequest OR ShareBind(share_name, share_id?)
        Server->>ACL: Resolve bound_user → groups → role regions
        Server-->>Client: ShareList OR ShareBound(share_id, regions)
        Note over Server,Client: pre-bind phase max 15 s; bound_user required
        Client->>Server: LedgerExchange + ManifestExchange
        Server->>Client: LedgerExchange + ManifestExchange
        Server->>Client: Bundle/LargeFile*/Delete/Rename (filtered by ACL)
        Server->>Client: SyncComplete
        Client->>Server: Bundle/LargeFile*/Delete/Rename (editor paths only)
        Client->>Server: SyncComplete
        Server->>Bus: sync_stats, client_joined, change events
        loop Live sync
            Server->>Server: inotify watcher (per share, debounce 200 ms)
            Server->>Client: incremental changes (ACL-filtered)
            Client->>Server: incremental changes + ActionBatchEnd
            Server->>Client: ChangeAcknowledgment / ActionBatchAck
            Server->>Bus: file_changed/deleted/renamed, incremental_stats
        end
    end
```

- Protocol version **12** must match exactly.
- Fingerprints are **BLAKE3** hashes of the certificate DER (64 lowercase hex
  chars).
- `KnownClients` is persisted as `[[filesync_known_clients]]` with statuses
  `pending`/`allowed`/`rejected`, optional `bound_user` and `requested_user`,
  plus `last_sync_ms`, `resync_required`, and `resync_approved_ms` (legacy
  allowed clients migrate `last_sync_ms = last_seen_ms` at load). Pending
  entries are capped (100) and expire after 7 days. Devices offline >90 days
  (or flagged) are rejected with `ResyncRequired` until an admin approves
  resync (one-shot, consumed by successful initial sync). Active rejected or
  revoked clients are disconnected.
- Approval requires a `bound_user` that has read access to the target share;
  approval defaults `bound_user` from `requested_user` when the approval body
  omits it. Group membership changes refresh live access without reconnecting.
- `FileData`/`LargeFileStart` carry optional `base_hash` (v12): stale-base
  edits produce conflict copies; `base_hash == manifest` still checks on-disk
  divergence (unsynced local edit) before deciding clean. The baseline is
  persisted in `.bh_filesync/synced-hashes.json` with serialized writes.
  Large-file transfers validate chunk geometry/size (1 TiB cap), free space,
  and chunk ranges; handshake/connect timeouts apply, pre-approval frames are
  capped (16 KiB wire / 64 KiB decompressed), and connections are capped at
  32 per IP. Clients raise to full frame limits only after `Hello` is
  accepted.
- Deletion ledgers (`deletion-ledger.json`) load errors suspend share sync
  (`sync_suspended`/`ledger_error`; bind rejected, rescan 503, corrupt file
  preserved). Missing/unopenable share roots are errors/suspension; only a
  missing ledger file under an existing root loads empty. Future stamps are
  clamped, held tombstones are hidden and preserved, and holds persist in
  `<share>/.bh_filesync/holds.json` (serialized writes, restored at startup,
  server-generated hold IDs, corrupt files backed up and reconciled from
  legacy held tombstones). `live-delete` windows count effective deleted
  manifest entries (directories expand subtree), include ledger-exchange
  deletes, prune expired entries globally, absorb deletes on any actively held
  path (stopping journal ack), and keep only the currently held batch in
  `paths`/`count`; ledger merges absorb newer deletes for Held paths.
  Resolutions are delivered once to the target device then expire; unknown
  client discard resolutions clear paths across restart. Client action
  journals (`action-journal.jsonl`), quarantine/adopt markers, and tripwire
  holds protect against stale resurrection and large accidental/server-rescan
  deletions. The watcher triggers an immediate rescan on inotify overflow or
  watch failure. Identity private keys/dirs are `0600`/`0700`.
- All server delete-commit paths (client delete, hold Confirm for
  server-rescan/inbound-ledger/live-delete, converged tombstone-wins, local
  watcher) publish `filesync.file_deleted` with `share_id`/paths and revoke
  grants (normal client delete emits no duplicate); server-rescan Confirm also
  applies local deletes so recreated files are removed. Sync-applied renames
  move grants and publish `filesync.file_renamed` with `share_id` for File
  Browser public-link/ACL maintenance.
- Full detail: [`crates/filesync/README.md`](../crates/filesync/README.md).

### Device approval from the standalone GUI

```mermaid
sequenceDiagram
    participant User as User
    participant GUI as filesync-gui wizard
    participant HTTP as ByteHive HTTP API
    participant FS as FileSync server
    participant Admin as Admin (Ops UI/API)

    GUI->>HTTP: POST /api/auth/login {username, password}
    HTTP-->>GUI: 200 + cc_session cookie (kept in memory)
    GUI->>HTTP: GET /api/filebrowser/spaces-defs (cookie)
    HTTP-->>GUI: visible shares (id, name, owner, role)
    GUI->>GUI: ensure filesync/client.der exists, compute BLAKE3 fingerprint
    GUI->>HTTP: POST /api/filesync/client-requests {fingerprint, node_id}
    HTTP-->>GUI: {ok, status:"pending", requested_user, bound_user}
    Admin->>HTTP: POST /api/filesync/known-clients/:fp/approve {bound_user?}
    Note over FS: bound_user defaults to requested_user
    GUI->>GUI: Connect saves config; dashboard shows Awaiting approval and retries every 15 s
    FS-->>GUI: client cert accepted, ShareBound, sync starts
```

---

## 10. Data Flow: Message Bus & Audit

```mermaid
sequenceDiagram
    participant AppA as Publisher (App or core handler)
    participant Audit as audit helper
    participant Bus as MessageBus
    participant SubB as App subscriber thread
    participant SSE as SSE bridge
    participant Logger as bus logger (bus.jsonl)
    participant ServerLog as server.log

    AppA->>Audit: audit::info(bus, topic, actor, payload)
    Audit->>ServerLog: log line target="audit" (actor, topic, json)
    Audit->>Bus: publish(source="core", topic, payload+actor)
    Bus->>Bus: assign id/ts, match subscription patterns
    par Fan-out (non-blocking try_send)
        Bus->>SubB: BusMessage (queue depth 256)
        SubB->>SubB: app.on_message(msg)
    and
        Bus->>SSE: BusMessage (subscribed "*")
        SSE->>SSE: crossbeam → Tokio MPSC → EventSource JSON {id,source,topic,payload,ts}
    and
        Bus->>Logger: BusMessage (queue depth 65536)
        Logger->>Logger: redact sensitive keys; append bus.jsonl
    end
```

### Event topics (selected, canonical)

| Source | Topics |
|--------|--------|
| Auth / session | `auth.login`, `auth.login_failed`, `auth.logout`, `auth.setup_completed` |
| Framework / ops | `core.framework.config_updated`, `core.onboarding.completed`, `core.spaces.updated`, `core.settings.updated` |
| Apps | `core.app.started`, `core.app.stopped`, `core.app.restarted`, `core.app.failed`, `core.app.config_updated`, `core.app.config_removed` |
| Users & groups | `core.user.created`, `core.user.updated`, `core.user.deleted`, `core.group.created`, `core.group.deleted`, `core.group.member_added`, `core.group.member_removed` |
| Security | `security.apikey.created`, `security.apikey.revoked`, `security.known_client.pending/approved/resync_approved/rejected/revoked/updated`, `security.share.created`, `security.share.revoked` |
| Shares / grants | `share.created`, `share.deleted`, `grant_added`, `grant_revoked` |
| File Browser | `filebrowser.upload`, `filebrowser.download`, `filebrowser.mkdir`, `filebrowser.delete`, `filebrowser.rename`, `filebrowser.write`, `filebrowser.copy`, `filebrowser.restore` |
| FileSync | `filesync.file_changed`, `filesync.file_deleted`, `filesync.file_renamed`, `filesync.conflict_copy`, `filesync.permission_denied`, `filesync.local_only`, `filesync.sync_complete`, `filesync.sync_stats`, `filesync.incremental_stats`, `filesync.root_stats`, `filesync.client_joined` |
| Notes | `notes.created`, `notes.updated`, `notes.deleted`, `notes.renamed` |

Every audited core mutation emits its bus event and a matching `audit`-
target server-log line (with actor). Credentials, raw tokens, passwords and
API keys are never placed in event payloads. Dispatch log lines redact public
share-link tokens in `/api/filebrowser/s/<token>` paths. Every server
delete-commit path publishes `filesync.file_deleted` with `share_id`/paths and
revokes grants; normal client delete emits no duplicate event.

### Web UI events & logs

- `/api/core/events` is an admin-only SSE stream (all bus messages).
- The admin SPA loads the last **24 hours** of persisted bus events on load
  (`GET /api/core/logs/events?since=<now-24h>&limit=1000`) into a shared
  event store, merges/dedups them with live SSE by event id, and the console
  uses the same store. **Events** tab supports paging older history through
  `before_id`.
- The **Events** tab has **Events** and **Server log** source tabs. Server log
  loads the last 24 hours initially (`GET /api/core/logs/server?since=...`),
  supports **Refresh** and **Load older** via the returned cursor; level and
  search filters are client-side over loaded lines.

---

## 11. Logging & Log Query API

### Admin-only query endpoints

| Route | Method | Params | Response |
|-------|--------|--------|----------|
| `/api/core/logs/events` | GET | `since`, `until`, `before_id`, `limit` (1–1000, default 200), `topic`, `source`, `q` | `{events:[{id,ts,source,topic,payload}],has_more,next_before_id}` newest-first |
| `/api/core/logs/server` | GET | `since`, `until`, `before` (cursor `v1:rot:line`), `limit` (1–1000, default 200), `level`, `q` | `{lines:[{ts,level,target,message,raw}],has_more,next_cursor}` newest-first |

- Missing log files/directories return empty pages; malformed lines are
  skipped. Invalid numeric params/limit or an invalid server cursor return
  `400`.
- `next_before_id` / `next_cursor` are non-null only when `has_more` is true.
- Bus `ts` is epoch milliseconds derived from the JSONL `timestamp`; server
  `ts` is parsed from the log line timestamp. `topic` is a substring filter;
  `source` is exact; event `q` searches topic/source/payload; server `q`
  searches message/target; `level` matches exact level case-insensitively.

---

## 12. Complete HTTP Route Map

### Public routes (no authentication)

| Route | Method | Handler | Description |
|-------|--------|---------|-------------|
| `/` | GET | `portal_handler` | Main SPA (`app.html`); redirects to `/setup` if no users exist |
| `/setup` | GET | `setup_page_handler` | Standalone first-run password page (`setup.html`); redirects to `/` after setup |
| `/api/auth/login` | POST | `login_handler` | Body `{username,password}`; rate-limited, creates session cookie |
| `/api/auth/setup` | POST | `setup_api_handler` | Body `{password}`; only when no users exist |
| `/s/:token` | GET, POST | `share_handler` | Public share link; forwarded to File Browser `/api/filebrowser/s/:token` |
| `/bytehive-icon.svg`, `/bytehive-logo-full.svg` | GET | asset handlers | Embedded SVG branding |
| `/bytehive_icon_32x32.png`, `/bytehive_icon_64x64.png` | GET | asset handlers | Embedded PNG icons |
| `/bytehive-app-core.js`, `/bytehive-app-ops.js`, `/bytehive-app-files.js`, `/bytehive-app-notes.js` | GET | asset handlers | Embedded SPA scripts |

### Authenticated routes

Session cookie `cc_session` or `Authorization: Bearer <api-key>` (no query-string credentials).

| Route | Method | Handler | Description |
|-------|--------|---------|-------------|
| `/api/auth/me` | GET | `me_handler` | Current user `{username,display_name,groups}` |
| `/api/auth/me/apps` | GET | `me_apps_handler` | Registered apps shown in nav with a UI prefix |
| `/api/auth/me/settings` | GET, PATCH | settings handlers | Per-user UI settings |
| `/api/auth/logout` | POST | `logout_handler` | Destroy session and clear cookie |
| `/api/*` | ANY | `proxy_handler` | Route to running app matching `http_prefix` |
| `/apps/*` | ANY | `proxy_handler` | Route to running app matching `ui_prefix`; unauthenticated → `302 /?redirect=…` |
| `/apps/filebrowser`, `/apps/filebrowser/*` | GET | FileBrowserApp | `302 /#files` (legacy HTML UI removed) |
| `/apps/notes`, `/apps/notes/*` | GET | NotesApp | Serves embedded `notes.html` |

### Admin routes (admin group required)

| Route | Method | Description |
|-------|--------|-------------|
| `/admin` | GET | Ops SPA (`app.html`) |
| `/api/core/status` | GET | `{status,framework,apps}` including unconfigured catalog apps |
| `/api/core/apps` | GET | List available apps (`{apps:[AppInfo]}`) |
| `/api/core/apps/:name` | GET | App info (slot or unconfigured catalog entry) |
| `/api/core/apps/:name/config` | PUT | Save `[apps.<name>]` — body `{toml}` |
| `/api/core/apps/:name/config` | DELETE | Remove app config and stop/remove its slot |
| `/api/core/apps/:name/start` | POST | Start stopped/failed app or register+start configured catalog app |
| `/api/core/apps/:name/stop` | POST | Stop a running app |
| `/api/core/apps/:name/restart` | POST | Restart app (300 ms pause; starts unregistered configured catalog app) |
| `/api/core/onboarding` | GET | `{completed}` (explicit `[onboarding] completed`, else legacy non-empty `[apps]`) |
| `/api/core/onboarding/complete` | POST | Persist `[onboarding] completed = true` |
| `/api/core/config/export` | GET | Export TOML: users (with password hashes), groups, API keys (raw `key` omitted), shares/grants/spaces |
| `/api/core/framework/config` | GET | Framework settings `{config:{http_addr, log_level}}` |
| `/api/core/framework/config` | PUT | Save `[framework]` (`http_addr`, `log_level`; restart to apply) |
| `/api/core/events` | GET | SSE stream of all bus messages |
| `/api/core/logs/events` | GET | Query persisted bus events |
| `/api/core/logs/server` | GET | Query persisted server log lines |
| `/api/core/spaces` | GET | List `[spaces] base_dirs` |
| `/api/core/spaces` | PUT | Replace base dirs — body `{base_dirs:[...]}` |
| `/api/core/shares` | GET | List `[[shares]]` definitions |
| `/api/core/shares` | POST | Create/adopt share — body `{name,path,adopt_id?}` |
| `/api/core/shares/:id` | DELETE | Delete share by id or name (files kept; marker/grants removed) |
| `/api/core/shares/:id/folders` | GET | List nested folders in a share (safe, max depth 16 / 500 entries) |
| `/api/core/users` | GET, POST | List users / create user (`password`, optional `display_name`, `groups` default `["user"]`) |
| `/api/core/users/:username` | PUT, DELETE | Update (`display_name?`,`password?`) / delete user (cascades grants, revokes API keys/sessions, reassigns shares, clears known-client bindings; File Browser revokes public links via `core.user.deleted`) |
| `/api/core/groups` | GET, POST | List / create groups |
| `/api/core/groups/:name` | DELETE | Delete group (built-ins `admin`/`user` protected; cascades group grants) |
| `/api/core/groups/:name/members/:username` | POST, DELETE | Add/remove member |
| `/api/core/apikeys` | GET, POST | List API keys (no raw keys) / create (`name`,`as_user`,`expires_ms?`; raw key returned once) |
| `/api/core/apikeys/:name` | DELETE | Revoke API key |

### App API routes

| Prefix | App | Notes |
|--------|-----|-------|
| `/api/filebrowser/*` | FileBrowserApp | Status/discovery, spaces/shares/grants, file ops, public links, trash — see `crates/filebrowser/README.md` |
| `/api/filebrowser/s/:token` | FileBrowserApp | Public link target (reached via `/s/:token`) |
| `/api/filesync/*` | FileSyncApp | Status (incl. `sync_suspended`/`ledger_error`), manifest, rescan, known-clients (incl. approve-resync), client-requests, shares adopt/retry, trash, holds — see `crates/filesync/README.md` |
| `/api/notes/*` | NotesApp | list/read/write/mkdir/rename/search/delete (share-backed delete moves to trash and revokes grants; ACL persistence failure rolls back/restores with 500 and no event) |

---

## 13. Access Model

### Framework groups & authentication

| Group | Permissions |
|-------|-------------|
| `admin` | Full access: all APIs, Ops UI, user/group/API-key/share/log management |
| `user` | Standard access (`can_write()` true), app APIs subject to share ACLs |
| Any other | App-defined semantics; `can_write()` false by default |

- Built-in groups `admin` and `user` cannot be deleted.
- Auth resolution: valid `cc_session` cookie session first, then
  `Authorization: Bearer <token>` evaluated by `authenticate_credential`:
  session token → non-expired API key (no query-string credentials, no static
  admin token). All credential comparisons are constant-time.
- Passwords use Argon2id; legacy SHA-256 hashes are rejected on login. Login
  usernames are validated (non-empty, ≤128 bytes, no control chars). Login
  failures are throttled at a per-IP aggregate of 50 per 15 minutes (checked
  first) plus 5 per 15 minutes per client IP + username (bounded 4096-key
  limiter state, atomic pre-verify counting, 429 + `Retry-After`), and
  process-wide Argon2 concurrency is capped at 2. Client IP comes from the
  authoritative TCP peer; forwarding headers are trusted only from loopback or
  `BYTEHIVE_TRUSTED_PROXIES` peers (XFF parsed right-to-left skipping trusted
  proxies, X-Real-IP fallback; invalid values ignored).
- Sessions have an **8-hour sliding idle lifetime** refreshed on each
  authenticated request and a **7-day absolute lifetime** from login; cookie
  `Max-Age` is the remaining absolute lifetime, while idle expiry still
  applies server-side. Password changes and user deletion revoke the user's
  sessions. User/group/API-key persistence failures return 500 and roll back
  all in-memory state (including sessions).
- **API keys** are admin-created only (`/api/core/apikeys`). The raw key is
  shown once and stored in plaintext in `config.toml` (owner-only `0600`). A
  key acts as its `as_user` label: its groups are resolved from that user
  label's *current* group memberships. It never implicitly grants admin — bind
  it to a user in the `admin` group for full access. Optional `expires_ms`.
  Keys are revoked when their user is deleted.
- HTTP is same-origin only (no CORS); session cookies get `Secure`
  automatically when a reverse proxy sends `X-Forwarded-Proto: https` or
  `Forwarded: proto=https`.

### Share ACL (`[[shares]]` / `[[grants]]` / `[spaces]`)

- Grants have `share_id`, `principal_type` (`user`|`group`), `principal`,
  `role` (`viewer`|`editor`), `prefix`.
- Effective role: `admin` and share `owner` are always `editor`; otherwise
  longest matching prefix wins, a direct user grant beats group grants at the
  same prefix, and among group grants the maximum role wins. No matching grant
  means denied (implicit deny; no explicit deny grant).
- `viewer` = read + download; `editor` = read + write (upload, mkdir, delete,
  rename, copy, write). Directory mutations are refused if a descendant path
  has a role below editor.
- File Browser, FileSync (server-side per-connection `AccessView` and live
  `AccessChanged`/`AccessRevoked`) and Notes (share-backed mode) all enforce
  the same `ShareStore` roles.
- Renames (File Browser, Notes, FileSync sync-applied) move grant prefixes;
  deletes revoke grant prefixes under the deleted path.
- Deleting a user removes their direct grants, revokes their API keys and
  sessions, reassigns their shares to `admin`, clears FileSync `bound_user`
  bindings, and causes File Browser to revoke their public links via
  `core.user.deleted`; deleting a group removes its grants.

### Public share links

- Created only by a caller with editor access at the target path; creator,
  share owner, or admin can revoke (listing additionally requires current read
  access). Target must be inside an existing `ShareDef`.
- Optional password (Argon2id, never returned by the API; 5 failed attempts /
  15 minutes per token + client IP; hashing shares the process-wide 2-slot
  cap) and optional expiry.
- Persisted at `<config_dir>/filebrowser_links.json` (atomic, 0600, write
  failures roll back, pruned of expired/legacy links on load and every 5
  minutes). Each link stores a stable `created_user_id` (UUID,
  `label:<username>`, legacy fallback) with startup migration/reconciliation;
  label links are revoked/invalidated once a real user with that username
  exists/is created/is deleted (`core.user.created` + `core.user.deleted`).
  Legacy mismatched `prefix`/`path` are canonicalized on load when safe, and
  list/access require read access on both the served path and any differing
  non-empty prefix (fail closed).
- `GET /shares` lists only links the caller can manage (creator, share owner,
  or admin with current read access), with `can_manage: true`; hidden links
  are omitted.
- `/s/<token>` accesses the target without framework authentication, but
  re-resolves the creator's current identity/role on the share before serving.
  File downloads are read-only streamed responses with single Range support;
  directory ZIPs are streamed from temp files and ACL-filtered. User content
  carries `nosniff` and `Content-Security-Policy: sandbox`. Password POST
  accepts JSON or `application/x-www-form-urlencoded`.
- Links move on renames and are revoked on deletes (handlers and
  FileSync/Notes bus events) or creator deletion. Revocation persistence
  failures after trash moves return 500 (files stay trashed, links fail-closed
  revoked in memory, grants unchanged on ShareStore errors); external-event
  persistence failures are logged fail-closed.

---

## 14. Adding a New App

1. **Create the crate** under `crates/myapp/` with a `Cargo.toml` depending on
   `bytehive-core` and `src/lib.rs`.
2. **Implement `App`**:
   - `manifest()` — unique name, version, prefixes, nav metadata,
     subscriptions, publishes.
   - `start(ctx)` — validate config via `ctx.config`, spawn threads (use
     `ctx.shutdown`), store state; return quickly.
   - `stop()` — signal/join threads, flush state.
   - `handle_http(req)` — optional; handle paths under `http_prefix` /
     `ui_prefix`.
   - `on_message(msg)` — optional; react to subscribed bus topics.
3. **Add to workspace & binary dependencies** (`Cargo.toml` members,
   `bin/bytehive/Cargo.toml`).
4. **Define the app in the catalog** in `bin/bytehive/src/main.rs` with
   `registry.define_app(Arc::new(|fw| Arc::new(MyApp::new()) ...))`, and
   register it at startup when its config section exists.
5. **Add config** under `[apps.myapp]` and document it.
6. **Use `AppContext`**: `bus`, `config`, `shares` (`ShareStore` ACL),
   `auth_service`, `config_path`/`config_dir()`, `shutdown`; persist changes
   through `ConfigStore`.

### Guidelines

- **Never use async** in app code; use `std::thread` +
  `crossbeam_channel`. The Axum/Tokio runtime is isolated to `http.rs`.
- Return from `start()` quickly.
- Publish bus events for anything other apps or the UI might observe, and
  write `audit`-target log lines for mutations with an actor.
- Use `SafeRoot`/`RelPath` for filesystem access; never follow symlinks or
  touch `.bh_filesync` from user paths.
- Prefix HTTP paths with `http_prefix` for API and `ui_prefix` for UI routes
  to avoid collisions.

---

*This document reflects the current codebase. Update it when the architecture
changes.*
