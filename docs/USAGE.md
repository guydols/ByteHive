# ByteHive Usage Guide

A comprehensive guide to setting up, configuring, and using ByteHive — a modular framework for file synchronization and management.

---

## Table of Contents

- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Configuration](#configuration)
  - [Framework Settings](#framework-settings)
  - [Logging Configuration](#logging-configuration)
  - [Users, Groups & API Keys](#users-groups--api-keys)
  - [App Configuration](#app-configuration)
  - [Spaces, Shares & Grants](#spaces-shares--grants)
  - [Full Example](#full-example)
- [First-Run Setup](#first-run-setup)
- [Web UI](#web-ui)
- [Authentication](#authentication)
  - [Cookie-Based Sessions](#cookie-based-sessions)
  - [API Keys](#api-keys)
  - [Static Admin Token](#static-admin-token)
- [Access Model](#access-model)
- [HTTP API Reference](#http-api-reference)
  - [Public Endpoints](#public-endpoints)
  - [Authenticated Endpoints](#authenticated-endpoints)
  - [Admin-Only Endpoints](#admin-only-endpoints)
  - [FilesSync API](#filesync-api)
  - [FileBrowser API](#filebrowser-api)
  - [Notes API](#notes-api)
- [FilesSync](#filesync)
  - [Server Mode](#server-mode)
  - [Client Mode](#client-mode)
  - [Client Approval & Device Requests](#client-approval--device-requests)
  - [Standalone GUI (`filesync-gui`)](#standalone-gui-filesync-gui)
  - [Exclusion Patterns](#exclusion-patterns)
  - [FilesSync Bus Events](#filesync-bus-events)
- [FileBrowser](#filebrowser)
  - [Configuration](#filebrowser-configuration)
  - [Web Interface](#web-interface)
  - [Local Access & Grants](#local-access--grants)
  - [Public Share Links](#public-share-links)
  - [Trash](#trash)
- [Notes](#notes)
- [Deployment](#deployment)
  - [Deploying as a Sync Server](#deploying-as-a-sync-server)
  - [Deploying Clients](#deploying-clients)
- [Common Workflows](#common-workflows)

---

## Quick Start

```bash
# Build from source
cargo build --release

# Start with defaults (reads config.toml from current directory)
./target/release/bytehive

# Start with a specific config file
./target/release/bytehive --config /etc/bytehive/config.toml

# Open http://localhost:9000/ in your browser to complete first-run setup
```

---

## CLI Reference

ByteHive ships as a single binary: `bytehive`.

### Arguments

| Flag | Long | Default | Description |
|------|------|---------|-------------|
| `-c` | `--config` | `config.toml` | Path to the configuration file |

Missing config files start with built-in defaults (first-run setup can create one). Corrupt or invalid config files fail closed at startup and are never rewritten.

### Commands

**Hash a password** (for manual config file editing):

```bash
bytehive hash-password <plaintext>
```

Outputs an Argon2id hash suitable for the `password_hash` field of `[[users]]`.

### Examples

```bash
./bytehive
./bytehive -c /etc/bytehive/config.toml
./bytehive --config /etc/bytehive/config.toml
./bytehive hash-password "my-secure-password"
```

---

## Configuration

ByteHive is configured through a single TOML file (default: `config.toml`).

> **Important:** When the server is running, the configuration file is managed
> automatically. Users, groups, API keys, shares, grants, spaces, onboarding,
> known clients, and app configs saved via the UI/API are written back
> atomically through a single locked writer that preserves unrelated sections
> and comments. Comments inside the rewritten sections themselves (auth,
> shares/grants/spaces, known clients) may be lost. A last-known-good
> `<config>.bak` is kept.

### Framework Settings

```toml
[framework]
http_addr  = "0.0.0.0:9000"   # HTTP server bind address
http_token = ""                # Optional static admin token (prefer API keys)
web_root   = ""                # Optional custom static root for /web/*
log_level  = "info"            # trace, debug, info, warn, error
```

| Field | Default | Description |
|-------|---------|-------------|
| `http_addr` | `0.0.0.0:9000` | Address and port the HTTP server binds to (`host:port`, IPv6 bracketed) |
| `http_token` | `""` | Optional static admin bearer token; empty disables it |
| `web_root` | `""` | Custom directory for static files served under `/web/*`; empty uses embedded assets |
| `log_level` | `info` | Logging verbosity: `trace`, `debug`, `info`, `warn`, `error` |

Framework settings can be viewed/edited from Operations → Settings → Framework (`GET/PUT /api/core/framework/config`); changes take effect on restart.

### Logging Configuration

An optional `[logging]` section controls persisted logs. Every field has a default; omit the section to use all defaults.

```toml
[logging]
# dir = "/var/log/bytehive"        # default: <directory of bytehive binary>/logs
max_file_mb = 10                    # rotate after this size (0 = never rotate)
max_files = 5                       # rotated copies kept per stream (0 = none)
retention_days = 14                 # delete rotated files older than N days (0 = forever)
max_total_mb = 500                  # cap total logs dir size (0 = no cap)
cleanup_interval_secs = 3600        # cleanup period (0 = startup only)
```

Layout under the logs root:

```text
<logs>/server/server.log        active server log (mirrors stderr)
<logs>/server/server.log.1..N   rotated copies (newest = .1)
<logs>/bus/bus.jsonl            active bus log, one JSON object per line
<logs>/bus/bus.jsonl.1..N       rotated copies
```

- **Server log line format:** `<UTC ISO-8601 ms> <LEVEL> [<target>] <message>`.
- **Bus JSONL line format:** `{"timestamp":"<UTC ISO-8601 ms>","id":N,"source":"...","topic":"...","payload":{...}}`.
  Credential-like payload values (keys matching password/token/secret/auth/
  cookie/credential/etc., or values starting with `Bearer `/`Basic `) are
  replaced with `[REDACTED]` before writing.
- **Cleanup** runs at startup and every `cleanup_interval_secs`; it only
  deletes rotated files (expired by retention first, then oldest-first while
  over `max_total_mb`). Active files are never deleted by cleanup.
- If the logs directory becomes unwritable, the server keeps running and logs
  to stderr; the failure is reported once and again on recovery.
- Query persisted logs through the admin API (`/api/core/logs/events` and
  `/api/core/logs/server`) or the Operations → Events UI (Events / Server log
  source tabs, 24 h initial load, Load older paging, client-side server-log
  level/search filters).

### Users, Groups & API Keys

```toml
[[users]]
username      = "alice"
display_name  = "Alice"
password_hash = "$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>"

[[groups]]
name        = "admin"
description = "Administrators"
members     = ["alice"]

[[groups]]
name        = "user"
description = "Standard users"
members     = ["alice"]

[[api_keys]]
name       = "ci-pipeline"
key        = "uuid-here"
as_user    = "alice"           # required user label; groups resolved from this user
expires_ms = 1999999999000     # optional Unix-ms expiry
created_at = 0
```

Generate a `password_hash` with:

```bash
bytehive hash-password "the-password"
```

- Passwords use Argon2id; legacy SHA-256 hashes are rejected on login.
- `admin` and `user` are built-in groups and cannot be deleted. Custom groups
  can be created for app-defined semantics.
- **API keys** are admin-created only (admin UI or `POST /api/core/apikeys`).
  `as_user` must be non-empty. Each key acts as its `as_user` label; its
  effective groups are resolved from that user label's **current** group
  memberships. API keys never implicitly grant admin — bind a key to a user in
  the `admin` group for full access. The raw key is shown only once on
  creation; listing/export never returns it. Optional `expires_ms`.

### App Configuration

Apps are configured under `[apps.<name>]` sections:

```toml
[apps.filesync]
mode      = "server"          # or "client"
bind_addr = "0.0.0.0:7878"    # server mode only

[apps.filebrowser]
max_upload_mb = 200
allow_delete  = true

[apps.notes]
share_id       = ""           # empty = local notes.json; share id/name = share-backed
folder         = "Notes"      # share-backed mode only
# max_note_bytes = 1000000
```

- File Browser has **no** `[apps.filebrowser].root` setting; it serves
  configured `[[shares]]` only and app-level single-root settings are ignored.
  With no shares it still starts, but share-scoped endpoints return `409
  {"error":"no shares configured"}`.
- Notes defaults to local JSON mode (`<config_dir>/notes.json`, no share ACL —
  any signed-in user can edit). Set `share_id` to a share id/name to store
  `.md` notes under `<share>/<folder>` with ShareStore ACL checks.

See the [FilesSync](#filesync) and [FileBrowser](#filebrowser) sections below
for details.

### Spaces, Shares & Grants

Share roots are framework-level state written to `config.toml` as `[spaces]`,
`[[shares]]`, and optional `[[grants]]`:

```toml
[spaces]
base_dirs = ["/srv/bytehive"]

[[shares]]
id    = "550e8400-e29b-41d4-a716-446655440001"
name  = "Docs"
path  = "/srv/bytehive/docs"
owner = "admin"

[[grants]]
share_id       = "550e8400-e29b-41d4-a716-446655440001"
principal_type = "user"           # "user" or "group"
principal      = "alice"
role           = "viewer"         # "viewer" (read) or "editor" (read+write)
prefix         = "docs"           # "" = whole share; longest matching prefix wins
```

- `base_dirs` lists the only root directories under which shares may be
  created. Paths must be absolute, normal directories (no symlinks). The setup
  wizard and API create missing base directories when saving spaces.
- Each share path must be normalized, absolute, inside a configured base
  directory, contain no `.bh_filesync`, and must not overlap another share or
  be/contain the config directory.
- Creating a share writes a `.bh_filesync/share-id` marker in the share root.
  Deleting a share removes its config entry, marker and grants, but keeps the
  files on disk. Existing markers can be adopted with an explicit `adopt_id`.
- The same shares are served by a server-mode FilesSync server, shown in File
  Browser, and selectable by Notes. They are normally created during the
  first-run setup wizard (or later from Operations → Settings / per-app setup
  wizard / share APIs).
- **Local access** is default-deny. `admin` group members and the share
  `owner` are implicit editors; otherwise grants apply by longest matching
  prefix, a direct `user` grant beats `group` grants at the same prefix, and
  among group grants the highest role wins. Anything not granted is denied.
  There is no explicit deny grant. Grants are managed in Files → Share &
  access → Local access, Operations → Settings → FileSync share row → Access,
  or `/api/filebrowser/space-grants`.

### Full Example

```toml
[framework]
http_addr  = "0.0.0.0:9000"
log_level  = "info"

[logging]
max_file_mb = 10
max_files   = 5
retention_days = 14

[spaces]
base_dirs = ["/srv/bytehive"]

[[shares]]
id    = "550e8400-e29b-41d4-a716-446655440001"
name  = "Docs"
path  = "/srv/bytehive/docs"
owner = "admin"

[[grants]]
share_id       = "550e8400-e29b-41d4-a716-446655440001"
principal_type = "user"
principal      = "alice"
role           = "editor"
prefix         = ""

[[users]]
username      = "admin"
display_name  = "Admin"
password_hash = "$argon2id$v=19$m=65536,t=3,p=4$..."

[[groups]]
name        = "admin"
description = "Administrators"
members     = ["admin"]

[[groups]]
name        = "user"
description = "Standard users"
members     = ["admin"]

[[api_keys]]
name       = "ci-pipeline"
key        = "550e8400-e29b-41d4-a716-446655440000"
as_user    = "admin"
expires_ms = 1999999999000
created_at = 1700000000000

[apps.filesync]
mode      = "server"
bind_addr = "0.0.0.0:7878"
exclude_patterns = ["*.log", "build/**"]

[apps.filebrowser]
max_upload_mb = 200
allow_delete  = true

[apps.notes]
share_id = ""
folder   = "Notes"
```

---

## First-Run Setup

When ByteHive starts with no `[[users]]` entries, an interactive first-run flow is enabled:

1. **Start the server** with an empty/new config (no `[[users]]` entries).
2. **Open** `http://<host>:<port>/`; you are redirected to `/setup`
   (standalone `setup.html`, "Step 1 of 1").
3. **Set the admin password** (minimum 8 characters, confirmed). `POST
   /api/auth/setup` creates user `admin` (display name `Administrator`) in
   both `admin` and `user`, logs you in, and redirects to `/`.
4. The **onboarding setup wizard opens automatically** in the admin SPA
   (`GET /api/core/onboarding` reports `completed: false`). Choose which apps
   to run and configure each selected app:
   - **FileSync** — server mode lets you manage allowed base directories and
     framework shares (name + absolute path under a base dir); client mode
     lets you add per-share client bindings. At least one share is required
     for server mode.
   - **File Browser** — has no root field; it serves the framework shares
     configured in the FileSync step and requires at least one server share.
   - **Notes** — Cloud mode uses local `notes.json`; Share-backed mode selects
     from the configured shares.
   Each step is validated and saved as you advance; **Finish setup** saves,
   starts the selected apps, and marks onboarding complete. **Skip setup**
   removes configurations saved earlier in that wizard run, leaves apps
   unconfigured, and marks onboarding complete.
5. Later, any non-running/unconfigured app can be set up or reconfigured from
   Operations → Overview (Setup wizard) or Operations → Settings (app scope)
   via its Setup wizard / Reconfigure button. The wizard saves config and
   restarts the app, so changes apply immediately.

---

## Web UI

The production web UI is a single-page application served at both `/` and
`/admin`:

| URL | Purpose |
|-----|---------|
| `http://<host>:<port>/` | Main SPA — login, Home (web apps), Files, Notes; Operations visible to admins |
| `http://<host>:<port>/admin` | Same SPA, admin group required (non-admins redirected to login/home) |
| `http://<host>:<port>/setup` | Standalone first-run admin password page |
| `http://<host>:<port>/apps/notes` | Standalone Notes HTML page (`notes.html`) |
| `http://<host>:<port>/apps/filebrowser` | `302` redirect to `/#files` (legacy HTML UI removed) |
| `http://<host>:<port>/s/<token>` | Public share link access |

The SPA includes:

- **Home** — web apps advertised for the signed-in user (`GET /api/auth/me/apps`), plus share/note facts.
- **Files** — multi-share file browser: share folder tree, grid/list views, upload/download (files and ZIP), create/rename/copy/delete to trash, Monaco editor, previews, filename search, **Share & access** modal (Public link / Local access tabs), shares list, and a **Trash** modal.
- **Notes** — Markdown notes editor/search backed by `/api/notes/*`.
- **Operations** (admin only), with tabs:
  - **Overview** — framework/app status, active shares, attention items, setup wizard buttons.
  - **Events** — bus event ledger and **Server log** source tabs. Loads the last 24 hours initially; **Load older** pages through retained history (server log uses a cursor). Bus events merge/dedupe live SSE `/api/core/events` with persisted history in a shared event store; the slide-out events console uses the same store. Server-log level and search filters are applied client-side over loaded lines.
  - **Security** — sub-tabs **Known Clients**, **API Keys**, **Delete Holds**.
  - **Users & Groups** — sub-tabs **Users** and **Groups** management.
  - **Settings** — scopes for Framework, FileSync (including share rows with an **Access** modal for local access), File Browser, and Notes.
- **Events console** — available to admins (toggle with `c`), with live/pause buffering and filtering.

The SPA replaces the old standalone HTML UI/pages for the portal, admin
dashboard, and File Browser; the single-root configuration mode was also
removed.

---

## Authentication

ByteHive supports three authentication methods, resolved in this order:
`cc_session` cookie session, then Bearer token (`Authorization: Bearer <token>`
or `?token=<token>`) which checks active sessions, API keys, and the static
admin token.

### Cookie-Based Sessions

The primary method for browser-based access.

- Created via `POST /api/auth/login` with `{"username": "...", "password": "..."}`.
- Cookie name: `cc_session` (HttpOnly, SameSite=Lax).
- Sessions last **8 hours** and are **refreshed on each authenticated request**.
- Logout removes the session and clears the cookie (`POST /api/auth/logout`).

**Example:**

```bash
curl -c cookies.txt -X POST http://localhost:9000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "my-password"}'

curl -b cookies.txt http://localhost:9000/api/core/status
```

### API Keys

Best for programmatic access, CI/CD pipelines, and scripts.

- Created by admins via the admin UI/API or `POST /api/core/apikeys`.
- Body requires `as_user` (non-empty); optional `name`, `expires_ms`.
- The raw key (UUID v4) is returned **once** on creation; listings and config
  export omit it.
- Keys act as their `as_user` label with that user's **current** group
  memberships — they are **not** implicitly administrative. To get admin
  API access, set `as_user` to a user in the `admin` group.
- Optional expiry via `expires_ms` (Unix ms). Passed as
  `Authorization: Bearer <key>` or `?token=<key>`.

**Example:**

```bash
curl -H "Authorization: Bearer 550e8400-e29b-41d4-a716-446655440000" \
  http://localhost:9000/api/core/status

curl "http://localhost:9000/api/core/status?token=550e8400-e29b-41d4-a716-446655440000"
```

### Static Admin Token

Configured via `http_token` in `[framework]`. When non-empty it is accepted as
an admin bearer token (username `admin`, groups `admin` + `user`). It is a
single shared secret — **prefer API keys** for production use.

```toml
[framework]
http_token = "my-static-token"
```

---

## Access Model

Framework access is controlled by group membership. Two groups are built-in and **cannot be deleted**:

| Group | Access Level |
|-------|-------------|
| `admin` | **Full access:** all APIs, Ops UI, user/group/API-key/share/grant/log management |
| `user` | **Standard access:** `can_write()` true; app APIs subject to share ACLs |
| Any other | **App-defined;** `can_write()` returns false by default |

In addition, **share-scoped data** is governed by `ShareStore` ACL grants:

- Roles: `viewer` (read/download) and `editor` (read + write operations).
- `admin` group members and the share `owner` are implicit editors.
- Otherwise grants apply by longest path prefix; at the same prefix a direct
  `user` grant beats `group` grants; among group grants the highest role wins.
- Anything not granted is denied (implicit deny; no explicit deny grant).
- Share ACLs are enforced by File Browser, FileSync (per bound client user,
  with live ACL updates) and Notes (share-backed mode).
- Public share links are separate: anyone with the link can access the target
  until expiry/revocation, subject to the link password and the creator's
  current role on the share.

---

## HTTP API Reference

### Public Endpoints

These routes require no authentication:

| Route | Method | Description |
|-------|--------|-------------|
| `/` | GET | Main SPA (`app.html`); redirects to `/setup` if no users exist |
| `/setup` | GET | First-run setup page (`setup.html`); redirects to `/` after setup |
| `/api/auth/login` | POST | Create session — body: `{"username", "password"}` |
| `/api/auth/setup` | POST | Complete first-run setup — body: `{"password"}` (only when no users) |
| `/web/*path` | GET | Static file serving from `web_root` |
| `/s/:token` | GET/POST | Public share link access (File Browser) |
| `/bytehive-icon.svg`, `/bytehive-logo-full.svg` | GET | Embedded branding |
| `/bytehive_icon_32x32.png`, `/bytehive_icon_64x64.png` | GET | Embedded icons |
| `/bytehive-app-core.js`, `/bytehive-app-ops.js`, `/bytehive-app-files.js`, `/bytehive-app-notes.js` | GET | Embedded SPA scripts |

### Authenticated Endpoints

Require a valid session cookie, API key, or static admin token:

| Route | Method | Description |
|-------|--------|-------------|
| `/api/auth/me` | GET | Current user info `{ok,user:{username,display_name,groups}}` |
| `/api/auth/me/apps` | GET | Registered apps shown in nav (no config/secrets) |
| `/api/auth/me/settings` | GET | Per-user settings `{theme,language,files_view,notes_default_share,notes_default_folder}` |
| `/api/auth/me/settings` | PATCH | Partial update of any settings fields; returns updated settings |
| `/api/auth/logout` | POST | Destroy session |
| `/api/*` | ANY | Proxied to the running app matching `http_prefix` |
| `/apps/*` | ANY | Proxied to the running app matching `ui_prefix`; unauthenticated → `302 /?redirect=…` |

### Admin-Only Endpoints

These routes require the user to be in the `admin` group (or an admin token).

#### System & Onboarding

| Route | Method | Description |
|-------|--------|-------------|
| `/admin` | GET | Operations SPA page |
| `/api/core/status` | GET | Framework version + available apps (including `not_configured`) |
| `/api/core/onboarding` | GET | Setup wizard status — `{"completed": bool}` |
| `/api/core/onboarding/complete` | POST | Mark onboarding complete (`[onboarding] completed = true`) |
| `/api/core/framework/config` | GET | Framework settings (`http_token_set` boolean, not the token) |
| `/api/core/framework/config` | PUT | Save `[framework]` — body `{http_addr, web_root, log_level, http_token?}` (omit `http_token` to keep existing; restart to apply) |
| `/api/core/config/export` | GET | Export TOML (users incl. password hashes, groups, API keys with raw key omitted, shares/grants/spaces) |
| `/api/core/events` | GET | SSE stream of all bus messages (`{id,source,topic,payload,ts}`) |
| `/api/core/logs/events` | GET | Query persisted bus events — `since`, `until`, `before_id`, `limit` (1–1000, default 200), `topic`, `source`, `q` → `{events:[{id,ts,source,topic,payload}],has_more,next_before_id}` |
| `/api/core/logs/server` | GET | Query persisted server log — `since`, `until`, `before` (cursor), `limit` (1–1000, default 200), `level`, `q` → `{lines:[{ts,level,target,message,raw}],has_more,next_cursor}` |

#### App Management

| Route | Method | Description |
|-------|--------|-------------|
| `/api/core/apps` | GET | List available apps (registered + unconfigured catalog entries) |
| `/api/core/apps/:name` | GET | Single app info (works for unconfigured catalog apps) |
| `/api/core/apps/:name/config` | PUT | Update app config — body `{"toml": "..."}` (restart to apply) |
| `/api/core/apps/:name/config` | DELETE | Remove `[apps.<name>]`, stop/remove its slot |
| `/api/core/apps/:name/start` | POST | Start a stopped/failed app, or register+start a configured catalog app |
| `/api/core/apps/:name/stop` | POST | Stop a running app |
| `/api/core/apps/:name/restart` | POST | Restart an app (300 ms pause), or start an unregistered configured catalog app |

#### Shares, Spaces & Folders

| Route | Method | Description |
|-------|--------|-------------|
| `/api/core/spaces` | GET | List allowed base directories — `{"base_dirs": [...]}` |
| `/api/core/spaces` | PUT | Replace `[spaces] base_dirs` — body `{"base_dirs": [...]}` |
| `/api/core/shares` | GET | List configured shares — `{"shares": [...]}` |
| `/api/core/shares` | POST | Create/adopt share — body `{"name", "path", "adopt_id?"}` |
| `/api/core/shares/:id` | DELETE | Delete share by id or name (data files retained) |
| `/api/core/shares/:id/folders` | GET | List nested folders inside a share safely |

Additional share/grant management used by the UI lives under File Browser:
`GET /api/filebrowser/spaces-defs`, `POST /api/filebrowser/spaces`,
`POST /api/filebrowser/spaces/:id/adopt`,
`DELETE /api/filebrowser/spaces/:id`, and
`GET/POST/DELETE /api/filebrowser/space-grants` (see [FileBrowser API](#filebrowser-api)).

#### User Management

| Route | Method | Description |
|-------|--------|-------------|
| `/api/core/users` | GET | List users (with groups) |
| `/api/core/users` | POST | Create user — body `{"username", "password", "display_name?", "groups?"}` (`groups` defaults to `["user"]`) |
| `/api/core/users/:username` | PUT | Update user — body `{"display_name?", "password?"}` |
| `/api/core/users/:username` | DELETE | Delete user (removes grants, reassigns owned shares to admin, clears client bindings, emits `core.user.deleted`) |

#### Group Management

| Route | Method | Description |
|-------|--------|-------------|
| `/api/core/groups` | GET | List all groups |
| `/api/core/groups` | POST | Create group — body `{"name", "description?", "members?"}` |
| `/api/core/groups/:name` | DELETE | Delete group (built-in groups cannot be deleted; removes group grants) |
| `/api/core/groups/:name/members/:username` | POST | Add member to group |
| `/api/core/groups/:name/members/:username` | DELETE | Remove member from group |

#### API Key Management

| Route | Method | Description |
|-------|--------|-------------|
| `/api/core/apikeys` | GET | List API keys (raw key values are not returned) |
| `/api/core/apikeys` | POST | Create API key — body `{"name", "as_user", "expires_ms?"}`; raw `key` returned once |
| `/api/core/apikeys/:name` | DELETE | Revoke API key |

### FilesSync API

All routes are under `/api/filesync` and require authentication. Share-scoped
routes select a share with `?share=<id-or-name>` or `x-bytehive-share`; if
omitted, the only configured share is used (otherwise 400).

| Route | Method | Description |
|-------|--------|-------------|
| `/api/filesync/status` | GET | Mode, node ID, per-share/client counts/status/roles/holds, TLS info, pending approvals, exclusions (`/` aliases it) |
| `/api/filesync/manifest` | GET | ACL-filtered manifest (`?share=&prefix=&limit=&cursor=`) |
| `/api/filesync/rescan` | POST | Trigger a manual rescan of a share (requires editor at share root) |
| `/api/filesync/known-clients` | GET | List known clients incl. `bound_user`/`requested_user` *(admin, server mode)* |
| `/api/filesync/known-clients/:fp/approve` | POST | Approve client; optional body `{"bound_user": "user"\|null}` (omitted defaults to `requested_user`) *(admin, server mode)* |
| `/api/filesync/known-clients/:fp/reject` | POST | Reject client *(admin, server mode)* |
| `/api/filesync/known-clients/:fp/label` | POST | Set client label — body `{"label": "..."}` *(admin, server mode)* |
| `/api/filesync/known-clients/:fp` | DELETE | Remove known client *(admin, server mode)* |
| `/api/filesync/client-requests` | POST | Request approval for this device — body `{"fingerprint", "node_id"}` (any authenticated user, server mode only) |
| `/api/filesync/shares/:name/adopt` | POST | Request explicit Adopt for a client share binding *(client mode)* |
| `/api/filesync/shares/:name/retry` | POST | Retry a client share binding *(client mode)* |
| `/api/filesync/spaces/:id/holds` | GET | List active delete holds *(admin, server mode)* |
| `/api/filesync/spaces/:id/holds/:hold_id` | POST | Resolve hold — body `{"decision":"confirm"\|"discard"}` *(admin, server mode)* |
| `/api/filesync/trash` | GET | List visible trash entries for `?share=` |
| `/api/filesync/trash/:id/restore` | POST | Restore entry (optional `{"dest":"path"}`) |
| `/api/filesync/trash/:id` | DELETE | Purge one entry |
| `/api/filesync/trash` | DELETE | Empty share trash |
| `/api/filesync/trash/purge-expired` | POST | Purge expired trash entries |

### FileBrowser API

All routes are under `/api/filebrowser` and require authentication. Share-scoped
routes accept `?share=`/`x-bytehive-share`; otherwise the single accessible (or
single configured) share is used. With no shares configured, share-scoped
endpoints return `409 {"error":"no shares configured"}`. Public links are
handled by `GET/POST /s/:token` (internally `/api/filebrowser/s/:token`).

| Route | Method | Description |
|-------|--------|-------------|
| `/api/filebrowser/status` | GET | `{root, share_count, max_upload_mb, allow_delete}`; `root` is first configured share path or `""`; `share_count` counts active public links |
| `/api/filebrowser/spaces-defs` | GET | Visible shares with caller `role` and effective `regions` |
| `/api/filebrowser/spaces` | POST | Create/adopt share (admin) — body `{name, path, adopt_id?}` |
| `/api/filebrowser/spaces/:id/adopt` | POST | Adopt existing marker (admin) |
| `/api/filebrowser/spaces/:id` | DELETE | Delete share (admin or owner; files kept) |
| `/api/filebrowser/space-grants` | GET | List grants for `?share_id=` (admin or owner) |
| `/api/filebrowser/space-grants` | POST | Add grant — body `{share_id, principal_type, principal, role, prefix}` (admin or owner) |
| `/api/filebrowser/space-grants` | DELETE | Remove grant — params/body `share_id`, `principal_type`, `principal`, `prefix` (admin or owner) |
| `/api/filebrowser/principals` | GET | Users/groups picker (admin or share owner) |
| `/api/filebrowser/ls` | GET | Directory listing — `?path=<dir>` |
| `/api/filebrowser/download` | GET | Download file or directory as ZIP — `?path=<path>` (ACL-filtered) |
| `/api/filebrowser/download-zip` | POST | Download selected paths as ZIP — body `{"paths":[...]}` |
| `/api/filebrowser/upload` | POST | Upload file — `?dir=<dir>&name=<filename>` (raw body) |
| `/api/filebrowser/mkdir` | POST | Create directory — body `{"path": "new/dir"}` |
| `/api/filebrowser/delete` | DELETE | Move file/dir to trash — `?path=<path>` (requires `allow_delete` and editor) |
| `/api/filebrowser/batch-delete` | POST | Move multiple paths to trash — body `{"paths":[...]}` (max 500) |
| `/api/filebrowser/rename` | POST | Rename — body `{"from": "old", "to": "new"}` |
| `/api/filebrowser/copy` | POST | Copy — body `{"from": "src", "to": "dst"}` |
| `/api/filebrowser/batch-copy` | POST | Copy many — body `{"copies":[{from,to}]}` or `{"paths":[...], "dest_dir":"..."}` |
| `/api/filebrowser/read` | GET | Read text file — `?path=<file>&force=<bool>` (2 MB max) |
| `/api/filebrowser/write` | POST | Write text file — body `{"path", "content", "force?"}` |
| `/api/filebrowser/detect` | GET | Detect file type — `?path=<file>` |
| `/api/filebrowser/search` | GET | Filename search — `?path=<root>&q=<query>&max_results=<n>` |
| `/api/filebrowser/preview` | GET | Inline preview — `?path=<file>` |
| `/api/filebrowser/thumb` | GET | Thumbnail (delegates to preview) — `?path=<file>` |
| `/api/filebrowser/share` | POST | Create public link — body `{"share","prefix","password?","expires_hours?"}` |
| `/api/filebrowser/batch-share` | POST | Create one link per path — body `{"share","paths":[...],"password?","expires_hours?"}` |
| `/api/filebrowser/shares` | GET | List active public links (redacted) |
| `/api/filebrowser/share` | DELETE | Revoke link — `?token=<token>` (creator or admin) |
| `/api/filebrowser/trash` | GET | List visible trash entries |
| `/api/filebrowser/trash/:id/restore` | POST | Restore entry (optional body `{"dest":"path"}`) |
| `/api/filebrowser/trash/:id` | DELETE | Purge one trash entry |
| `/api/filebrowser/trash` | DELETE | Empty share trash (owner/admin) |
| `/api/filebrowser/trash/purge-expired` | POST | Purge expired trash entries (owner/admin) |

### Notes API

All routes are under `/api/notes` and require an authenticated user. Share-backed mode enforces the caller's share ACL; local mode stores notes in `<config_dir>/notes.json` (any signed-in user can edit).

| Route | Method | Description |
|-------|--------|-------------|
| `/api/notes/list` | GET | List notes/folders — `?prefix=` |
| `/api/notes/read` | GET | Read a note — `?path=` |
| `/api/notes/search` | GET | Search notes — `?q=` |
| `/api/notes/write` | POST | Create/update note — body `{"path","content","base_hash?","action_ms?"}` (`base_hash` enables optimistic concurrency; stale → 409) |
| `/api/notes/mkdir` | POST | Create folder — body `{"path"}` |
| `/api/notes/rename` | POST | Rename note/folder — body `{"path","name","action_ms?"}` |
| `/api/notes/delete` | DELETE | Delete note/folder — `?path=` |

---

## FilesSync

FilesSync provides real-time, bidirectional file synchronization between a
server and one or more clients using mutual TLS 1.3 authentication. See
[`crates/filesync/README.md`](../crates/filesync/README.md) for protocol and
internals.

### Server Mode

Configure the server to serve the framework's ShareStore shares:

```toml
[spaces]
base_dirs = ["/srv/bytehive"]

[[shares]]
id    = "550e8400-e29b-41d4-a716-446655440001"
name  = "Docs"
path  = "/srv/bytehive/docs"
owner = "admin"

[apps.filesync]
mode      = "server"
bind_addr = "0.0.0.0:7878"
```

There is **no single-root mode**: server shares are the `[[shares]]` entries
(normally created by the setup wizard or share API); create at least one share
under a configured `[spaces].base_dirs` entry so clients have something to
sync. App-level single-root keys are ignored.

The server authenticates clients using **mutual TLS certificates** and binds
approved client fingerprints to framework users. New clients must be approved
via the known-clients system before binding a share, and a bound user must
have read access through the share ACL. New shares are picked up live on
`share.created`; deleted shares stop their engine on `share.deleted`.

### Client Mode

Configure a client to connect to a remote server with one or more client share
bindings:

```toml
[apps.filesync]
mode = "client"

[[apps.filesync.shares]]
name        = "Docs"
server_addr = "192.168.1.10:7878"
local       = "/home/alice/cloud"
share_id    = ""       # cached automatically after first bind
adopt       = false    # explicit adopt for missing/mismatched local marker
```

Client mode requires at least one `[[apps.filesync.shares]]` entry. Each
binding needs a unique valid share name, a `server_addr` (`host:port`), and an
absolute, non-symlink, non-overlapping local directory. `share_id` is normally
left empty and filled in after the first bind; a non-empty cached id that the
server no longer recognizes is a hard error (use Retry after fixing config).
`adopt` is an explicit opt-in for adopting an existing local folder whose
marker is missing or stale; it quarantines old local sync metadata and binds
to the server share.

On first connection, the client **pins the server's certificate fingerprint**
(TOFU) in `<config_dir>/filesync/known_servers.toml`. Subsequent connections
must present the same fingerprint.

### Client Approval & Device Requests

When a new client connects for the first time, its certificate fingerprint
(BLAKE3 of the DER, 64 hex chars) is registered as **pending**. The pending
client receives `ApprovalPending` and retries every **30 seconds** until
allowed/rejected. Rejected clients receive `Rejected { code: Forbidden }` and
retry after **300 seconds**.

Manage clients through Operations → Security → Known Clients or the API:

| Action | API Call |
|--------|----------|
| View all clients | `GET /api/filesync/known-clients` |
| Approve a client | `POST /api/filesync/known-clients/{fingerprint}/approve` — optional body `{"bound_user": "alice"}`; omitted defaults to stored `requested_user`; explicit `null` clears |
| Reject a client | `POST /api/filesync/known-clients/{fingerprint}/reject` |
| Label a client | `POST /api/filesync/known-clients/{fingerprint}/label` — body `{"label": "My Laptop"}` |
| Remove a client | `DELETE /api/filesync/known-clients/{fingerprint}` |

Approval requires a `bound_user` (or a `requested_user` to default from) before
the client can bind a share; the bound user's current groups/grants determine
share access. `GET /known-clients` includes `bound_user` and `requested_user`.

A signed-in user can request approval for their own device without admin
rights:

```bash
curl -X POST -H "Authorization: Bearer <user-key>" \
  -H "Content-Type: application/json" \
  -d '{"fingerprint":"<64-hex-b3>","node_id":"my-laptop"}' \
  http://localhost:9000/api/filesync/client-requests
```

This creates/updates a **pending** client record with
`requested_user = caller's username`, returning
`{ok,status,requested_user,bound_user}`. An admin still approves it. (The
standalone GUI uses this flow.) Server mode only; allowed/rejected records are
returned unchanged.

**Example — approving a client:**

```bash
# List clients
curl -H "Authorization: Bearer <admin-key>" \
  http://localhost:9000/api/filesync/known-clients

# Approve and bind to a user
curl -X POST -H "Authorization: Bearer <admin-key>" \
  -H "Content-Type: application/json" \
  -d '{"bound_user":"alice"}' \
  http://localhost:9000/api/filesync/known-clients/<64-hex-fp>/approve

# Label it
curl -X POST -H "Authorization: Bearer <admin-key>" \
  -H "Content-Type: application/json" \
  -d '{"label": "Office Desktop"}' \
  http://localhost:9000/api/filesync/known-clients/<64-hex-fp>/label
```

### Standalone GUI (`filesync-gui`)

For a lightweight desktop client without the full framework:

```bash
./filesync-gui
```

It uses its own config at
`<platform config dir>/bytehive-filesync/config.toml`
(`~/.config/bytehive-filesync/config.toml` on Linux) and does **not** read the
framework `config.toml` or `client_config.toml`:

```toml
# Optional: server web address used by the wizard (login, share discovery,
# device approval). Can be changed later in Settings.
server_url = "http://192.168.1.10:9000"

[[shares]]
name        = "Docs"
server_addr = "192.168.1.10:7878"
local       = "/home/alice/cloud"
share_id    = ""        # cached after first bind
adopt       = false

exclude_patterns = ["*.log", "build/**"]
exclude_regex    = ['.*\.(tmp|bak)$']
log_level        = "info"   # error|warn|info|debug|trace
```

- **Load behavior:** missing config → setup wizard; valid config → dashboard;
  invalid/incomplete existing config → Configuration Error screen with Open
  config folder / Retry / Back up & start setup. The existing file is left
  untouched and never auto-overwritten.
- Creates and updates configs atomically, backs up differing files
  (`config.toml.bak`, then timestamped backups), and preserves unknown
  top-level keys.
- **Legacy migration:** a pre-`4b5ac21` config with top-level `server_addr` +
  `sync_root` (+ optional `auth_token`) auto-migrates to a single share named
  `default` with a backup; `auth_token` is dropped.
- **Setup wizard:** Server (Server URL + sync address, auto-derived
  `<host>:7878`) → Login (`POST /api/auth/login`, session cookie kept in
  memory only) → Shares (`GET /api/filebrowser/spaces-defs`; only shares
  visible to the account are shown; empty state asks an administrator/owner
  for access) → Review (client fingerprint from
  `<config dir>/filesync/client.der`, `POST /api/filesync/client-requests`;
  shows pending/allowed/rejected; admin approval is required). **Connect**
  saves the config and opens the dashboard, which shows “Awaiting approval…”
  and retries every **15 seconds** until allowed.
- **Settings** include Server URL, shares (name, server address, local folder,
  cached share id, adopt), exclusion patterns/regexes, log level, and a raw
  TOML editor.
- The dashboard shows per-share status, file tree, conflicts, trash, and
  activity logs; per-share `.bh_filesync` state lives under each local folder.

### Exclusion Patterns

FilesSync supports two mechanisms for excluding files from synchronization.
Both match against **relative paths using forward-slash separators** and are
OR-combined (a file matching any pattern is excluded).

#### Glob Patterns (`exclude_patterns`)

| Pattern | Matches |
|---------|---------|
| `*` | Any characters except `/` |
| `**` | Any characters including `/` (crosses directory boundaries) |
| `?` | Exactly one character except `/` |

```toml
exclude_patterns = ["*.log", "build/**", "**/.cache/**", "**/node_modules/**"]
```

#### Regex Patterns (`exclude_regex`)

Standard regular expressions matched against the relative file path:

```toml
exclude_regex = ['.*\.(tmp|bak)$', '^private/', 'node_modules']
```

#### Built-In Exclusions

The following are **always ignored** regardless of configuration:

- `.bh_filesync`
- `.bh_filesync/**`

(Other common noise such as `**/.DS_Store` or `**/.git/**` must be added to
your config; the sample `config.toml` includes many such patterns.)

### FilesSync Bus Events

Subscribe to real-time events via the SSE stream at `/api/core/events` or view
persisted history/query via `/api/core/logs/events`.

| Topic | When |
|-------|------|
| `filesync.file_changed` | File created or modified |
| `filesync.file_deleted` | File(s) removed |
| `filesync.file_renamed` | File renamed |
| `filesync.conflict_copy` | Conflict side-copy created |
| `filesync.permission_denied` | Server denied write paths |
| `filesync.local_only` | Local-only files kept in read-only regions |
| `filesync.sync_complete` | Client initial sync done |
| `filesync.sync_stats` | After each initial sync (server/client) |
| `filesync.incremental_stats` | After each incremental flush or batch delete |
| `filesync.root_stats` | Periodic heartbeat (every 60 seconds) |
| `filesync.client_joined` | Client completed initial sync *(server)* |
| `security.known_client.pending` | Unknown client connected or device request updated |
| `security.known_client.approved` | Client approved *(admin)* |
| `security.known_client.rejected` | Client rejected *(admin)* |
| `security.known_client.revoked` | Client entry removed *(admin)* |
| `security.known_client.updated` | Client label changed *(admin)* |

Earlier filesync client-approval events were replaced by the canonical
`security.known_client.*` topics. `filesync.client_joined` remains.

---

## FileBrowser

FileBrowser is a full-featured, multi-share web file manager with local access
grants, per-share trash, inline editing/previews, and public links.

### FileBrowser Configuration

```toml
[apps.filebrowser]
max_upload_mb = 200    # Maximum upload size in MiB (default: 200)
allow_delete  = true   # Allow DELETE / batch-delete endpoints (default: true)
```

- File Browser **only** serves framework `[[shares]]`; app-level `root` keys
  are ignored.
- When no shares are configured the app starts but share-scoped endpoints
  return `409 {"error":"no shares configured"}`; once a share exists they work
  immediately (shares are added/removed live). Use the setup wizards or share
  APIs to configure shares.
- Trash expiry honors `[apps.filesync].trash_expiry_days` if positive.
- Public links are persisted in `<config_dir>/filebrowser_links.json` (atomic,
  mode 0600) and pruned of expired/legacy entries at startup and every 5
  minutes.

### Web Interface

Navigate to `http://<host>:<port>/` and open **Files** (or visit
`/apps/filebrowser`, which redirects `302` to `/#files`).

**Features:**

- **Multi-share browsing** with a share/folder tree and switchable grid/list view
- **Upload** files (drag & drop or file picker), **download** files or folders as ZIP, multi-select ZIP download
- **Create, rename, copy, batch copy, delete** files/directories (deletes move to the share trash)
- **Edit** text files with Monaco editor (syntax highlighting for ~75 languages) — read-only on viewer-only paths
- **Preview** images, videos, audio, and PDFs inline
- **Search** filenames recursively (filtered by read access)
- **Share & access** modal for the current folder/share:
  - **Public link** tab: create/revoke public links with optional password and expiry
  - **Local access** tab: view/add/remove user/group viewer/editor grants (admin or share owner)
- **Trash** modal: list, restore, delete forever, empty trash, purge expired
- Paths you cannot write show read-only hints; ACL-filtered listings hide unreadable entries

### Local Access & Grants

Local access is managed with grants through:
- Files → **Share & access** modal → Local access tab
- Operations → Settings → FileSync share row → **Access** button
- APIs: `/api/filebrowser/space-grants` and `/api/filebrowser/principals`

Grant semantics: `share_id`, `principal_type` (`user`|`group`), `principal`,
`role` (`viewer`|`editor`), `prefix` (share-relative, `""` = whole share).
Admin and share owner are implicit editors; longest matching prefix wins;
direct user grant beats group grants at the same prefix; among groups the
highest role wins; anything not granted is denied. Admin/share owner can
manage grants and create/delete/adopt shares. Directory mutations fail with
409 when a descendant path has a role below editor.

### Public Share Links

Create a shareable link for any file or folder in an existing share:

```bash
curl -X POST -H "Authorization: Bearer <key>" \
  -H "Content-Type: application/json" \
  -d '{"share":"Docs", "prefix":"documents/report.pdf", "password":"optional", "expires_hours":24}' \
  http://localhost:9000/api/filebrowser/share
```

The response includes `token`, `url` (`/s/<32-hex-token>`), and the redacted
link object. Requirements and behavior:

- Targets must resolve inside an existing `ShareDef`; caller needs `editor`
  access on the target path (or admin/owner).
- Optional password (hashed with Argon2id; never returned by the API, kept in
  `filebrowser_links.json` so links survive restarts) and optional
  `expires_hours`.
- Links are persisted server-side; expired and legacy links are pruned on
  startup and every 5 minutes.
- `/s/<token>` requires no login. Password-protected links show a password
  page (`POST` verifies; 5 failures / 15 min per token → 429). Successful
  access serves a read-only file download or an ACL-filtered ZIP for
  directories.
- Access re-checks the link **creator's current role** on the share; revoked
  grants stop access, and the page shows an error if the share/link is gone.
- Only the creator or an admin can revoke a link (`DELETE
  /api/filebrowser/share?token=...`). Download counts are tracked and
  persisted best-effort.
- `POST /api/filebrowser/batch-share` creates one link per path (max 100).

### Trash

Deleting files/folders moves them into the per-share trash at
`<share>/.bh_filesync/trash/` with an `index.json` (`original_path`,
`deleted_at_ms`, `size`, `is_dir`, `deleted_by`). Deleting requires editor
access (`allow_delete` must be true). Trash is viewable in Files → **Trash**
or via APIs:

- `GET /api/filebrowser/trash` (viewers see nothing; editors see entries whose original path they can edit)
- `POST /api/filebrowser/trash/:id/restore` (optional `{"dest":"path"}`; requires editor on target)
- `DELETE /api/filebrowser/trash/:id` (requires editor on the entry's path)
- `DELETE /api/filebrowser/trash` and `POST /api/filebrowser/trash/purge-expired` (owner/admin)
- FileSync also has per-share trash APIs (`/api/filesync/trash*`) and moves its own deletions to the same `.bh_filesync/trash` layout.
- `[apps.filesync].trash_expiry_days` selects automatic expiration (0/omitted = keep forever). The Operations → Delete Holds tab handles large delete bursts held for review (confirm purges held paths; release keeps files).

---

## Notes

Notes stores Markdown `.md` files in a folder inside a configured share, or in
a local JSON fallback (`<config_dir>/notes.json`) when `[apps.notes].share_id`
is empty. Share-backed mode enforces the caller's ShareStore ACL; local JSON
mode has no share ACL (any signed-in user can edit). Notes are available at
`/apps/notes` (`notes.html`) and in the SPA Notes view; API routes are under
`/api/notes` (see [Notes API](#notes-api)). Events: `notes.created`,
`notes.updated`, `notes.deleted`, `notes.renamed`.

---

## Deployment

### Deploying as a Sync Server

1. **Build** the binary:

   ```bash
   cargo build --release
   ```

2. **Start** ByteHive with an empty or minimal `config.toml` (`[framework]`
   such as `http_addr = "0.0.0.0:9000"` is enough; app sections are optional
   and can be created by the wizard).

3. **Start** the server:

   ```bash
   ./bytehive --config config.toml
   ```

4. **Complete first-run setup** at `http://<host>:9000/` → `/setup`. Set the
   admin password, then in the onboarding wizard choose apps, add at least one
   FileSync server share (name + folder path under an allowed base directory),
   configure File Browser (serves those shares; no root field; at least one
   server share required) and Notes as needed, then finish and start them. The
   wizard writes `[apps.*]`, `[spaces]`, and `[[shares]]` to `config.toml`.

5. **Create an API key** in Operations → Security → API Keys (admin panel at
   `http://<host>:9000/admin`). Bind API keys to an `as_user` in the `admin`
   group when they need admin API access.

6. On each **client machine**, configure a framework client or the standalone
   GUI (see below). Approve the client's certificate fingerprint in Operations
   → Security → Known Clients and bind it to a user with share access.

### Deploying Clients

#### Framework Client

Run another ByteHive instance with a client configuration. This gives you the
web UI on the client machine as well:

```toml
[framework]
http_addr = "0.0.0.0:9001"
log_level = "info"

[apps.filesync]
mode = "client"

[[apps.filesync.shares]]
name        = "Docs"
server_addr = "192.168.1.10:7878"
local       = "/home/alice/cloud"
share_id    = ""
adopt       = false
```

```bash
./bytehive --config client-config.toml
```

After starting, the client connects and its BLAKE3 certificate fingerprint
appears as "pending" on the server. Approve it via Known Clients (and ensure a
`bound_user` with share access is set) before synchronization begins.

#### Standalone GUI Client

See [Standalone GUI (`filesync-gui`)](#standalone-gui-filesync-gui). It has its
own config under `~/.config/bytehive-filesync/config.toml`, a system-tray
icon, and does **not** require the framework to be running on the client.

---

## Common Workflows

### Creating a User via API

```bash
curl -X POST -H "Authorization: Bearer <admin-api-key>" \
  -H "Content-Type: application/json" \
  -d '{"username": "bob", "password": "secure-pass-123", "display_name": "Bob", "groups": ["user"]}' \
  http://localhost:9000/api/core/users
```

### Creating a Share and Granting Access

```bash
# Create a share under a configured base_dir
curl -X POST -H "Authorization: Bearer <admin-api-key>" \
  -H "Content-Type: application/json" \
  -d '{"name": "Docs", "path": "/srv/bytehive/docs"}' \
  http://localhost:9000/api/core/shares

# Grant bob editor access on the whole share (use the returned share id)
curl -X POST -H "Authorization: Bearer <admin-api-key>" \
  -H "Content-Type: application/json" \
  -d '{"share_id":"<id>","principal_type":"user","principal":"bob","role":"editor","prefix":""}' \
  http://localhost:9000/api/filebrowser/space-grants
```

### Uploading a File via API

```bash
curl -X POST -H "Authorization: Bearer <api-key>" \
  --data-binary @report.pdf \
  "http://localhost:9000/api/filebrowser/upload?share=Docs&dir=documents&name=report.pdf"
```

### Downloading a Directory as ZIP

```bash
curl -H "Authorization: Bearer <api-key>" \
  -o backup.zip \
  "http://localhost:9000/api/filebrowser/download?share=Docs&path=documents"
```

### Monitoring Events via SSE

```bash
curl -N -H "Authorization: Bearer <admin-api-key>" \
  http://localhost:9000/api/core/events
```

This opens a streaming connection emitting server-sent events for all bus
messages including file changes, sync completions, client approval requests,
and audited admin mutations.

### Querying Log History

```bash
# Last 24h of bus events
curl -H "Authorization: Bearer <admin-api-key>" \
  "http://localhost:9000/api/core/logs/events?since=$(($(date +%s%3N)-86400000))&limit=100"

# Server log lines at warn+ matching a term
curl -H "Authorization: Bearer <admin-api-key>" \
  "http://localhost:9000/api/core/logs/server?level=warn&q=client&limit=100"
```

### Exporting the Configuration

```bash
curl -H "Authorization: Bearer <admin-api-key>" \
  http://localhost:9000/api/core/config/export
```

Returns TOML with users (including password hashes), groups, shares, grants
and spaces; raw API key values are intentionally omitted.
