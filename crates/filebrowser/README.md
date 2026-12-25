# 🗂 bytehive-filebrowser

**Web file browser — browse, upload, download, share and manage access across
configured shares.**

`bytehive-filebrowser` is a self-contained ByteHive application that provides
a multi-share web file manager with local access grants, per-share trash,
inline editing/previews, and password-protected public share links.

| | |
|---|---|
| **Crate** | `bytehive-filebrowser` |
| **Version** | 0.1.0 |
| **Edition** | Rust 2021 |
| **Nav label** | Files |
| **Nav icon** | 🗂 (U+1F5C2) |

## Dependencies

| Crate | Purpose |
|---|---|
| `bytehive-core` | Framework integration, `ShareStore` ACL, `TrashManager`, shared Argon2id helper, rate-limit primitives |
| `serde` / `serde_json` | Serialization |
| `parking_lot` | `RwLock` for public links, caches, and share state |
| `log` | Logging |
| `uuid` 1 (v4) | Share token generation |
| `blake3` 1 | Content hashes for editor conflict detection |
| `zip` 2 | Directory download as ZIP |
| `tempfile` 3 | ZIP spooling and tests |
| `insta` | *(dev only)* Snapshots |

---

## App Manifest

| Field | Value |
|---|---|
| `name` | `filebrowser` |
| `version` | Read from `CARGO_PKG_VERSION` (0.1.0) |
| `description` | *Web file browser — browse, upload, download and share files.* |
| `http_prefix` | `/api/filebrowser` |
| `ui_prefix` | `/apps/filebrowser` |
| `nav_label` | Files |
| `nav_icon` | 🗂 |
| `show_in_nav` | `true` |
| `subscriptions` | `core.user.created`, `core.user.deleted`, `filesync.file_deleted`, `filesync.file_renamed`, `notes.deleted`, `notes.renamed` |
| `publishes` | `security.share.created`, `security.share.revoked`, `share.created`, `share.deleted`, `grant_added`, `grant_revoked`, `filebrowser.upload`, `filebrowser.download`, `filebrowser.mkdir`, `filebrowser.delete`, `filebrowser.rename`, `filebrowser.write`, `filebrowser.copy`, `filebrowser.restore` |

---

## Configuration

All configuration lives under the `[apps.filebrowser]` table:

```toml
[apps.filebrowser]
max_upload_mb = 200     # default 200
allow_delete  = true    # default true
```

The old single-root keys (`root` in `[apps.filebrowser]` / `[apps.filesync]`)
are no longer read; unknown keys are ignored harmlessly by
deserialization. File Browser exclusively serves the framework `ShareStore`
configured via `[[shares]]` (the same shares served by a server-mode Filesync
and selectable by Notes). With no shares configured the app still starts, but
share-scoped endpoints return **409** `{"error":"no shares configured"}` until
at least one share exists. Trash expiry honors
`[apps.filesync].trash_expiry_days` (if set).

### No-share startup

`FileBrowserApp::start` succeeds even when no shares are configured (so the
app can start before shares are created or live-reloaded). Share-scoped
endpoints (`/ls`, `/download`, `/upload`, `/delete`, `/share`, trash, etc.)
return HTTP **409** with `{"error":"no shares configured"}`. `/status` reports
`{"root":"", ...}`, `/spaces-defs` returns `{"shares":[]}`, and
share-management endpoints (`/spaces`, `/space-grants`, `/principals`) keep
working.

---

## Runtime State

| Field | Type | Notes |
|---|---|---|
| `max_upload_bytes` | `u64` | `max_upload_mb * 1024 * 1024` |
| `allow_delete` | `bool` | Whether DELETE / batch-delete endpoints are enabled |
| `shares` | `Arc<RwLock<HashMap<String, PublicLink>>>` | Persisted public download links |
| `share_store` | `Arc<ShareStore>` | Configured share definitions and ACL grants |
| `dir_size_cache` | `Arc<RwLock<HashMap<PathBuf, CachedDirSize>>>` | Non-blocking directory size cache |
| `trash_managers` | per-share `TrashManager` | One trash root under each share (shared per-root index lock) |
| `password_limiter` | `AttemptLimiter` | Public-link password brute-force limiter (`token|client_ip`) |
| `write_locks` | `Mutex<HashMap<String, Arc<Mutex<()>>>>` | Per-(share, path) locks serializing editor writes, upload overwrite, rename, delete/batch-delete, and trash restore |

Public download links are persisted to `<config_dir>/filebrowser_links.json`
(atomic temp-file + rename, mode `0600` on Unix, write failures roll back the
in-memory mutation) and reloaded on start. Expired links and links without a
`share_id` are pruned, legacy mismatched `prefix`/`path` values are
canonicalized when safe, and legacy creator identities are reconciled against
the user store (unresolvable creators are removed; label links shadowed by a
real user are removed). A **garbage-collection thread** runs every **300
seconds** (5 minutes), removes expired/legacy links and persists the result.
Trash is managed per share, each with its own `TrashManager` rooted at the
share directory (`.bh_filesync/trash`); all managers for the same root share
one index lock so File Browser, FileSync and Notes do not lose index updates,
and a corrupt index is preserved as `index.corrupt-<unix_ms>.json` before being
treated as empty. Cross-device trash fallback copies stream via
`SafeRoot::copy_file_atomic` and recursively verify copied bytes before
removing the source. When `[apps.filesync].trash_expiry_days` is positive, an
hourly thread purges expired trash entries per share.

On start, an optional background scan warms the directory-size cache for every
share root; missing folder sizes are filled lazily by `ls` requests.

---

## Authentication & Authorization

All API requests must be authenticated by the framework proxy. The app reads
the authenticated context from `req.auth` (or falls back to the headers
`x-bytehive-user` and `x-bytehive-role` in direct/test calls). Access is then
evaluated per share and per path through the shared `ShareStore`:

- **admin** group members and the **share owner** are implicit **editors**.
- Otherwise grants matching the user or any of their groups apply:
  longest matching prefix wins; at the same prefix a direct user grant beats
  group grants; among group grants the highest role wins.
- `viewer` = read; `editor` = read + write; anything not granted is implicitly
  denied (there is no explicit deny grant).

Share selection for share-scoped endpoints:

1. `share` query parameter, or `x-bytehive-share` / `share` header.
2. Otherwise, if exactly one share is accessible to the caller, it is used.
3. If only one share exists in total, it is used.
4. Otherwise the request fails with `404 {"error":"share parameter required"}`.

Unknown shares return 404. Directory mutations require editor access at the
path and are refused with 409 if a descendant path has a role below editor
(the "no partial" rule). Mutations also respect `allow_delete` where relevant.
Renames move grant prefixes; deletes revoke grant prefixes under the deleted
path. Delete/share-prune revocation persistence failures return **500**: files
remain in trash, links are fail-closed revoked in memory, and grants remain
unchanged on `ShareStore` errors; external-event link persistence failures are
logged with links left fail-closed revoked.

The framework HTTP server is same-origin only (no CORS). Session cookies or
`Authorization: Bearer` credentials are handled upstream; this app consumes
the resulting `req.auth`/headers.

### UI routes (no auth required)

| Path | Description |
|---|---|
| `GET /apps/filebrowser`, `GET /apps/filebrowser/*` | `302` redirect to `/#files` (legacy HTML UI removed) |
| `/s/{token}` | Public link access page (password form if protected) |

The core server forwards `/s/{token}` to the app's internal
`/api/filebrowser/s/{token}` handler without authentication.

---

## HTTP API Reference

All API routes are served under the prefix `/api/filebrowser`.

### `GET /status`

Returns high-level status information.

```json
{
  "root": "/first/configured/share",
  "share_count": 3,
  "max_upload_mb": 200,
  "allow_delete": true
}
```

`root` is the first configured share path (or `""` when no shares are
configured). `share_count` counts active (non-expired) public links.

### `GET /spaces-defs`

Lists the shares visible to the authenticated caller:

```json
{
  "shares": [
    {
      "id": "…",
      "share_id": "…",
      "name": "Docs",
      "path": "/srv/bytehive/docs",
      "owner": "admin",
      "role": "editor",
      "regions": [{ "prefix": "", "role": "editor" }]
    }
  ]
}
```

Admins/owners get `regions: [{"prefix":"","role":"editor"}]`; other callers
receive their effective grant regions (longest prefix first) and only shares
with at least read access.

### `GET /principals`

Authenticated principals picker used by share owners. Allowed for admins or
users owning at least one share; others receive `403`. Returns
`{"users":[{"username","display_name"}],"groups":[{"name","description"}]}`
from the auth user store.

### `GET /space-grants?share_id=…`

Lists grants for a share (`admin` or share owner only).

```json
{
  "share_id": "…",
  "grants": [
    {
      "share_id": "…",
      "principal_type": "user",
      "principal": "alice",
      "role": "viewer",
      "prefix": "docs"
    }
  ]
}
```

### `POST /space-grants`

Adds a grant (`admin` or share owner). Body:

```json
{
  "share_id": "…",
  "principal_type": "user",
  "principal": "alice",
  "role": "viewer",
  "prefix": "docs"
}
```

`principal_type` is `"user"` or `"group"`; `principal` is a username/group
name; `role` is `"viewer"` or `"editor"`; `prefix` is a share-relative path
(`""` = whole share). Publishes **`grant_added`** with
`{actor, share_id, principal_type, principal, role, prefix}` and writes an
`audit`-target log line. Response: `{"ok":true,"grant":{...}}`. Grant prefixes
follow renames and are removed by deletes (from File Browser handlers and
external FileSync/Notes events).

### `DELETE /space-grants`

Removes a grant (`admin` or share owner). Parameters may be query or JSON body
fields: `share_id`, `principal_type`, `principal`, `prefix`. Publishes
**`grant_revoked`** and writes an audit log line. Response:
`{"ok":true,"grant":{...}}`.

### `POST /spaces`

Creates or adopts a share definition (admin only). Body:
`{"name","path","adopt_id?"}`. Publishes **`share.created`** and writes an
audit log line. Response: `{"ok":true,"share":{...}}`.

### `POST /spaces/:id/adopt`

Adopts an existing share marker (admin only). Optional body `{"name","path"}`
(path defaults to the configured share path or query `path`). Publishes
`share.created`.

### `DELETE /spaces/:id`

Deletes a share definition by id or name (admin or share owner). Removes the
marker, grants, and the share's public links; data files are kept. Returns
**500** if pruning/persisting the share's links fails (links stay revoked in
memory). Publishes **`share.deleted`**. Response: `{"ok":true,"share":{...}}`.

### `GET /ls`

List directory contents.

| Query param | Default | Description |
|---|---|---|
| `path` | `""` | Relative path inside share |
| `share` | auto | Share id or name |

Entries are sorted **directories first**, then alphabetically by name.
Symlinks and `.bh_filesync` are hidden, and entries the caller cannot read are
omitted.

```json
{
  "path": "documents",
  "entries": [
    {
      "name": "notes",
      "path": "documents/notes",
      "is_dir": true,
      "size": 4096,
      "total_size": 4096,
      "file_count": 3,
      "size_pending": false,
      "mtime": 1700000000,
      "ext": null
    },
    {
      "name": "readme.md",
      "path": "documents/readme.md",
      "is_dir": false,
      "size": 1234,
      "total_size": 1234,
      "file_count": 1,
      "size_pending": false,
      "mtime": 1700000000,
      "ext": "md"
    }
  ]
}
```

For directories, `size`/`total_size` come from the size cache; a cold cache
reports zeros with `size_pending: true` and fills the cache asynchronously.

### `GET /download`

Download a file or directory.

| Query param | Required | Description |
|---|---|---|
| `path` | Yes | Relative path inside share |

- **File** — streamed as an attachment with the correct MIME type, safe
  `Content-Disposition` (sanitized quoted fallback + RFC 5987 `filename*`),
  single HTTP `Range` support (`206`/`416`, `Accept-Ranges: bytes`), and
  `X-Content-Type-Options: nosniff` + `Content-Security-Policy: sandbox`.
- **Directory** — compressed as a ZIP archive (Deflate, spooled to a temp file
  and streamed), filtered to paths the caller can read, and served as an
  attachment. Guarded at 2 GiB uncompressed / 5000 files; the pre-scan applies
  ACL filtering before counting/statting so hidden entries cannot trigger the
  limits or leak counts/sizes.

### `POST /download-zip`

Download multiple selected paths as one streamed ZIP (filtered by read
access). Body: `{"paths": ["a.txt", "docs/"]}`. Returns `application/zip`
with user-content security headers.

### `POST /upload`

Upload a single file.

| Query param | Default | Description |
|---|---|---|
| `dir` | `""` | Target directory (created if missing) |
| `name` | *(required)* | File name (must not contain `/`, `\`, NUL, be `.`/`..`, or be a `.bh_filesync` component name) |

Body is the raw file content; size must be at most `max_upload_bytes`.
Overwriting an existing file requires `allow_delete = true` and moves the old
file to the share trash first; with `allow_delete = false` an existing
destination returns **409**. Upload overwrite is serialized per (share, path)
with editor/rename/delete/restore mutations. Response:
`{"ok":true,"path":"uploads/photo.jpg","size":204800}`. Publishes
**`filebrowser.upload`** and writes an audit log line.

### `POST /mkdir`

Create a directory including intermediate parents. Body:
`{"path":"documents/new-folder"}`. Rejects `.bh_filesync` components. Response:
`{"ok":true,"path":"documents/new-folder"}`. Publishes `filebrowser.mkdir`.

### `DELETE /delete?path=…`

Delete a file or directory. Returns **401** if `allow_delete` is `false`.
Directories are removed recursively. Deletion moves the target into the
share's trash (`.bh_filesync/trash`); it does not erase bytes immediately. A
trash failure returns **500** and preserves the source. If link/grant
revocation persistence fails after the trash move, returns **500**; files stay
trashed, links are fail-closed revoked in memory, and grants remain unchanged
on `ShareStore` error. Responds with `{"ok":true}`. Publishes
`filebrowser.delete` and revokes public links and grant prefixes under the
deleted path. Deleting a directory requires no descendant grant below editor
(409 otherwise).

### `POST /batch-delete`

Delete multiple selected paths (max 500). Body `{"paths":[…]}`. Preflights all
paths and refuses the whole batch with 403/409 if any path is denied or
contains a restricted descendant. Per-path trash failures are reported in
`failed` and leave that source untouched; revocation-persistence failure
returns **500** (files remain trashed, links fail-closed revoked, grants
unchanged on ShareStore error). Returns:
`{"ok":true,"deleted":2,"requested":2,"failed":[]}`. Publishes
`filebrowser.delete` for the batch with `path` (comma-joined requested paths),
`paths` (actually deleted relative paths), `count`, `revoked_links`, and
`revoked_grants`.

### `POST /rename`

Rename or move a file/directory. Body `{"from":"old.txt","to":"new.txt"}`.
Requires write on source and destination and refuses to overwrite an existing
destination with **409** (`RENAME_NOREPLACE`). Serialized per (share, path)
with editor/upload/delete/restore mutations. Moves affected public links and
grant prefixes (with filesystem/link/ACL rollback on failure). Response
`{"ok":true}`. Publishes `filebrowser.rename`.

### `POST /copy`

Copy a file or directory. Body `{"from":"source.txt","to":"destination.txt"}`.
Source must exist; destination must not exist (409 otherwise); directories
copy recursively and files are streamed to a temp file + atomic rename.
Publishes `filebrowser.copy` with `{from, to, path}`.

### `POST /batch-copy`

Copy multiple paths. Two body shapes:

- `{"copies": [{"from":"a","to":"b"}, …]}` for explicit destinations.
- `{"paths": ["a","dir"], "dest_dir": "target-folder"}` to copy each item into
  one directory (created if missing).

Max 500 copies; preflight enforces write access. Returns
`{"ok":true,"copied":[{"from","to"}],"failed":[{"path","error"}]}`. Publishes
one `filebrowser.copy` with `paths` (destinations of successfully copied
entries) and `count` when at least one copy succeeds.

### `GET /read`

Read file contents for the in-browser editor.

| Query param | Required | Description |
|---|---|---|
| `path` | Yes | Relative path inside share |
| `force` | No | `1` or `true` bypasses text-file checks |

Limits: `MAX_READ_BYTES` = **2 MB**; unless `force` is set, non-text files are
rejected. Response:
`{"content":"…","is_binary":false,"hash":"<blake3-hex>","size":42,"language":"rust","path":"src/main.rs","forced":false}`.
For non-UTF-8 content, `content` is `null` and `is_binary` is `true` (the
editor treats the file as read-only).

### `POST /write`

Save file contents from the editor. Body:
`{"path":"src/main.rs","content":"…","base_hash":"<hash>","force":false}`.
Body size must fit `max_upload_bytes`; non-text files need `force: true`.
Existing files require `base_hash` equal to the current content hash. Conflict
inspection streams the existing file in 64 KiB chunks to hash/size and
validate UTF-8 incrementally, retaining `current_content` only when the file
is UTF-8 and ≤2 MiB. Stale or missing hashes return **409** conflict JSON with
codes `missing_base_hash`, `hash_mismatch`, or `file_deleted` (plus
`current_hash`, `current_size`, `is_binary`, and `current_content` when
available). Binary (non-UTF-8) files are read-only and return
`binary_read_only`. New files send no `base_hash` (sending one yields
`file_deleted`). Per-(share, path) locks serialize editor saves with upload
overwrite/rename/delete/restore. Response:
`{"ok":true,"path":"src/main.rs","size":34,"hash":"<new-hash>"}`. Publishes
`filebrowser.write`.

### `GET /detect`

Detect whether a file is text or binary.

| Query param | Required | Description |
|---|---|---|
| `path` | Yes | Relative path inside share |

Response includes `is_text`, `by_extension`, `by_content`, `language`, `size`,
`total_size`, `file_count`, `size_pending`, `is_dir`. `is_text =
by_extension || by_content`.

### `GET /search`

Recursive filename search (filename-only, not content).

| Query param | Default | Description |
|---|---|---|
| `path` | `""` | Directory to search within |
| `q` | *(required)* | Case-insensitive substring |
| `max_results` | `200` | Maximum results (capped at **500**) |
| `share` | auto | Share id or name |

Results are ACL-filtered during traversal (before a match counts toward the
limit, so denied paths never hide allowed results). Response:
`{"path":"","query":"readme","results":[…],"truncated":false}`.

### `GET /preview`

Inline file preview (`path` required). Cannot preview directories. Streams
the file with optional single `Range`, `Cache-Control: private, max-age=60`,
the correct MIME type, and user-content security headers
(`X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox`).
HTML, XHTML, SVG, and XML are served with `Content-Disposition: attachment`
instead of inline (SVG is download-only in the UI). Enforces read access.

### `GET /thumb`

Delegates to `handle_preview` — no server-side resizing.

### Trash endpoints

Trash is per share; entries are recorded in
`<share>/.bh_filesync/trash/index.json`. Index updates use a shared per-root
lock across File Browser/FileSync/Notes; a corrupt index is backed up to
`index.corrupt-<unix_ms>.json` before being treated as empty, and failed moves
or index writes return errors while preserving the source. Share-backed Notes
deletes move into the same trash (restorable here).

| Route | Method | Description |
|---|---|---|
| `/trash` | GET | List visible trash entries (`id`, `original_path`, `deleted_at_ms`, `size`, `is_dir`, `deleted_by`) |
| `/trash/:id/restore` | POST | Restore entry; optional body `{"dest": "path"}` |
| `/trash/:id` | DELETE | Permanently purge one entry |
| `/trash` | DELETE | Empty the share trash |
| `/trash/purge-expired` | POST | Purge entries older than `trash_expiry_days` |

Non-privileged callers see only entries whose original path they can edit
(viewers see nothing); restore requires editor access on both the original
path and the destination and is serialized per (share, path) with
editor/upload/rename/delete mutations; empty/purge-expired require admin or
share owner. A successful restore publishes `filebrowser.restore` with
`{path}` (restored relative path).

---

## Share System (Public Links)

Public download links let unauthenticated users download a file or directory
from a configured share. Every public link belongs to an existing `ShareDef`
and points at a non-empty relative `prefix` inside it. (This is distinct from
`[[shares]]`, which are sync roots, and from local access `[[grants]]`.)

### Public link data model

| Field | Type | Notes |
|---|---|---|
| `token` | `String` | UUID v4 with dashes removed (32 hex chars) |
| `share_id` | `String` | Share definition id (empty legacy links are pruned/ignored) |
| `prefix` | `String` | Relative path inside the share targeted by the link |
| `path` | `String` | Same relative target path (wire/legacy field) |
| `is_dir` | `bool` | Whether the target is a directory |
| `name` | `String` | Display name |
| `password_protected` | `bool` | Whether a password is required |
| `password_hash` | `Option<String>` | Argon2id PHC hash persisted to disk, never returned by the API |
| `expires_ms` | `Option<u64>` | Expiry timestamp in milliseconds |
| `created_by` | `String` | Username of the creator (display/compat field) |
| `created_user_id` | `String` | Stable creator identity: user UUID, `label:<username>` for a non-user principal while users exist, or empty for legacy links / setups without a populated user store. Migrated/reconciled on startup and bound lazily for legacy links; label links are invalidated once a real user with that username exists/is created/is deleted |
| `created_ms` | `u64` | Creation timestamp in milliseconds |
| `download_count` | `u64` | Number of successful accesses/downloads |

API responses (`GET /shares`, `POST /share`, batch-share) use a redacted view
that omits `password_hash`; `GET /shares` adds `can_manage: true`. Persistence
lives in `<config_dir>/filebrowser_links.json` so password-protected links keep
working across restarts; write failures roll back the in-memory mutation and
return `500`. Download-count updates persist best-effort.

### Creator identity, listing & maintenance

- Every link is tied to its creator's stable identity (`created_user_id`).
  Legacy links with an empty id are migrated by username at startup; links
  whose creator cannot be resolved are removed. Label links are
  invalidated/revoked once a real user with that username exists, is created,
  or is deleted (`core.user.created` + `core.user.deleted`); startup
  reconciliation removes shadowed label links and unknown creators. Access
  resolves the creator again against the current user store on every request.
- Legacy links with mismatched `prefix`/`path` are canonicalized on load when
  the path is safe; unsafe or differing values fail closed. Listing and access
  require read access on both the served `path` and any non-empty differing
  `prefix`.
- `GET /shares` lists only links the caller can manage: admin, share owner, or
  the link creator, provided the caller still has read access on the target.
  Hidden links are omitted. Each returned link includes `can_manage`.
- `DELETE /share?token=...` is allowed for the creator, share owner, or admin
  (the token is an app-level link selector, not a framework auth credential).
- Links move when their target (or an ancestor) is renamed and are revoked when
  the target is deleted via File Browser handlers or external
  `filesync.file_deleted` / `filesync.file_renamed` /
  `notes.deleted` / `notes.renamed` events. Deleting the creator
  (`core.user.deleted`) revokes their links; label links are also
  revoked/invalidated on `core.user.created` and `core.user.deleted`. Deleting
  a share prunes its links. Delete/share-prune revocation persistence failures
  return 500 (links fail-closed revoked in memory); external-event persistence
  failures are logged with links left revoked.
- Log lines for `/api/filebrowser/s/<token>` redact the token to a short prefix.

### Password hashing & expiry

Passwords are hashed with **Argon2id** via the shared core helper (process-wide
cap of 2 concurrent hashes) and verified in constant time. Failed attempts are
rate-limited per **link token + client IP** (5 attempts / 15 minutes; 429 error
page). Client IP comes from the core-derived `x-bytehive-client-ip` header
(authoritative TCP peer, or trusted-proxy headers only when the peer is
loopback/listed in `BYTEHIVE_TRUSTED_PROXIES`) and falls back to `unknown`.
Expiry is optional (set via `expires_hours` at creation time). A background GC
thread runs every **300 seconds** (5 minutes), removes expired and legacy
links, and persists the pruned set.

### API endpoints

#### `POST /share` — Create a public link

Body:

```json
{
  "share": "Docs",
  "prefix": "documents/report.pdf",
  "password": "s3cret",
  "expires_hours": 24
}
```

`share` and `prefix` are required; the caller needs at least `editor` on the
target path. `password` and `expires_hours` are optional. Response:

```json
{
  "ok": true,
  "token": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "url": "/s/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "share": { "...redacted public link..." }
}
```

Publishes **`security.share.created`** on the bus (plus an `audit` log line)
with `{actor, share_id, prefix, path, name, is_dir, password_protected,
expires_ms}` — never the full token or password.

#### `POST /batch-share` — Create one link per path

Accepts `share` plus `paths: [...]` (max 100), optional `password` and
`expires_hours`. Returns `{"ok":true,"shares":[…],"failed":[…]}` and publishes
`security.share.created` per successful link.

#### `GET /shares` — List manageable active links

Returns non-expired links with a non-empty `share_id` using the redacted view,
filtered to links the caller can manage (creator, share owner, or admin, with
current read access). Returned links include `can_manage: true`.

#### `DELETE /share?token=...` — Revoke a link

The **creator**, **share owner**, or an **admin** can revoke a link. `token`
is an app-level query selector, not framework auth. Persists removal (rolling
back on failure) and publishes **`security.share.revoked`** with
`{actor, token_prefix, share_id, prefix, path}` (only the token prefix).

### Public link access — `/s/{token}`

No authentication required. The root is always resolved from the current
`ShareDef`.

| Method | Behavior |
|---|---|
| `GET` | If password-protected, shows a password page. Otherwise streams the file (single `Range` supported) or an ACL-filtered ZIP (spooled temp file, streamed) for directories. |
| `POST` | Accepts JSON `{ "password": "..." }` or `application/x-www-form-urlencoded` form data (`password=...`); on success serves the target (on failure re-renders the password page with an error). |

- Every access re-resolves the creator's stable identity and current role on
  the share (revoked grants stop access; `none` subtrees stay hidden).
- Access requires read access on the served path and, when a non-empty legacy
  `prefix` differs from `path`, on that prefix too (fail closed). Missing
  creator/link targets serve an error page; unresolvable creator links are
  removed; label links shadowed by a real user are invalid.
- File responses and ZIPs carry `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: sandbox`; downloads use safe `Content-Disposition`
  escaping with RFC 5987 `filename*`.
- Successful access increments `download_count` (persisted best-effort).
- Returns styled **error HTML** if the token is invalid/expired, the share was
  deleted, or the creator can no longer read the target.

---

## File Type Detection

Two complementary strategies determine whether a file is text or binary:

### 1. Extension-based detection

A list of **~75 known text/code extensions** including:

> `txt`, `md`, `rs`, `py`, `js`, `ts`, `json`, `yaml`, `toml`, `go`, `java`,
> `c`, `cpp`, `html`, `css`, `xml`, `sh`, `sql`, `rb`, `php`, `swift`, `kt`,
> `scala`, `r`, `lua`, `vim`, `dockerfile`, `makefile`, and many more.

### 2. Content sniffing

1. Read the first **8 KB** of the file.
2. If any **null byte** (`0x00`) is found, the file is **binary**.
3. Otherwise count "suspicious" bytes (bytes < 0x09 or in 0x0e..0x1f,
   excluding ESC).
4. If the suspicious-byte ratio is **< 10%**, the file is **text**.

A file is considered text if **either** strategy says it is text
(`is_text = by_extension || by_content`).

---

## Monaco Language Mapping

File extensions are mapped to Monaco editor language IDs for syntax
highlighting (`rs` → `rust`, `py` → `python`, `js`/`jsx` → `javascript`,
`ts`/`tsx` → `typescript`, `json`, `html`/`vue`/`svelte`, `css`, `scss`/`sass`,
`md` → `markdown`, `yml`/`yaml` → `yaml`, `toml`, `xml`/`svg` → `xml`,
`sh`/`bash`/`zsh` → `shell`, `sql`, `go`, `java`, `c`/`h` → `c`,
`cpp`/`cc`/`hpp` → `cpp`, `cs` → `csharp`, `rb` → `ruby`, `php`, `swift`, `kt`
→ `kotlin`, `scala`, `r`, `lua`; other extensions → `plaintext`).

---

## MIME Type Detection

A comprehensive extension-to-MIME-type mapping covers documents, images,
video, audio, text/code, and archives. Fallback:
`application/octet-stream`.

---

## Path Security

All user-supplied paths are resolved through `parse_rel` / `resolve_rel` on
top of `SafeRoot`:

1. **Strip** leading `/`; normalize `\` separators in the UI.
2. **Reject** `..` components, NUL bytes, and any `.bh_filesync` component.
3. **Reject** symlinks in any existing path component (including the root);
   missing trailing components are allowed for upload/mkdir/copy targets.
4. Every read/write/metadata operation is confined to the share's `SafeRoot`;
   writes use `SafeRoot::write_atomic` (temp file starts `0600`, then restores
   the existing regular-file mode or `0644` for new files before rename).
5. `resolve_rel` never follows or returns symlink targets.
6. Query parameters (including non-ASCII filenames) are percent-decoded as
   UTF-8 bytes through the shared core decoder; malformed escapes are kept
   verbatim and form-style `+` is decoded as space for query values.

---

## Known Limitations

| Area | Limitation |
|---|---|
| **Thumbnails** | No server-side resizing — the full image is served and scaled by the browser via CSS. |
| **Public links** | Stored in `filebrowser_links.json` next to config; passwords are Argon2id hashes. |
| **Text editor** | Limited to files of 2 MB or smaller; binary/non-UTF-8 files are read-only. |
| **Versioning** | No file versioning or edit history. |
| **Upload** | Single-file upload per API request; overwrite requires `allow_delete` and trashes the old file first. |
| **ZIP downloads** | Spooled to a temp file and streamed; guarded at 2 GiB uncompressed / 5000 files (pre-scan filtered by ACL). |
| **Concurrency** | Per-(share, path) locks serialize editor saves, upload overwrite, rename, delete/batch-delete, and trash restore; editor saves also use optimistic `base_hash` conflict checks. External FileSync/out-of-band changes can still interleave between check and replace. |
| **Search** | Filename-only substring search; no full-text content search. |
| **Single-root mode** | Removed — configure `[[shares]]` instead. |
