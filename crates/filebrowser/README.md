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
| `bytehive-core` | Framework integration, `ShareStore` ACL, `TrashManager`, shared Argon2id helper |
| `serde` / `serde_json` | Serialization |
| `parking_lot` | `RwLock` for public links, caches, and share state |
| `log` | Logging |
| `uuid` 1 (v4) | Share token generation |
| `zip` 2 | Directory download as ZIP |
| `insta` / `tempfile` | *(dev only)* Snapshots and test helpers |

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
| `subscriptions` | *(none)* |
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
| `trash_managers` | per-share `TrashManager` | One trash root under each share |

Public download links are persisted to `<config_dir>/filebrowser_links.json`
(atomic temp-file + rename, mode `0600` on Unix) and reloaded on start.
Expired links and links without a `share_id` are pruned. A **garbage-collection
thread** runs every **300 seconds** (5 minutes), removes expired/legacy links
and persists the result. Trash is managed per share, each with its own
`TrashManager` rooted at the share directory (`.bh_filesync/trash`).
When `[apps.filesync].trash_expiry_days` is positive, an hourly thread purges
expired trash entries per share.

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
`audit`-target log line. Response: `{"ok":true,"grant":{...}}`.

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
marker and grants; data files are kept. Publishes **`share.deleted`**.
Response: `{"ok":true,"share":{...}}`.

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

- **File** — served as an attachment with the correct MIME type.
- **Directory** — compressed as a ZIP archive (Deflate, in-memory), filtered
  to paths the caller can read, and served as an attachment.

### `POST /download-zip`

Download multiple selected paths as one ZIP (filtered by read access). Body:
`{"paths": ["a.txt", "docs/"]}`. Returns `application/zip`.

### `POST /upload`

Upload a single file.

| Query param | Default | Description |
|---|---|---|
| `dir` | `""` | Target directory (created if missing) |
| `name` | *(required)* | File name (must not contain `/`, `\`, NUL, or be `..`) |

Body is the raw file content; size must be at most `max_upload_bytes`.
Response: `{"ok":true,"path":"uploads/photo.jpg","size":204800}`. Publishes
**`filebrowser.upload`** and writes an audit log line.

### `POST /mkdir`

Create a directory including intermediate parents. Body:
`{"path":"documents/new-folder"}`. Response:
`{"ok":true,"path":"documents/new-folder"}`. Publishes `filebrowser.mkdir`.

### `DELETE /delete?path=…`

Delete a file or directory. Returns **401** if `allow_delete` is `false`.
Directories are removed recursively. Deletion moves the target into the
share's trash (`.bh_filesync/trash`); it does not erase bytes immediately.
Responds with `{"ok":true}`. Publishes `filebrowser.delete`. Deleting a
directory requires no descendant grant below editor (409 otherwise).

### `POST /batch-delete`

Delete multiple selected paths (max 500). Body `{"paths":[…]}`. Preflights all
paths and refuses the whole batch with 403/409 if any path is denied or
contains a restricted descendant. Returns:
`{"ok":true,"deleted":2,"requested":2,"failed":[]}`. Publishes
`filebrowser.delete` for the batch with `path` (comma-joined requested paths),
`paths` (actually deleted relative paths), and `count`.

### `POST /rename`

Rename or move a file/directory. Body `{"from":"old.txt","to":"new.txt"}`.
Requires write on source and destination. Response `{"ok":true}`. Publishes
`filebrowser.rename`.

### `POST /copy`

Copy a file or directory. Body `{"from":"source.txt","to":"destination.txt"}`.
Source must exist; destination must not exist; directories copy recursively.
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
`{"content":"…","size":42,"language":"rust","path":"src/main.rs","forced":false}`.

### `POST /write`

Save file contents from the editor. Body:
`{"path":"src/main.rs","content":"…","force":false}`. Body size must fit
`max_upload_bytes`; non-text files need `force: true`. Response:
`{"ok":true,"path":"src/main.rs","size":34}`. Publishes `filebrowser.write`.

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

Results are ACL-filtered to readable paths. Response:
`{"path":"","query":"readme","results":[…],"truncated":false}`.

### `GET /preview`

Inline file preview (`path` required). Cannot preview directories. Headers:
`Content-Disposition: inline`, `Cache-Control: private, max-age=60`, with the
correct MIME type. Enforces read access.

### `GET /thumb`

Delegates to `handle_preview` — no server-side resizing.

### Trash endpoints

Trash is per share; entries are recorded in
`<share>/.bh_filesync/trash/index.json`.

| Route | Method | Description |
|---|---|---|
| `/trash` | GET | List visible trash entries (`id`, `original_path`, `deleted_at_ms`, `size`, `is_dir`, `deleted_by`) |
| `/trash/:id/restore` | POST | Restore entry; optional body `{"dest": "path"}` |
| `/trash/:id` | DELETE | Permanently purge one entry |
| `/trash` | DELETE | Empty the share trash |
| `/trash/purge-expired` | POST | Purge entries older than `trash_expiry_days` |

Viewers see only entries whose original path they can edit; restore requires
editor access at the target; empty/purge-expired require admin or share owner.
A successful restore publishes `filebrowser.restore` with `{path}` (restored
relative path).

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
| `created_by` | `String` | Username of the creator |
| `created_ms` | `u64` | Creation timestamp in milliseconds |
| `download_count` | `u64` | Number of successful accesses/downloads |

API responses (`GET /shares`, `POST /share`, batch-share) use a redacted view
that omits `password_hash`. Persistence lives in
`<config_dir>/filebrowser_links.json` so password-protected links keep working
across restarts; write failures roll back the in-memory mutation and return
`500`. Download-count updates persist best-effort.

### Password hashing & expiry

Passwords are hashed with **Argon2id** via the shared core helper and verified
in constant time. Failed attempts are rate-limited per link token
(5 attempts / 15 minutes; 429 error page). Expiry is optional (set via
`expires_hours` at creation time). A background GC thread runs every **300
seconds** (5 minutes), removes expired and legacy links, and persists the
pruned set.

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

#### `GET /shares` — List active links

Returns all non-expired links with a non-empty `share_id` using the redacted
view.

#### `DELETE /share?token=...` — Revoke a link

Only the **creator** or an **admin** can revoke a link. Persists removal and
publishes **`security.share.revoked`** with
`{actor, token_prefix, share_id, prefix, path}` (only the token prefix).

### Public link access — `/s/{token}`

No authentication required. The root is always resolved from the current
`ShareDef`.

| Method | Behavior |
|---|---|
| `GET` | If password-protected, shows a password page. Otherwise serves the file or an ACL-filtered ZIP for directories. |
| `POST` | Accepts `{ "password": "..." }` to verify the link password. |

- Directory ZIPs are always filtered through the **link creator's current
  role** on the share (revoked grants stop access; `none` subtrees stay hidden).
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
   writes use `SafeRoot::write_atomic`.
5. `resolve_rel` never follows or returns symlink targets.

---

## Known Limitations

| Area | Limitation |
|---|---|
| **Thumbnails** | No server-side resizing — the full image is served and scaled by the browser via CSS. |
| **Public links** | Stored in `filebrowser_links.json` next to config; passwords are Argon2id hashes. |
| **Text editor** | Limited to files of 2 MB or smaller. |
| **Versioning** | No file versioning or edit history. |
| **Upload** | Single-file upload per API request. |
| **ZIP downloads** | Built entirely in memory; guarded at 2 GiB uncompressed / 5000 files. |
| **Concurrency** | No file locking or concurrent edit detection. |
| **Search** | Filename-only substring search; no full-text content search. |
| **Single-root mode** | Removed — configure `[[shares]]` instead. |
