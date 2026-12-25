<p align="center">
  <img src="crates/core/assets/bytehive-logo-full.svg" alt="ByteHive" width="320">
</p>

<p align="center">
  <strong>Your infrastructure. Your data. No nonsense.</strong><br>
  A self-hosted cloud server framework with a plugin architecture for composable, focused applications.
</p>

<p align="center">
  <img src="https://github.com/guydols/ByteHive/actions/workflows/rust.yml/badge.svg" alt="Build">
  <img src="https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/guydols/b738608ba7bb63cac21cdbb594fc5761/raw/bytehive-coverage.json" alt="Coverage">
  <img src="https://img.shields.io/badge/version-0.1.0-orange" alt="Version">
  <img src="https://img.shields.io/badge/license-GPLv3-blue" alt="License">
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey" alt="Platform">
</p>

> [!WARNING]
> **Experimental (v0.1.0)** - There can be bugs. Linux only.
> A stress test has ran for 100 hours without a single failure.
> Tests do not yet cover all paths and possibilities.

I started making this out of frustration and hubris. I really wanted a faster file based sync solution. I tried Nextcloud, Owncloud, Opencloud, Seafile, Syncthing, Cozycloud, Pydio Cells and maybe some I forgot. None of these had a the aspects I was looking for. Building proof of concepts and redesigning the architecture several times gave me this.

---

## Features

### ⚡ Fast

BLAKE3 hashing, parallel I/O, and a compact wire format - sync stays out of your way.

<details>
<summary>Details</summary>

- Parallel file hashing (4 rayon threads) and parallel reading (4 reader threads)
- Small files (< 8 MiB) batched into bundles (up to 8 MiB / 500 files); large files streamed in 8 MiB chunks with retransmit
- bincode + LZ4 compressed wire format with 4-byte length prefix
- inotify watcher with 200 ms debounce and 500 ms stability checks - changes picked up near-instantly
- Bounded message bus queues (256 messages) with automatic dead-subscriber GC
</details>

### 🔒 Secure

TLS 1.3 mutual authentication, modern password hashing, and zero trust-on-first-use assumptions.

<details>
<summary>Details</summary>

- TLS 1.3 with AES-256-GCM and ChaCha20-Poly1305 for all file sync traffic
- Mutual TLS using ECDSA P-384 certificates with stable identities persisted to disk; fingerprints are BLAKE3 hashes of the certificate DER
- TOFU server fingerprint pinning; known-clients approval (pending / allowed / rejected) with optional user binding and logged-in device approval requests
- Argon2id password hashing, cookie sessions (8 h sliding idle, 7-day absolute TTL; password changes revoke sessions), named API keys created by admins (UUID v4, optional expiry; each key acts as its `as_user` label with that user's current group membership; keys are revoked when their user is deleted)
- Share-scoped access control: viewer (read) / editor (read + write) grants per user or group and path prefix; admin and share owner are implicit editors; anything not granted is denied. Grant prefixes follow renames and are removed under deletes.
- Public share links with optional password and expiry, persisted server-side as Argon2id hashes (never returned by the API); links are revalidated against the creator's current access (including stable creator identity and legacy path/prefix checks), move with renames, and are revoked on deletes/user removal
- Login brute-force throttling (5 failed attempts / 15 min per client IP + username, plus a 50-attempt / 15 min per-IP aggregate; bounded limiter state; max 2 concurrent Argon2 hashes process-wide), same-origin Web UI (no CORS), and `Secure` session cookies when behind an HTTPS proxy
- Reverse-proxy forwarding headers are trusted only from loopback or `BYTEHIVE_TRUSTED_PROXIES` peers (the TCP peer address is authoritative); session cookies carry the remaining absolute lifetime while server-side idle expiry still applies
- Audit bus events plus a redacted server log and bus JSONL log on disk
</details>

### ✨ Simple

One binary, one config file, one command to start. First-run wizard gets you going in seconds.

<details>
<summary>Details</summary>

- Single TOML config with `[framework]`, `[logging]`, `[spaces]`/`[[shares]]`/`[[grants]]`, and `[apps.<name>]` sections - auto-persisted atomically with format-preserving splicing, serialized writes, owner-only `0600` files/backups, and a last-good `.bak`. Atomic file writes stage as `0600` and restore the destination mode (or `0644` for new general files)
- Web assets embedded directly into the binary - nothing to deploy separately: a single-page web app (Files, Notes, Operations), standalone `/setup` page, and password/error pages
- First-run setup: set the admin password at `/setup`, then the onboarding wizard chooses apps and configures them (including FileSync shares and access across FileBrowser/Notes)
- Per-app setup and reconfigure wizards from the Ops page for apps that are not configured, stopped, or failed
- Built-in web file manager with Monaco editor, file previews, upload/download, multi-share browsing, local access grants, and public share links
- Server-backed Markdown notes (share-backed or local JSON fallback)
- Bidirectional file sync (protocol v12) that just works - conflict copies are created automatically, deletions go to a per-share trash, large delete bursts are held for admin review, and stale devices require admin resync approval
- Rotated server and bus logs with an Events ledger and server log viewer in Operations
</details>

### 🧩 Extensible

A plugin architecture that gives each app its own namespace, message topics, and HTTP routes.

<details>
<summary>Details</summary>

- Apps implement the `App` trait (`manifest()`, `start()`, `stop()`, `handle_http()`, `on_message()`) managed by the `AppRegistry` catalog and lifecycle
- Pub/sub message bus with dot-separated topics and wildcard subscriptions (`filesync.*`, `*`)
- SSE event stream at `/api/core/events` - every bus message available to the browser in real time
- Axum HTTP server with proxy routing under `/api/*` and `/apps/*` - each app gets its own route space
- Full user, group, API key, share, grant, and log query APIs for administration
</details>

---

## Screenshots

| | |
|:---:|:---:|
| ![Dashboard](screenshots/dashboard.png) | ![FileBrowser](screenshots/filebrowser.png) |
| **Dashboard** | **File Browser** |
| ![FileSync](screenshots/filesync-gui.png) | ![Editor](screenshots/editor.png) |
| **FileSync Status** | **Monaco Editor** |

---

## Quick Start

### From source
```bash
# Prerequisites: Rust stable toolchain, Linux
cargo build --release
./target/release/bytehive --config config.toml
```
On first run with no users, navigate to `http://<host>:9000/`; you will be redirected to `/setup` to set the admin password, then the first-run setup wizard guides you through choosing and configuring apps and FileSync shares.

<details>
<summary>Example configuration</summary>

```toml
[framework]
http_addr  = "0.0.0.0:9000"
log_level  = "info"

# Allowed roots for shares (normally created by the setup wizard)
[spaces]
base_dirs = ["/srv/bytehive"]

# ShareStore shares: served by FileSync server, shown by File Browser,
# and selectable by Notes.
[[shares]]
id    = "550e8400-e29b-41d4-a716-446655440001"
name  = "Docs"
path  = "/srv/bytehive/docs"
owner = "admin"

# Optional local access grants (default deny without a grant)
# [[grants]]
# share_id       = "550e8400-e29b-41d4-a716-446655440001"
# principal_type = "user"        # "user" or "group"
# principal      = "alice"
# role           = "viewer"      # "viewer" or "editor"
# prefix         = ""            # "" = whole share

[apps.filesync]
mode      = "server"          # or "client"
bind_addr = "0.0.0.0:7878"

[apps.filebrowser]
max_upload_mb = 200
allow_delete  = true

[apps.notes]
share_id = ""                 # empty = local notes.json; or a share id/name
folder   = "Notes"
```

</details>

### Docker

1. Edit the `docker-compose.yml` and change the path `./change/me/data` to the folder you want to sync
2. Run `docker compose up -d`
3. Navigate to `http://<host>:9000/` and go through the setup wizard
4. Use your own proxy to force https (this is not included in ByteHive core, Filesync has build in encryption)




## Documentation

- [Architecture](docs/ARCHITECTURE.md) - system design, module map, `App` trait contract
- [Usage Guide](docs/USAGE.md) - setup and day-to-day usage
- [FileSync](crates/filesync/README.md) - sync protocol, auth, standalone GUI, and configuration
- [FileBrowser](crates/filebrowser/README.md) - file manager, sharing, and API details

## License

[GPLv3](LICENSE)
