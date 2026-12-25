# filesync

Bidirectional real-time file synchronisation over mutual TLS 1.3.
Part of the [ByteHive](../../README.md) platform — runs as a framework app
or standalone via the `filesync-gui` binary.

| | |
|---|---|
| **Crate** | `bytehive-filesync` 0.1.0 (Rust 2021) |
| **Binaries** | `filesync-gui` (standalone GUI), `stress-bench` (benchmark suite) |
| **Nav icon** | 🗂 (U+1F5C2) |
| **HTTP prefix** | `/api/filesync` |
| **UI prefix** | `/apps/filesync` (no separate web UI; `show_in_nav = false`) |

---

## Table of Contents

1. [Configuration](#configuration)
2. [Exclusion Engine](#exclusion-engine)
3. [TLS & Identity](#tls--identity)
4. [Trust Model](#trust-model)
5. [Wire Protocol](#wire-protocol)
6. [Sync Engine](#sync-engine)
7. [Filesystem Watcher](#filesystem-watcher)
8. [Transport Layer](#transport-layer)
9. [Server Architecture](#server-architecture)
10. [Client Architecture](#client-architecture)
11. [Standalone GUI (`filesync-gui`)](#standalone-gui-filesync-gui)
12. [HTTP API](#http-api)
13. [Bus Events](#bus-events)
14. [Protocol Constants](#protocol-constants)
15. [Key Dependencies](#key-dependencies)
16. [Limitations](#limitations)

---

## Configuration

Framework mode reads `[apps.filesync]` in the main ByteHive `config.toml`:

```toml
[apps.filesync]
mode      = "server"          # or "client"
bind_addr = "0.0.0.0:7878"   # server only

# Server roots come from the framework ShareStore:
# `[spaces] base_dirs` + `[[shares]]` (+ optional `[[grants]]` access).
#
# Client mode uses one or more per-share entries:
[[apps.filesync.shares]]
name        = "Docs"
server_addr = "host:7878"
local       = "/path/to/folder"
share_id    = ""       # cached after first bind (written back automatically)
adopt       = false    # explicit Adopt for missing/mismatched local marker

# Exclusion rules (optional)
exclude_patterns = ["*.log", "build/**", "**/.cache/**"]
exclude_regex    = ['.*\.(tmp|bak)$', '^private/']

# Trash / scan options (optional)
trash_expiry_days        = 30    # 0/omitted = keep until manually purged
full_scan_interval_secs  = 3600  # default 3600 (1 hour)
```

| Key | Required | Side | Description |
|-----|----------|------|-------------|
| `mode` | ✅ | both | `"server"` or `"client"` |
| `bind_addr` | server | server | Address the server listens on |
| `exclude_patterns` | — | both | Shell-style glob patterns to exclude |
| `exclude_regex` | — | both | Regex rules to exclude (matched against relative path) |
| `trash_expiry_days` | — | both | Purge trash entries older than N days (also honored by File Browser) |
| `full_scan_interval_secs` | — | both | Periodic full rescan interval (default 3600) |
| `shares[].name` | client | client | Client share binding name (unique) |
| `shares[].server_addr` | client | client | Sync server address `host:port` |
| `shares[].local` | client | client | Absolute, non-symlink, non-overlapping local folder |
| `shares[].share_id` | — | client | Cached server share id (written back on first bind) |
| `shares[].adopt` | — | client | Explicit Adopt for a missing/mismatched local marker |

> **Notes:** There is no single-root mode. Server mode serves the framework
> `[[shares]]`; app-level single-root keys are ignored. Client
> authentication uses the TLS client-certificate fingerprint bound to a
> framework user (known clients). `auth_token` is no longer used, and
> `Hello.credential` is ignored for compatibility. In client mode at least one
> `[[apps.filesync.shares]]` binding is required; each binding runs its own
> client session, local `.bh_filesync` state, and `share_id` cache.

The standalone `filesync-gui` binary does **not** read this file; it has its
own config at `<platform config dir>/bytehive-filesync/config.toml`
(`~/.config/bytehive-filesync/config.toml` on Linux). See
[Standalone GUI](#standalone-gui-filesync-gui).

---

## Exclusion Engine

The `ExclusionConfig` accepts two kinds of rules:

- **`exclude_patterns`** — shell-style globs. `**` matches across directories,
  `*` matches within a single segment, `?` matches one character. Regex
  metacharacters are escaped automatically.
- **`exclude_regex`** — full regular expressions matched against the relative
  path (always using forward-slash separators, even on Windows).

Built-in rules that are always active:

- `.bh_filesync`
- `.bh_filesync/**`

Every compiled rule carries a diagnostic label (`builtin:`, `glob:`, or
`regex:`) so that log output clearly indicates which rule excluded a path.
Excluded paths are silently skipped and never sent, received, or deleted.

---

## TLS & Identity

- **TLS 1.3 only.** TLS 1.2 signatures are explicitly rejected by the server
  verifier.
- **Cipher suites:** `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`.
- **Mutual TLS is mandatory** — both server and client present ECDSA P-384
  self-signed certificates; the server requires a client certificate.
- Certificates are **persisted to disk** for stable identity across restarts:
  - Server: `{config_dir}/filesync/server.der`, `server.key.der`
  - Client: `{config_dir}/filesync/client.der`, `client.key.der`
  - Private keys are written `0600` and identity directories `0700`.
  - Identity loading is fail-closed: if exactly one half of a cert/key pair is
    missing, startup errors instead of regenerating or overwriting the partial
    identity. If neither exists, a fresh pair is generated and installed
    atomically.
- **Fingerprints** are BLAKE3 hashes of the certificate DER, rendered as 64
  lowercase hex characters.
- Custom verifiers:
  - **`AcceptAnyCert`** — used client-side (server cert verified via TOFU
    pinning instead).
  - **`AcceptAnyClientCert`** — used server-side with
    `client_auth_mandatory = true` (client trust managed by the Known Clients
    system).

---

## Trust Model

### Server → Client: Known Clients

Every client that connects is tracked by the server in a **Known Clients**
registry persisted as `[[filesync_known_clients]]` sections inside the main
`config.toml` (using ConfigStore section splicing that preserves unrelated
config content and comments).

Each entry stores:

| Field | Description |
|-------|-------------|
| `node_id` | The client's self-reported node identifier |
| `fingerprint` | BLAKE3 fingerprint of the client's TLS certificate DER |
| `label` | Optional human-friendly label (max 64 chars) |
| `status` | `pending`, `allowed`, or `rejected` |
| `addr` | Last-seen socket address |
| `first_seen_ms` | Timestamp of first connection |
| `last_seen_ms` | Timestamp of most recent connection |
| `bound_user` | Optional framework username the client acts as |
| `requested_user` | Optional username requested by `POST /client-requests` |
| `last_sync_ms` | Timestamp of last completed initial sync (legacy fallback: `last_seen_ms`) |
| `resync_required` | Sticky flag: device is stale/flagged and needs admin resync approval |
| `resync_approved_ms` | One-shot approval timestamp, consumed only on successful initial sync |

**Workflow:**

1. Unknown client connects with a valid TLS certificate → registered as
   **pending**.
2. A `security.known_client.pending` bus event is published (and an audit log
   line written) when the client is first seen.
3. Server sends the client an `ApprovalPending` message; the client retries
   every **30 seconds** until approved or rejected. Pending entries are capped
   at `MAX_PENDING_CLIENTS` (oldest evicted) and expire after
   `PENDING_CLIENT_TTL_MS` (7 days since last seen).
4. An operator approves or rejects via the admin API/UI.
   - **Reject**: client receives `Rejected { code: Forbidden }` and retries
     after **300 seconds**; any active connection with that fingerprint is
     sent `AccessRevoked` and disconnected promptly (DELETE likewise).
   - **Approve**: status becomes **allowed**. The optional `bound_user` is set
     from the approval body; if omitted it defaults to the stored
     `requested_user` (if any); an explicit JSON `null` clears it. A client
     without `bound_user` is allowed at the connection level but cannot bind a
     share (`ShareBind` → `Rejected { code: Forbidden, "client is not bound to
     a user" }`).
5. Once bound, the share ACL role is computed from that framework user's
   current group membership and grants (see ByteHive's ShareStore ACL). The
   server re-evaluates access on grant/share/user changes and pushes
   `AccessChanged` or `AccessRevoked`.
6. **Stale-device resync gate:** an existing allowed device whose effective
   last successful sync is older than `DELETION_LEDGER_TTL_MS` (90 days; using
   `last_seen_ms` when `last_sync_ms` is 0) — or already flagged
   `resync_required` — is rejected at handshake with
   `Rejected { code: ResyncRequired }` and a clear admin-approval reason. The
   flag is persisted so later handshakes stay blocked even after `last_seen_ms`
   updates. An admin approves via `POST /known-clients/:fp/approve-resync`
   (one-shot `resync_approved_ms`); a successful initial sync records
   `last_sync_ms` and clears both the flag and approval. Failed/aborted
   handshakes keep the approval. Pending/new clients and permissive
   auto-approve test stores are never gated. Legacy allowed clients with
   `last_sync_ms = 0` migrate `last_sync_ms = last_seen_ms` at load.

**Client-requested approval:** Any authenticated framework user can call
`POST /api/filesync/client-requests` (server mode only) with
`{"fingerprint", "node_id"}` (the client fingerprint from its own
`client.der`). This inserts/updates a **pending** record with
`requested_user = caller's username` (an allowed/rejected record is returned
unchanged). Only the original requester or an admin may update
`requested_user` on an existing pending record. An admin still approves it,
and approval defaults `bound_user` to `requested_user`. The standalone GUI
wizard uses this flow.

### Client → Server: TOFU Pinning

Clients implement **Trust On First Use** for the server certificate:

- On first connection the server's certificate fingerprint is stored in
  `{identity_dir}/known_servers.toml` (inside `<config_dir>/filesync`).
- Subsequent connections **must** match the pinned fingerprint; a mismatch
  aborts the connection with an error, and an unreadable/corrupt store fails
  closed (refusing to trust/pin new servers).

Each entry stores: `addr`, `fingerprint`, `first_seen_ms`.

---

## Wire Protocol

**Protocol version: 12.** The version must match exactly between peers;
mismatches are rejected with `Rejected { code: VersionMismatch }`.
`TripwireReportAck` and the `client_ref` field are appended/renamed without
changing existing wire positions (bincode positional layout).

### Framing

```text
┌──────────────────┬────────────────────────────────┐
│ 4 bytes (BE u32) │ LZ4-compressed bincode payload │
│   payload length │ (uncompressed-size prefix)     │
└──────────────────┴────────────────────────────────┘
```

Maximum wire frame size: **64 MiB** (`MAX_FRAME_BYTES`). The declared
decompressed payload size is capped at **256 MiB** (`MAX_DECOMPRESSED_BYTES`)
before allocation/decompression. The decompressed cap is intentionally larger
than the wire frame cap because bincode manifests expand significantly when
decompressed (for example, ~195k entries compress to ~20 MiB on the wire but
expand to ~55 MiB raw). Connections start with the smaller pre-approval limits
(**16 KiB** wire / **64 KiB** decompressed); clients switch to the full limits
immediately after the server's `Hello` is accepted.

### Message Variants

The `Message` enum has **31 variants**:

| Variant | Direction | Purpose |
|---------|-----------|---------|
| `Hello` | both | Handshake — `node_id`, `protocol_version`, legacy `credential` (ignored) |
| `ApprovalPending` | S → C | Client is pending operator approval |
| `Rejected` | S → C | Client refused (`Forbidden`/`Unknown`/`Offline`/`VersionMismatch`/`Other`/`ResyncRequired`) |
| `ManifestExchange` | both | Full file manifest for diff computation |
| `Bundle` | both | Batch of small files with per-file metadata/content/base hash |
| `ChangeAcknowledgment` | both | Ack a bundle's sequence numbers |
| `Delete` | both | File deletion batch with timestamp and deleter |
| `LedgerExchange` | both | Deletion-ledger tombstones (`TombstoneDto`) |
| `LedgerAck` | both | Acknowledge received ledger count |
| `SyncComplete` | both | Signals end of initial sync phase |
| `LargeFileStart` | both | Begin streaming a large file (metadata, chunks, action stamp, base hash) |
| `LargeFileChunk` | both | One chunk of a large file |
| `LargeFileEnd` | both | Finish streaming; verifies final BLAKE3 hash |
| `RequestChunks` | both | Request retransmission of missing chunks |
| `Rename` | both | File rename with live-action timestamp |
| `InsufficientDiskSpace` | both | Peer lacks disk space to receive a file |
| `Ping` | both | App-level heartbeat request |
| `Pong` | both | App-level heartbeat reply |
| `ActionBatchEnd` | both | Closes a chunk of journalled actions (`upto_seq`) |
| `ActionBatchAck` | both | Acknowledges a drained action batch |
| `ShareBind` | C → S | Request binding to a named share (optional cached share id) |
| `ShareBound` | S → C | Bind accepted with effective `regions` (prefix → role) |
| `AccessChanged` | S → C | Live ACL change (`regions`) |
| `AccessRevoked` | S → C | No remaining read access; connection is revoked |
| `PermissionDenied` | S → C | Write paths denied by ACL with reason |
| `ShareListRequest` | C → S | Ask which shares the bound user can see |
| `ShareList` | S → C | Visible shares with the user's top role |
| `TripwireReport` | C → S | Client-rescan large-delete report with correlation `client_ref` (blake3 of share + sorted paths), count and sample (server assigns the incident hold id) |
| `TripwireHold` | S → C | Delete batch held for admin review (`hold_id`, `count`) |
| `TripwireResolved` | S → C | Hold resolved (confirm/discard, optional path chunks, `done`) |
| `TripwireReportAck` | S → C | Tripwire report acknowledgement: echoes `client_ref`/`count`; `hold_id` is the server-generated incident id on accept, or `None` with a rejection `reason` |

### Handshake Flow

```text
Client                                      Server
  │                                            │
  │──── TLS 1.3 mutual handshake ─────────────▶│  (cert fingerprint = BLAKE3(DER))
  │──── Hello(node_id, v12) ──────────────────▶│  (credential ignored)
  │◀─── Hello(node_id, v12) ───────────────────│
  │                                            │  unknown → Pending / Rejected
  │  ┌─ if Pending ─────────────────────────┐  │
  │◀─┤ ApprovalPending                      │  │  reconnect every 30 s
  │  └──────────────────────────────────────┘  │
  │  ┌─ if Rejected ────────────────────────┐  │
  │◀─┤ Rejected(code, reason)               │  │  retry after 300 s
  │  └──────────────────────────────────────┘  │
  │                                            │  pre-bind phase (15 s max):
  │──── ShareListRequest ─────────────────────▶│  Hello/ShareList/ShareBind only
  │◀─── ShareList(shares) ─────────────────────│
  │──── ShareBind(share_name, share_id?) ─────▶│  requires allowed + bound_user
  │◀─── ShareBound(share_id, regions) ─────────│  (or Rejected Forbidden/Unknown/Offline)
  │                                            │
  │──── LedgerExchange / ManifestExchange ────▶│  initial sync
  │◀─── LedgerExchange / ManifestExchange ─────│
  │◀─── Bundle / LargeFile* / Delete / Rename ─│  server sends missing changes
  │◀─── SyncComplete ──────────────────────────│
  │──── Bundle / LargeFile* / Delete / Rename ─▶│  client sends missing changes
  │──── SyncComplete ─────────────────────────▶│
  │                                            │
  │◀═══ live incremental sync + Ping/Pong ═════▶│  heartbeat every 15 s / timeout 30 s
```

- The first message after TLS must be `Hello`; the version must equal 12.
- Until `ShareBind` succeeds the server accepts only `ShareListRequest` and
  `ShareBind` (with a 15 s timeout, `PRE_BIND_TIMEOUT_SECS`). After binding,
  bind/list messages are rejected.
- `ShareBind` looks up the cached `share_id` when supplied, otherwise by
  `share_name`; a mismatched cached id returns `Rejected { code: Unknown }`
  (the client treats `unknown_cached_id` as a hard error and does not
  auto-rebind).
- A share is offline when its marker is missing/mismatched or its engine is
  absent/not loaded (`RejectCode::Offline`).

### Small File Transfer

Files smaller than **8 MiB** (`LARGE_FILE_THRESHOLD`) are batched into
`Bundle` messages. Each bundle holds up to **8 MiB** total
(`BUNDLE_MAX_BYTES`) or **500 files** (`BUNDLE_MAX_FILES`).

### Large File Transfer

Files ≥ 8 MiB are streamed in three phases:

1. **`LargeFileStart`** — metadata (path, total size, hash), chunk count,
   optional live action timestamp.
2. **`LargeFileChunk`** (×N) — 8 MiB chunks (`FILE_CHUNK_SIZE`).
3. **`LargeFileEnd`** — final BLAKE3 hash verification; missing chunks trigger
   `RequestChunks` retransmission.

In-flight chunks are staged under `.bh_filesync/transfers/` and committed
atomically on completion.

---

## Sync Engine

### Manifest

The manifest is a `HashMap<PathBuf, FileMetadata>` keyed by relative path.

`FileMetadata` contains:

| Field | Type | Description |
|-------|------|-------------|
| `rel_path` | `PathBuf` | Relative path within the sync root |
| `size` | `u64` | File size in bytes |
| `hash` | `[u8; 32]` | BLAKE3 content hash |
| `modified_ms` | `u64` | Last-modified time (ms since epoch) |
| `change_sequence` | `u64` | Local change ordering for acknowledgements |
| `is_dir` | `bool` | Whether the entry is a directory |

Manifest building uses `WalkDir`/safe traversal and `rayon` for parallel
hashing across **4 threads** (`HASH_THREADS`).

### Send List & Conflict Detection

A file is sent to the remote peer when it is missing remotely, its hash
differs and it is newer (`modified_ms`), or hashes differ with an equal mtime
and this side is the server (server wins ties). When both a local file and an
incoming file differ from the last-known manifest hash, a **conflict copy** is
created:

```text
filename (conflict <unix_secs> <node_id>).ext
```

There is no automatic merge — the conflict copy is preserved for manual
resolution and a `filesync.conflict_copy` event is emitted. Each `FileData`
and `LargeFileStart` carries an optional `base_hash` (protocol v12): when it
differs from both the receiver's manifest hash and the incoming hash the edit
was made from a stale base, so a conflict copy is kept even if the on-disk
file matches the manifest. When `base_hash` equals the manifest hash (or is
absent), the receiver still checks on-disk divergence (an unsynced local edit)
before treating the write as clean. The synced/base baseline is persisted in
`<root>/.bh_filesync/synced-hashes.json` with serialized snapshot+write updates
(falling back to the manifest cache when absent).

### Deletion Ledger, Journal & Quarantine

- **Deletion ledger** — `<root>/.bh_filesync/deletion-ledger.json` stores
  tombstones (path, `deleted_at_ms`, deleter, previous hash/mtime, origin)
  with a **90-day** TTL (`DELETION_LEDGER_TTL_MS`). Tombstones are exchanged via
  `LedgerExchange`/`LedgerAck` and prevent deleted files from being
  resurrected by a stale peer; live actions win when newer. Held tripwire
  tombstones (`origin = held`) are hidden from normal sync/veto/export paths
  and only visible to hold/admin bookkeeping; prune never drops them until
  resolved. Loaded far-future stamps are clamped to `now` (`MAX_FUTURE_SKEW_MS`).
  An unreadable/corrupt ledger returns a load error and suspends the share
  (bind rejected `Offline`, `/rescan` 503 with `sync_suspended`, `/status`
  exposes `sync_suspended`/`ledger_error`, client shows Offline/retry); the
  primary file is left untouched until repaired and a scan retry succeeds. A
  missing or unopenable share root is also an error/suspension (so an absent
  mount cannot replace the ledger with an empty one); only a missing ledger
  file under an existing root loads as empty.
- **Action journal** — clients persist pending local upsert/delete/rename
  actions to `<root>/.bh_filesync/action-journal.jsonl` while offline/in
  flight; entries drain to the server over `ActionBatchEnd`/
  `ActionBatchAck` and are compacted. Metadata only — content is read at send
  time.
- **Quarantine / adopt** — a local marker `.bh_filesync/share-id` identifies
  the bound share. If a share's local state must be rebuilt (explicit
  `adopt=true` or API Adopt), the marker moves through a crash-safe `binding`
  phase that quarantines `deletion-ledger.json`, `manifest-cache.json` and
  `action-journal.jsonl` under `.bh_filesync/prev-quarantine/` (transfers
  cleared; `trash/` preserved), then flips to `bound`. A `binding` marker on
  startup resumes the cleanup.
- **Tripwire delete holds** — large delete bursts can be held for admin
  review instead of applied: server-rescan/client-rescan (floor 20 or 10% of
  the pre-scan manifest), inbound-ledger (floor 100 or 20% of the server
  manifest), and live/action-drain deletes (transient per-device sliding
  window of distinct **effective deleted manifest entries**: directory paths
  expand their subtree, `LIVE_DELETE_FLOOR` 20 or 10% of the current manifest,
  kept 60 s, globally pruned of expired entries, capped at
  `MAX_WINDOW_PATHS_PER_DEVICE` 10,000 with oldest eviction). Ledger-exchange
  new deletes feed the same window. Incoming deletes on paths covered by any
  active hold are absorbed into the matching hold (persisted/notified) and
  stop journal-ack advancement. A `live-delete` hold absorbs subsequent
  deletes from that device while active, persists its held batches in
  `holds.json`, and blocks apply/broadcast until resolved; its `paths`/`count`
  describe only the currently held batch. Ledger merges absorb newer deletes
  for Held paths. Held deletes keep journal acks from advancing so clients
  retain them for resend. Each incident gets a **server-generated** `hold_id`
  (share, origin, device, timestamp + sequence); clients only supply a
  deterministic `client_ref` (BLAKE3 of share + sorted paths) for
  dedup/re-report matching and learn the server id from `TripwireReportAck`.
  Reports from clients require editor access on the share/sample paths, are
  validated (non-empty `client_ref` ≤ 128 chars without control characters,
  `count` 1..= `MAX_REPORT_COUNT`, `count >= sample.len()`, sample ≤
  `SAMPLE_MAX`), are deduplicated by `(share, fingerprint, client_ref)`, and
  are capped at `MAX_OPEN_HOLDS_PER_DEVICE` (8) active holds per device across
  shares.
  Active and resolved-but-undelivered holds are persisted atomically to
  `<root>/.bh_filesync/holds.json` with serialized snapshot+write updates and
  restored at server startup (with legacy `Held` tombstones reconciled into a
  synthetic server-rescan hold if no active hold exists; corrupt files are
  backed up as `holds.json.corrupt-*`, logged, and never silently overwritten). A
  resolution is delivered to the target device (`fingerprint`) once, then
  marked delivered/removed and persisted; an offline target keeps it for one
  replay on its next connection. Previously delivered resolutions never
  replay, and a later deletion of the same paths is a new incident with a
  fresh hold id. Holds are surfaced via the admin API/delete-holds UI and
  resolved with `confirm`/`discard` (blocked while the ledger is suspended).
  Confirm applies/broadcasts the held deletes (revoking grants under them);
  discard drops them and tells the client to forget them. Server-rescan
  Confirm applies local deletes (removing recreated files) and broadcasts
  them; unknown-client discard paths are cleared from client state across
  restarts.

### ACL Enforcement

The server binds each connection to `(fingerprint → bound_user)` and builds an
`AccessView` from the framework `ShareStore`. Outbound manifests, bundles,
renames, deletes and ledger entries are filtered to paths with at least
`viewer` role; inbound mutations require `editor` at the target path (and
directory mutations refuse when a descendant region is below editor). Share
and grant changes trigger `AccessChanged`/`AccessRevoked` (disconnect when no
read access remains). Clients also enforce the returned per-share path policy,
keeping read-only regions read-only, retaining local-only files without
uploading them, and marking detached regions.

### Path Safety

`safe_relative()` rejects paths containing `..`, leading `/`, or any absolute
component to prevent directory-traversal attacks; all sync I/O goes through
`SafeRoot`/`RelPath` and skips symlinks and `.bh_filesync`.

---

## Filesystem Watcher

- **Linux-only** — uses `inotify` directly.
- Watched events: `CREATE`, `CLOSE_WRITE`, `DELETE`, `DELETE_SELF`,
  `MOVE_SELF`, `MOVED_FROM`, `MOVED_TO` (with `DONT_FOLLOW`).
- All directories under the sync root are watched recursively; newly created
  directories receive watches (including their existing subtrees); symlinks
  and `.bh_filesync` are never watched.
- **Rename tracking:** `MOVED_FROM` / `MOVED_TO` pairs are correlated via
  inotify cookies and the watch-path map is rewritten in place. Orphaned
  rename halves time out after **2 seconds** and become a delete.
- A `CREATE` event without `CLOSE_WRITE` waits for write completion before
  emitting a change.
- A failed watch, inotify read error, or kernel queue overflow (`Q_OVERFLOW`)
  schedules an **immediate rescan** rather than waiting for the periodic scan.
- Poll interval: **50 ms**; event buffer: **64 KiB**.

### Debouncing & Suppression

| Mechanism | Value | Purpose |
|-----------|-------|---------|
| Debounce window | 200 ms (`DEBOUNCE_MS`) | Coalesce rapid changes |
| Max batch interval | 2 s (`MAX_BATCH_MS`) | Upper bound before flushing |
| File stability | 500 ms (`FILE_STABILITY_MS`) | File must be untouched for this long before sending |
| Change coalescing | 100 ms (`FILE_CHANGE_COALESCE_MS`) | Merge rapid repeated change records |
| Write suppression | 2 s (`SUPPRESSION_SECS`) | Ignore watcher events for files we just wrote (prevents echo loops) |
| Future skew clamp | 5 min (`MAX_FUTURE_SKEW_MS`) | Clamp peer-supplied timestamps |

---

## Transport Layer

Each peer connection is wrapped in a `Connection` struct providing
channel-based send/receive over TLS:

- A single **`tls-io` thread** per connection interleaves reads and writes.
- Read poll timeout: **5 ms**; recv channel depth **1024**.
- Send queue depth: **512** (`SEND_QUEUE_DEPTH`).
- Peer certificate is extracted after handshake for fingerprinting.
- App-level heartbeat: `Ping` after 15 s without outbound traffic
  (`HEARTBEAT_INTERVAL_SECS`), peer considered dead after 30 s without any
  inbound traffic (`HEARTBEAT_TIMEOUT_SECS`); recv loops poll at 2 s and
  `SEND_PROGRESS_GRACE_SECS = 30` suppresses timeouts while outbound progress
  is recent. Heartbeat timeout triggers an immediate reconnect.
- Queue pressure warnings are logged at **>50% full** and **near-full**.

---

## Server Architecture

- **Multi-share:** one `SyncEngine` + watcher/broadcaster per configured
  `[[shares]]` share; engines are added/removed live on `share.created` /
  `share.deleted`.
- **Multi-client:** each accepted client spawns a dedicated thread with its
  own broadcast channel (capacity **512**, `CLIENT_BROADCAST_DEPTH`).
- Changes received from one client are **broadcast to all other clients** bound
  to the same share as pre-serialised frames, filtered by that peer's ACL.
- Applied server/client/watcher **renames move ShareStore grant prefixes**
  (`rename_prefixes`) and every server delete-commit path (normal client
  delete, hold Confirm for server-rescan/inbound-ledger/live-delete,
  converged tombstone-wins, local watcher) revokes grants under deleted paths
  and publishes `filesync.file_deleted` with `share_id`/paths; failures are
  logged without failing the sync. Normal client delete relies on its existing
  event and emits no duplicate. Server-rescan Confirm applies local deletes
  (removing recreated files) as well as broadcasting. Published
  `filesync.file_renamed` / `filesync.file_deleted` events include `share_id`
  for cross-app (filebrowser public-link/ACL) maintenance.
- Non-blocking accept loop with **20 ms** poll interval; at most **32**
  connections per client IP (`MAX_CONNECTIONS_PER_IP`), with a **10 s**
  handshake/connect timeout (`HANDSHAKE_TIMEOUT_SECS`).
- A separate **local change broadcaster** thread per share watches the
  filesystem and pushes changes to all connected peers.
- **Periodic full rescan** every **1 hour** by default
  (`FULL_SCAN_INTERVAL_SECS`, overridable via `full_scan_interval_secs`).
- **Preemptive disk-space checks** before receiving files; sends
  `InsufficientDiskSpace` if the volume is too full.
- **Delete holds** trap large delete bursts from server rescans, inbound
  ledgers, validated client reports and live action-drain deletes (sliding
  per-device window counting effective manifest entries); live-delete holds
  absorb further deletes from the same device (and any delete on paths covered
  by an active hold is absorbed into that hold, stopping journal-ack
  advancement) until resolved. Holds persist in `.bh_filesync/holds.json` with
  serialized writes across restarts, resolutions are delivered once to the
  matching device fingerprint, and admins resolve them via
  `/api/filesync/spaces/:id/holds`.
- **Known-client events** publish `security.known_client.pending/approved/
  rejected/revoked/updated` (replacing the old `filesync.client_*` approval
  topics); `filesync.client_joined` still signals a successful session join.

---

## Client Architecture

- One client session per configured `[[apps.filesync.shares]]` binding (or per
  GUI `[[shares]]` entry), with independent `.bh_filesync` state and cached
  share id.
- **Reconnect loop** with backoff:
  - Normal failures: **1 s → 60 s** exponential.
  - Pending approval: retries every **30 s**.
  - Rejected: **300 s**.
  - Share offline / needs Adopt: **30 s**.
  - Revoked / tripwire hold: slow poll / **10 s**.
  - Unknown cached id: hard error until explicit Retry.
- **Suspend/resume detection** (GUI mode): monitors system uptime to reconnect
  immediately after suspend; heartbeat timeout also reconnects immediately.
- Shutdown check granularity: **100 ms**.
- **Initial sync order:** receive server files first, then send local files;
  initial state reconciles with the server ledger.
- Connections start with pre-approval frame limits and raise them to the full
  limits right after the server accepts `Hello` (before `ShareBind`).
- A dedicated **`recv-srv` thread** handles incoming messages during live sync.
- Pending changes accumulate for debouncing/batching; backlog warnings logged
  at **>100 pending items**.
- Client-side ACL policy tracks `ShareBound.regions`, `AccessChanged`,
  `AccessRevoked`, and `PermissionDenied`; read-only or denied paths are never
  uploaded and are reported in status.
- Client-side rescan tripwires can hold locally; those wait for admin
  resolution (`WaitingAdmin`) like server-side holds. Reports carry
  `client_ref`; the server's `TripwireReportAck` binds the authoritative
  server `hold_id` to the local hold (`WaitingAdmin` status shows that id
  once acknowledged). A rejected ack logs the reason and keeps local held
  state/tombstones while backing off. Unknown-client `TripwireResolved`
  discard paths are accumulated and cleared from client state across restarts
  so a restarted client is not stuck on uncorrelatable resolutions.

---

## Standalone GUI (`filesync-gui`)

A lightweight desktop client with a system tray; it does not need the
ByteHive framework running.

### Config file

Location: `<platform config dir>/bytehive-filesync/config.toml` (on Linux
`~/.config/bytehive-filesync/config.toml`). It does **not** read the framework
`config.toml` or `client_config.toml`.

```toml
# Optional HTTP base URL of the ByteHive server (used by the wizard for
# login, share discovery, and device approval requests).
server_url = "http://192.168.1.10:9000"

# One or more client shares.
[[shares]]
name        = "Docs"
server_addr = "192.168.1.10:7878"   # FileSync sync address (host:port)
local       = "/home/alice/cloud"
share_id    = ""                    # cached after first bind
adopt       = false

exclude_patterns = ["*.log", "build/**"]
exclude_regex    = ['.*\.(tmp|bak)$']
log_level        = "info"           # error|warn|info|debug|trace (default info)
```

- `server_url` is optional (top-level; older configs may omit it) and accepts
  `http://` or `https://`; trailing `/` is normalized.
- Unknown top-level keys are preserved across saves.
- Saves are atomic (same-dir temp + fsync + rename). A differing existing file
  is backed up to `config.toml.bak` (or a timestamped `config.toml.bak-…` when
  a backup already exists / the existing file is unparseable).

### Load behavior

| On-disk state | Result |
|---|---|
| Missing config file | Start in the **setup wizard** |
| Valid config | Open the **dashboard** |
| Invalid/incomplete existing config | Show **Configuration Error** screen; the file is never auto-overwritten. Actions: Open config folder / Retry / Back up & start setup |

A legacy pre-`4b5ac21` config with top-level `server_addr` + `sync_root`
(+ optional `auth_token`) is automatically migrated to one share named
`default` (with a backup); `auth_token` is dropped.

### Setup wizard

1. **Server** — Server URL plus sync address; sync address auto-derives
   `<host>:7878` from the Server URL while untouched.
2. **Login** — `POST /api/auth/login` against the server URL. The session
   cookie is kept in memory only (never written to disk or logged).
3. **Shares** — `GET /api/filebrowser/spaces-defs` lists only shares visible
   to the signed-in account. Empty state asks the user to contact an
   administrator or share owner (no self-service share creation). The user
   picks a share and local folder.
4. **Review** — Ensures the client identity (`<config dir>/filesync/client.der`)
   and shows its fingerprint, then calls
   `POST /api/filesync/client-requests` with the fingerprint and a stable
   `gui-<hex>` node id. Pending / allowed / rejected / unavailable status is
   shown; admin approval is required on the server. **Connect** saves the
   config and opens the dashboard, which shows “Awaiting approval…” and
   retries every **15 seconds** until allowed.

The Settings window includes Server URL, shares (name, server address, local
folder, cached share id, adopt), exclusion patterns/regexes, log level, and a
raw TOML editor with validation/discard.

---

## HTTP API

All framework routes are under `/api/filesync` and require authentication
(Bearer API key/token or session cookie). Share-scoped routes accept
`?share=<id-or-name>` or `x-bytehive-share`; if omitted, the only configured
share is used (otherwise 400 `share parameter required`).

| Route | Method | Description |
|-------|--------|-------------|
| `/api/filesync/status` | `GET` | Mode, node_id, per-share counts/status/roles/holds, client share status, TLS info, pending approvals, exclusions. `/` aliases it. |
| `/api/filesync/manifest` | `GET` | ACL-filtered manifest (`?share=&prefix=&limit=&cursor=`) → `{share_id,files:[{path,size,modified_ms,is_dir,hash}],total,next_cursor}` |
| `/api/filesync/rescan` | `POST` | Manual rescan of a share (requires `editor` at share root); returns counts and optional `hold_id` |
| `/api/filesync/known-clients` | `GET` | List known clients *(admin, server mode)* — returns `clients[]` with `bound_user`, `requested_user`, `last_sync_ms`, `resync_required`, `resync_approved_ms` |
| `/api/filesync/known-clients/:fp/approve` | `POST` | Approve a client *(admin, server mode)*; optional body `{"bound_user": "user"\|null}` (omitted defaults to `requested_user`, explicit null clears); returns `{ok,bound_user}` |
| `/api/filesync/known-clients/:fp/approve-resync` | `POST` | One-shot approve resync for a stale/flagged client *(admin, server mode)*; returns `{ok,fingerprint,resync_approved_ms,resync_required:false}` |
| `/api/filesync/known-clients/:fp/reject` | `POST` | Reject a client *(admin, server mode)* |
| `/api/filesync/known-clients/:fp/label` | `POST` | Set label *(admin, server mode)* — body `{"label": "..."}` |
| `/api/filesync/known-clients/:fp` | `DELETE` | Remove a known client *(admin, server mode)* |
| `/api/filesync/client-requests` | `POST` | Any authenticated user (server mode): request approval for `{fingerprint,node_id}` → `{ok,status,requested_user,bound_user}` |
| `/api/filesync/shares/:name/adopt` | `POST` | Request explicit Adopt for a client share binding *(client mode)* |
| `/api/filesync/shares/:name/retry` | `POST` | Retry a client share binding *(client mode)* |
| `/api/filesync/spaces/:id/holds` | `GET` | List active delete holds *(admin, server mode)* |
| `/api/filesync/spaces/:id/holds/:hold_id` | `POST` | Resolve a hold *(admin, server mode)* — body `{"decision":"confirm"\|"discard"}` |
| `/api/filesync/trash` | `GET` | List visible trash entries for `?share=` |
| `/api/filesync/trash/:id/restore` | `POST` | Restore an entry (optional body `{"dest":"path"}`), requires editor at target |
| `/api/filesync/trash/:id` | `DELETE` | Purge one trash entry, requires editor on its original path |
| `/api/filesync/trash` | `DELETE` | Empty share trash (editor at share root) |
| `/api/filesync/trash/purge-expired` | `POST` | Purge expired trash entries (editor at share root) |

Known-client mutation routes write `audit`-target log lines and publish
`security.known_client.*` events with the operator as `actor`.

---

## Bus Events

Events are published on the ByteHive message bus. All approval events use the
canonical `security.known_client.*` topics; the old filesync client-approval
topics are no longer emitted.

| Topic | Key Fields | Trigger |
|-------|-----------|---------|
| `filesync.file_changed` | `path`, `node`, `share_id?` | File/dir created or modified |
| `filesync.file_deleted` | `paths[]`, `node`, `share_id?`, `deleter?`, `deleted_at_ms?` | One or more paths removed (server delete-commit paths include `share_id`; normal client delete emits once) |
| `filesync.file_renamed` | `from`, `to`, `node`, `share_id?` | Path renamed (sync-applied events include `share_id`) |
| `filesync.conflict_copy` | `original`, `conflict_copy`, `peer`, `node` | Conflict side-copy created |
| `filesync.permission_denied` | `paths[]`, `reason` | Server denies write paths by ACL (client) |
| `filesync.local_only` | `paths[]` | Local files kept untouched in read-only regions |
| `filesync.sync_complete` | `node`, `files_sent`, `files_received`, `bytes_sent`, `bytes_received`, `duration_ms`, local counts | Client initial sync finished |
| `filesync.sync_stats` | `node`, `peer`, `role`, `files_sent/received`, `bytes_sent/received`, `share_id?` | After initial sync (both sides) |
| `filesync.incremental_stats` | `node`, `peer`, `files_changed`/`files_deleted`/`bytes_*`, `share_id?` | After incremental flush |
| `filesync.root_stats` | `node`, `mode`, `file_count`, `dir_count`, `total_bytes`, `root`, `share_id?` | Periodic heartbeat (every 60 s) |
| `filesync.client_joined` | `client_id`, `share_id`, `connected_peers`, `files_exchanged`, `bytes_exchanged` | Client completed initial sync (server) |
| `security.known_client.pending` | `fingerprint`, `node_id`, `label`, `addr`, `requested_user`, `actor` (null on first connect) | Unknown client connected or pending client request updated |
| `security.known_client.approved` | `fingerprint`, `node_id`, `bound_user`, `requested_user`, `actor` | Client approved via API |
| `security.known_client.resync_approved` | `fingerprint`, `node_id`, `resync_approved_ms`, `actor` | Resync approved via API |
| `security.known_client.rejected` | `fingerprint`, `node_id`, `actor` | Client rejected via API |
| `security.known_client.revoked` | `fingerprint`, `node_id`, `actor` | Client entry deleted via API |
| `security.known_client.updated` | `fingerprint`, `node_id`, `label`, `actor` | Label updated via API |

The app also subscribes to framework events: `core.user.deleted` (clears
`bound_user` on clients and recomputes server access), `core.group.created` /
`core.group.deleted` / `core.group.member_added` / `core.group.member_removed`
(reloads the bound user's groups and recomputes live access), `share.created` /
`share.deleted` (starts/stops per-share engines and watchers), and
`grant_added` / `grant_revoked` (recomputes live access and pushes ACL
updates).

---

## Protocol Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `PROTOCOL_VERSION` | 12 | Must match exactly between peers |
| `BUNDLE_MAX_BYTES` | 8 MiB | Max total size of a small-file bundle |
| `BUNDLE_MAX_FILES` | 500 | Max file count per bundle |
| `LARGE_FILE_THRESHOLD` | 8 MiB | Files ≥ this size use chunked transfer |
| `FILE_CHUNK_SIZE` | 8 MiB | Size of each large-file chunk |
| `MAX_FRAME_BYTES` | 64 MiB | Maximum wire frame size |
| `MAX_DECOMPRESSED_BYTES` | 256 MiB | Maximum decompressed payload size |
| `PRE_APPROVAL_MAX_FRAME_BYTES` | 16 KiB | Pre-approval/pre-bind wire frame cap |
| `PRE_APPROVAL_MAX_DECOMPRESSED_BYTES` | 64 KiB | Pre-approval/pre-bind decompressed cap |
| `MAX_CONNECTIONS_PER_IP` | 32 | Concurrent accepted connections per client IP |
| `HANDSHAKE_TIMEOUT_SECS` | 10 | Connect/handshake read/write timeout (s) |
| `MAX_LARGE_FILE_BYTES` | 1 TiB | Maximum declared large-file size |
| `MAX_PENDING_CLIENTS` | 100 | Cap on pending known clients (oldest evicted) |
| `PENDING_CLIENT_TTL_MS` | 7 days | Pending known-client expiry |
| `PRE_BIND_TIMEOUT_SECS` | 15 | Pre-ShareBind phase timeout |
| `DEBOUNCE_MS` | 200 | Watcher debounce window (ms) |
| `FILE_STABILITY_MS` | 500 | File must be idle this long before sync (ms) |
| `FILE_CHANGE_COALESCE_MS` | 100 | Rapid change coalescing window (ms) |
| `SUPPRESSION_SECS` | 2 | Suppress watcher events after our own writes (s) |
| `MAX_BATCH_MS` | 2000 | Max pending batch wait (ms) |
| `MAX_FUTURE_SKEW_MS` | 300000 | Clamp future peer timestamps (5 min) |
| `SEND_QUEUE_DEPTH` | 512 | Per-connection send channel capacity |
| `CLIENT_BROADCAST_DEPTH` | 512 | Server broadcast channel per client |
| `HASH_THREADS` | 4 | Parallel BLAKE3 hashing threads |
| `READ_THREADS` | 4 | Parallel file-read threads |
| `FULL_SCAN_INTERVAL_SECS` | 3600 | Default periodic full rescan (1 hour) |
| `METRICS_INTERVAL_SECS` | 60 | `root_stats` bus event interval |
| `HEARTBEAT_INTERVAL_SECS` | 15 | Ping after idle outbound traffic |
| `HEARTBEAT_TIMEOUT_SECS` | 30 | Peer timeout without inbound traffic |
| `HEARTBEAT_POLL_SECS` | 2 | Blocking recv poll for heartbeat maintenance |
| `SEND_PROGRESS_GRACE_SECS` | 30 | Suppress timeout while recent sends/writes make progress |
| `DELETION_LEDGER_TTL_MS` | 90 days | Tombstone retention |
| `LIVE_DELETE_WINDOW_MS` | 60000 | Sliding live-delete window (ms) |
| `LIVE_DELETE_FLOOR` | 20 | Minimum distinct deletes to hold a live burst |
| `MAX_WINDOW_PATHS_PER_DEVICE` | 10000 | Cap on transient window entries per device/share |
| `MAX_OPEN_HOLDS_PER_DEVICE` | 8 | Cap on active client-report holds per device |
| `BH_DIR` | `.bh_filesync` | Internal ByteHive state folder |
| `TMP_DIR` | `.bh_filesync/transfers` | Temp dir for large-file assembly |
| `TRASH_DIR` | `.bh_filesync/trash` | Per-share trash folder |
| `TRASH_INDEX_FILE` | `index.json` | Trash metadata index |
| `JOURNAL_FILE_NAME` | `action-journal.jsonl` | Pending action journal (client) |
| `PREV_QUARANTINE_DIR` | `.bh_filesync/prev-quarantine` | Quarantined previous state |

---

## Key Dependencies

| Crate | Version | Purpose |
|-------|---------|---------|
| `bytehive-core` | workspace | Framework integration, ShareStore ACL, TrashManager, ConfigStore |
| `bincode` | 1 | Binary serialisation |
| `blake3` | 1 | Content hashing and certificate fingerprints |
| `lz4_flex` | 0.11 | Frame compression |
| `rayon` | 1 | Parallel manifest building |
| `walkdir` | 2 | Recursive directory traversal |
| `inotify` | 0.11 | Linux filesystem notifications |
| `regex` | 1 | Exclusion pattern matching |
| `rustls` | 0.23 | TLS 1.3 implementation |
| `rcgen` | 0.13 | Self-signed certificate generation |
| `iced` | 0.14 | GUI toolkit (standalone binary) |
| `gtk` | 0.18 | GTK integration |
| `tray-icon` | 0.21 | System-tray icon |
| `dirs` | 6 | Platform config/data directories |
| `fs2` | 0.4 | File locking and disk-space queries |
| `reqwest` | 0.11 | GUI wizard HTTP calls (login/share discovery/approval) |

---

## Limitations

- **Linux only** — filesystem watching relies on `inotify`.
- **No automatic merge** — last write wins; conflicts are saved as
  side-copies for manual inspection.
- **No partial-file transfer** — files are always transferred in their
  entirety (no rsync-style delta sync).
- **No relay mode** — clients must be able to reach the server directly over
  TCP.
- **Self-signed certificates** — no CA chain validation; no protection against
  active MITM (acceptable for trusted LANs).
- **Exact protocol version match** — peers on different versions cannot
  communicate (currently v12).
- **No file encryption at rest** — data is only encrypted in transit.
- **No bandwidth throttling** — transfers use as much bandwidth as available.
- **No selective sync** — the entire share directory is synced (exclusion
  patterns can only *filter out* files, not opt-in to a subset).
