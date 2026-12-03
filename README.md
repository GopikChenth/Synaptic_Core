<div align="center">

<img src="assets/readme/hero-banner.svg" alt="Synapse Core - Decentralized Continuous File Synchronization Engine" width="100%"/>

<br/>

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Rust: 1.89+](https://img.shields.io/badge/Rust-1.89%2B-orange.svg?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![FastCDC: v2020](https://img.shields.io/badge/Chunking-FastCDC%20v2020-00E5FF.svg?style=flat-square)](https://ieeexplore.ieee.org/document/9055082)
[![Hashing: BLAKE3](https://img.shields.io/badge/Hasher-BLAKE3%20(~7GB%2Fs)-00E676.svg?style=flat-square)](https://github.com/BLAKE3-team/BLAKE3)
[![Transport: QUIC](https://img.shields.io/badge/Transport-Quinn%20QUIC%20(TLS%201.3)-8B5CF6.svg?style=flat-square)](https://github.com/quinn-rs/quinn)
[![Android: libsynapse.so](https://img.shields.io/badge/Android-libsynapse.so%20(W%5EX%20Bypass)-3DDC84.svg?style=flat-square&logo=android)](docs/android.md)
[![Binary Size](https://img.shields.io/badge/Binary%20Size-~9%20MB%20stripped-F59E0B.svg?style=flat-square)](#building--cross-compilation)

</div>

---

## Executive Summary & Vision

**Synapse Core** is an embedded, peer-to-peer (P2P) continuous file synchronization and semantic conflict resolution engine. It is designed to act as the unified native backend for the Synapse ecosystem across **Desktop (Linux, macOS, Windows)**, **Mobile (Android)**, and **Web**.

Existing sync systems like **Syncthing** rely on opaque, fixed-size binary blocks (up to 16 MiB) and destructive file-renaming policies (`.sync-conflict-*`), which litter user directories, break internal wiki links, and cause silent build corruptions. Meanwhile, **CRDTs** suffer from massive operation-log bloat and syntactic corruption when applied blindly to raw filesystem files.

Synapse Core resolves these limitations through three foundational pillars:

1. **Non-Polluting Virtual Quarantine**: Conflicting edits never touch or rename the user's local working copy. Conflicting incoming versions are safely isolated in an internal virtual staging cache (`.synapse/quarantine/<conflict_id>.<ext>`) until reconciled.
2. **True 3-Way Semantic Merging**: By maintaining a lightweight revision **Merkle DAG** (ancestor tree), the engine identifies the **Lowest Common Ancestor (LCA)** to automatically merge non-overlapping edits in plain text, Markdown, CSV, JSON, and source code.
3. **Unified Single-Binary Architecture**: A single Rust codebase compiles into both a standalone executable daemon for PC and an executable shared library (`libsynapse.so`) for Android, sharing 100% of synchronization and conflict resolution logic.

---

## Architectural Comparison

| Dimension | Syncthing | File-Level CRDTs (Automerge / Yjs) | Synapse Core |
|---|---|---|---|
| **Conflict Strategy** | Renames files to `.sync-conflict-*` | Interweaves lines (causes syntax errors) | **3-Tier Pipeline** (Auto-Merge $\to$ Quarantine $\to$ Visual Diff) |
| **Filesystem Safety** | Destructive clutter on user disk | Not native to disk (requires custom formats) | **Zero Pollution** (Local copy is never renamed or overwritten) |
| **Chunking Engine** | Fixed-offset blocks (up to 16 MiB) | N/A (Operation logs / character ops) | **FastCDC v2020** (64 KiB min, 512 KiB avg, 2048 KiB max) |
| **1-Byte Shift Penalty** | **Total block invalidation** (re-transfers 16MB) | Operation log append overhead | **Zero downstream shift** (Gear hash re-synchronizes cut points) |
| **Cryptographic Hasher** | SHA-256 (~400 MB/s) | Custom hash chains | **BLAKE3** (~4–7 GB/s tree hashing per core) |
| **Mobile Memory (RAM)** | 80–150 MB (risks Android LMK eviction) | 100–300 MB (holds full causal graph in RAM) | **~15–25 MB idle** (lightweight streaming buffers) |
| **Network Transport** | TCP + TLS (drops on Wi-Fi $\leftrightarrow$ 5G handoff) | WebSockets / WebRTC | **Quinn QUIC (UDP)** with seamless Connection Migration |
| **Android Integration** | Separate wrapper codebase | Heavy JS/Wasm runtime | **Same native binary** (`libsynapse.so` nativeLibraryDir bypass) |

---

## Multi-Strategy Conflict Resolution Pipeline

When two devices edit a file concurrently, Synapse Core traces parent pointers in the Merkle Revision DAG using Breadth-First Search (BFS) to find the Lowest Common Ancestor ($R_{\text{base}}$). Divergence is handled through a deterministic 3-tier pipeline:

<div align="center">
  <img src="assets/readme/conflict-pipeline.svg" alt="Synapse Core Conflict Resolution Pipeline" width="100%"/>
</div>

### Tier 1: Automated 3-Way Semantic Merge
For plain text, Markdown, CSV, JSON, and source code files:
* Compares lines from $R_{\text{base}}$, $R_{\text{local}}$, and $R_{\text{remote}}$ using a line-level diff3 algorithm.
* If changes occurred in separate sections of the file, synthesizes the merged output automatically.
* Writes the merged file atomically to disk, creates a 2-parent merge revision node, and broadcasts the resolved state to all peers.
* **Result:** 0 prompts, 0 filesystem clutter, zero human intervention needed.

### Tier 2: Zero-Pollution Virtual Quarantine
Triggered when changes overlap on the same lines or when conflicting files are binary (images, videos, SQLite, PDFs, archives):
* **Disk Integrity:** The user's local working copy is **never renamed** and **never overwritten**.
* **Quarantine Staging:** The incoming remote payload is assembled into an internal virtual staging folder: `.synapse/quarantine/<conflict_id>.<ext>`.
* **Database Registration:** Logged in the SQLite `quarantine_conflicts` table.
* **UI Signal:** Pushes a `CONFLICT_DETECTED` event over WebSocket to connected client interfaces.

### Tier 3: Interactive UI Visual Merge Tool
The user inspects side-by-side diff hunks in the Synapse UI and chooses an explicit action:
* `ACCEPT_LOCAL`: Discards the quarantined entry and keeps the local working file.
* `ACCEPT_REMOTE`: Replaces the local file with the quarantined payload atomically.
* `CUSTOM_MERGE`: Submits user-edited text from the UI merge editor, writing it atomically to disk and committing a 2-parent merge revision.
* `KEEP_BOTH`: Saves the remote copy alongside with an explicit non-destructive sidecar name (e.g., `file.conflict-<id>.ext`).

---

## System Architecture

<div align="center">
  <img src="assets/readme/architecture.svg" alt="Synapse Core System Architecture" width="100%"/>
</div>

### Core Subsystems

| Module | Responsibility |
|---|---|
| [`src/chunker/`](src/chunker/mod.rs) | FastCDC v2020 content-defined chunking (64 KiB min / 512 KiB avg / 2048 KiB max) with BLAKE3 chunk hashes |
| [`src/storage/`](src/storage/mod.rs) | Bundled SQLite (WAL) metadata index, deduplicated content-addressable block store in `.synapse/blocks/`, reference-counted GC, quarantine staging |
| [`src/dag/`](src/dag/mod.rs) | Merkle revision DAG: parent hashes, manifest roots, sequence counters, author fingerprints, BFS lowest-common-ancestor lookup |
| [`src/conflict/`](src/conflict/mod.rs) | Line-level diff3 merge, hunk classification, and the auto-merge → quarantine → manual resolution pipeline |
| [`src/engine/`](src/engine/mod.rs) | Filesystem watcher and file lifecycle, atomic writes, `.synapseignore` / `.stignore` matching, file versioning (`TrashCan`, `Simple`, `Staggered`) |
| [`src/p2p/`](src/p2p/mod.rs) | Quinn QUIC transport (TLS 1.3, certificate-pinned peers), Ed25519 identities with Syncthing-style Device IDs, LAN discovery, STUN / UPnP / NAT-PMP traversal, encrypted relay fallback, rarest-first swarm scheduling, token-bucket bandwidth limits, chunk-level AEAD for untrusted storage nodes |
| [`src/state/`](src/state/mod.rs) | Explicit state machines for folders, peers, conflicts, pairing, folder offers, relay sessions and engine lifecycle |
| [`src/api/`](src/api/mod.rs) | Axum REST + WebSocket control plane on `127.0.0.1:9090` |
| [`src/telemetry.rs`](src/telemetry.rs) | Non-blocking logging (text or JSON), optional daily-rotated log files |

---

## Local Control Plane API

The daemon exposes a REST + WebSocket API on `127.0.0.1:9090` (change with `--addr` / `--port`;
`--port 0` picks a free port and publishes it in `<home>/runtime.json`). All endpoints are
CORS-enabled. If the daemon was started with `--token` / `SYNAPSE_TOKEN`, send
`Authorization: Bearer <token>`.

Base path: `http://127.0.0.1:9090/api/v1`. Most endpoints are also served under
Syncthing-style `/rest/...` paths for drop-in client compatibility.

| Area | Endpoints |
|---|---|
| **System** | `GET /system/status` · `GET /system/version` · `GET /system/ping` · `POST /system/shutdown` · `POST /system/restart` · `POST /system/gc` · `GET /system/statemachines` · `GET /connections` |
| **Folders** | `GET, POST /folders` · `DELETE /folders/:id` · `POST /folders/:id/{pause,resume,rescan}` · `GET /folders/:id/{status,completion}` · `GET /folders/:id/devices` · `/folders/:id/devices/:device_id` · `GET, POST /folders/:id/ignores` |
| **Devices** | `GET, POST /devices` · `GET, DELETE /devices/:id` · `POST /devices/:id/{pause,resume}` |
| **Pairing & invitations** | `GET /cluster/pending/devices` · `POST /cluster/pending/devices/:id/{accept,reject}` · `GET /cluster/pending/folders` · `POST /cluster/pending/folders/:id/{accept,reject}` · `/cluster/rejected/{devices,folders}[/:id]` |
| **Conflicts** | `GET /conflicts` · `GET /conflicts/:id` · `GET /conflicts/:id/{base,local,remote,diff}` · `POST /conflicts/:id/{resolve,ignore,reopen}` |
| **Events** | `WS /events` |

### Example: register a folder

```http
POST /api/v1/folders
Content-Type: application/json

{
  "folder_id": "notes_vault",
  "local_path": "/home/user/Notes",
  "conflict_policy": "THREE_WAY_AUTO",
  "sync_mode": "SendReceive",
  "pull_order": "SmallestFirst",
  "versioning_type": "Staggered",
  "versioning_keep_days": 30
}
```

| Field | Accepted values |
|---|---|
| `conflict_policy` | `THREE_WAY_AUTO` (default), `LWW`, `MANUAL` |
| `sync_mode` | `SendReceive`, `SendOnly`, `ReceiveOnly` |
| `pull_order` | `Alphabetical`, `SmallestFirst`, `LargestFirst`, `NewestFirst`, `OldestFirst` |
| `versioning_type` | `None`, `TrashCan`, `Simple`, `Staggered` |

Unknown values are rejected with `400` and a body listing the allowed values.

### Example: resolve a conflict

```http
POST /api/v1/conflicts/cnf_8f93e1a0/resolve
Content-Type: application/json

{ "action": "CUSTOM_MERGE", "merged_content": "# Spec\nTimeout: 90\n" }
```

`action` is one of `ACCEPT_LOCAL`, `ACCEPT_REMOTE`, `CUSTOM_MERGE` (requires
`merged_content`), or `KEEP_BOTH`.

### WebSocket events

Connect to `ws://127.0.0.1:9090/api/v1/events`. Messages are `{ "event": "<TYPE>", "data": {...} }`:

`CONFLICT_DETECTED`, `CONFLICT_RESOLVED`, `FOLDER_STATE_CHANGED`, `FOLDER_SCAN_PROGRESS`,
`DOWNLOAD_PROGRESS`, `ITEM_FINISHED`, `SYNC_STARTED`, `SYNC_COMPLETED`, `DEVICE_PAIRED`,
`PEER_CONNECTED`, `PEER_DISCONNECTED`. Send `"ping"` to get `"pong"`.

Request/response bodies, error formats and every event payload are documented in
**[docs/api-endpoints.md](docs/api-endpoints.md)**.

---

## Cross-Platform Compilation & Deployment Strategy

To allow Desktop and Mobile clients to share 100% of the synchronization logic, the repository produces targeted artifacts from a single Rust codebase.

### Desktop Deployment (Linux, macOS, Windows)
Build the stripped, standalone executable:
```bash
./scripts/build-desktop.sh
```
* **Output:** `bin/synapse-core` (`.exe` on Windows; **~9 MB** on x86_64 Linux; stripped, thin-LTO).
* **Execution in Kotlin Desktop:**
  ```kotlin
  val process = ProcessBuilder(
      "./bin/synapse-core", "--home", configDir.absolutePath,
      "--port", "0", "--log-dir", File(configDir, "logs").absolutePath, "--quiet",
      "--exit-on-stdin-close",   // daemon stops if this app dies
  ).start()
  // Ready when <configDir>/runtime.json appears; it contains the bound API URL.
  ```

### Android (`libsynapse.so`)
Since Android 10, apps may only execute files the installer extracted into
`nativeLibraryDir` (SELinux W^X). The engine is therefore shipped as
`jniLibs/<abi>/libsynapse.so`. The app spawns it and talks to its HTTP API.

```bash
export ANDROID_NDK_HOME=/path/to/ndk/27.2.12479018   # NDK r27c+
./scripts/build-android.sh                            # -> dist/android/jniLibs/<abi>/
```

The script builds with the NDK toolchain directly, enforces **16 KiB page alignment**
(Android 15+ / Google Play), and verifies every binary (ABI, bionic interpreter, PIE,
alignment) before reporting success. In your app module, `useLegacyPackaging = true` is
required so the executable is extracted at install time.

See **[docs/android.md](docs/android.md)** for integration, the process contract (exit
codes, flags, `runtime.json`), and a symptom → fix troubleshooting table. App-side example
Kotlin is in [`docs/examples/android/`](docs/examples/android/).

### API & state machines
The full REST/WebSocket contract is in **[docs/api-endpoints.md](docs/api-endpoints.md)**.
Folder activity, peer presence, conflicts, pairing and relay sessions are explicit state
machines. Their states, transitions and actions are served at
`GET /api/v1/system/statemachines`, and every folder transition is pushed as a
`FOLDER_STATE_CHANGED` event. Inventory and design rules:
**[docs/state-machines.md](docs/state-machines.md)**.

### Release pipeline
Every push builds and tests the engine for Linux (static musl, x86_64 + arm64), Windows
x64, macOS universal, and Android (arm64-v8a, armeabi-v7a, x86_64). Each binary has its
HTTP API exercised on its own platform, including Android emulators, before release.
Releasing is one click: **Actions → Prepare Release → version**. It bumps and tags the
version, and the pipeline then publishes a GitHub Release with archives, `SHA256SUMS.txt`,
a machine-readable `manifest.json` for your app, and build-provenance attestations.
Pushing a `vX.Y.Z` tag yourself works too.
Details: **[docs/release-pipeline.md](docs/release-pipeline.md)**.

---

## Quickstart & Verification

### 1. Run the Automated Live Demo
Verify the entire engine, REST API, watcher, and conflict resolution in a single automated test run:
```bash
./scripts/demo-test.sh
```

### 2. Run the Test Suite
Requires Rust 1.89 or newer.
```bash
cargo test
```

### 3. Start the Daemon Manually
```bash
# Launch daemon on default ports (API :9090, QUIC :9190, Discovery :21027)
./bin/synapse-core -H ~/.synapse -p 9090 run

# Or query running daemon status from terminal:
./bin/synapse-core status

# Register a folder via CLI:
./bin/synapse-core folders add -i notes_vault -p ~/Notes --policy THREE_WAY_AUTO

# Pair devices: print this device's ID, add a peer, approve incoming requests
./bin/synapse-core devices id
./bin/synapse-core devices add -i <DEVICE-ID> -n "Laptop"
./bin/synapse-core devices pending
./bin/synapse-core devices accept -i <DEVICE-ID>
```

---

## Outbound pairing

Synapse can use an HTTPS relay to deliver signed pairing requests and approvals
when LAN discovery packets cannot reach a peer. Both devices must use the same
relay URL. Pairing remains manual. The loopback relay also carries encrypted QUIC
traffic for paired peers when a direct sync connection cannot be reached.
The clients verify each other's identities before using the relayed connection.
Folder sharing still controls which files can be requested through the local relay.

To run the pairing relay on a host with HTTPS:

```sh
synapse-core pairing-relay --listen 127.0.0.1:8443
```

For remote pairing, configure your HTTPS reverse proxy to forward
`/v1/pairing/` to that loopback listener. File sync through the relay supports
the local loopback setup below. Use a single relay instance for a given URL because the mailbox lives
in memory. Requests expire after three minutes. The host can see pairing
metadata such as device IDs and names. File contents stay encrypted between
the two paired engines.

Set the URL per engine with `--pairing-relay`, `SYNAPSE_PAIRING_RELAY`, or a
`pairing-relay-url` text file in the engine home directory. To enable it for both
apps by default, set `SYNAPSE_DEFAULT_PAIRING_RELAY` when compiling the Windows
and Android engines, then bundle those binaries in the setup EXE and APK.
An empty URL file disables a baked-in default. HTTP is accepted on loopback IPs
for local tests.

For a Windows-to-Android USB test, start `synapse-core pairing-relay --listen
127.0.0.1:18443` on Windows and run `adb reverse tcp:18443 tcp:18443` for the
connected phone. Set both engines to `http://127.0.0.1:18443` and restart them.
Keep the relay running and recreate the ADB mapping if the phone disconnects.

---

## CLI Reference

```text
Decentralized File Synchronization & 3-Way Conflict Resolution Engine

Usage: synapse-core [OPTIONS] [COMMAND]

Commands:
  run        Start the continuous synchronization daemon (default)
  pairing-relay  Serve short-lived pairing mailboxes behind an HTTPS reverse proxy
  status     Query status of the running Synapse Core daemon
  folders    Manage synchronized folders              (list | add)
  conflicts  Inspect or resolve quarantined conflicts (list | diff | resolve)
  devices    Manage cluster devices and pairing       (id | list | pending | accept | reject | add)
  gc         Trigger garbage collection of orphaned CAS blocks
  help       Print this message or the help of the given subcommand(s)

Options:
  -H, --home <HOME>            Root directory for database, quarantine and CAS blocks [env: SYNAPSE_HOME]
  -a, --addr <ADDR>            Control plane bind address [default: 127.0.0.1]
  -p, --port <PORT>            Control plane port; 0 = pick a free port (see runtime.json) [default: 9090]
      --p2p-port <PORT>        P2P QUIC listening port [default: 9190]
      --discovery-port <PORT>  LAN UDP discovery port [default: 21027]
      --pairing-relay <URL>   HTTPS endpoint for outbound pairing [env: SYNAPSE_PAIRING_RELAY]
      --token <TOKEN>          API authentication token [env: SYNAPSE_TOKEN]
      --device-name <NAME>     Human-readable device name [env: SYNAPSE_DEVICE_NAME]
      --log-level <FILTER>     RUST_LOG-style filter [env: SYNAPSE_LOG] [default: info]
      --log-format <FORMAT>    text | json [env: SYNAPSE_LOG_FORMAT] [default: text]
      --log-dir <DIR>          Also write daily-rotated log files here [env: SYNAPSE_LOG_DIR]
      --log-max-files <N>      Rotated log files to keep [default: 7]
      --quiet                  Do not log to stdout
      --exit-with-parent       Exit when the parent process dies [env: SYNAPSE_EXIT_WITH_PARENT]
      --exit-on-stdin-close    Exit when stdin is closed
  -h, --help                   Print help
  -V, --version                Print version
```

Exit codes and the full process contract for embedding apps are in
[docs/android.md](docs/android.md#3-engine-process-contract).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/api-endpoints.md](docs/api-endpoints.md) | Full REST & WebSocket specification, Syncthing compatibility matrix |
| [docs/android.md](docs/android.md) | Building, packaging and running the engine inside an Android app |
| [docs/state-machines.md](docs/state-machines.md) | State machine inventory and design rules |
| [docs/release-pipeline.md](docs/release-pipeline.md) | CI, cross-platform release builds, consuming releases |

---

## License

This project is licensed under the [MIT License](LICENSE).
