# Phase 4 — TeamShare Agent (`apps/agent`)

The Agent is the volunteer daemon. It enrolls in creators that invite it, keeps a manually
allocated amount of each creator's content, and serves chunks to other Agents (HyperDHT/Noise) and
to browsers (WebRTC via signaling). It is built on the packages that already exist:
`@teamshare/replication` (scheduler, assignments, allocations, see [REPLICATION.md](REPLICATION.md)),
`@teamshare/storage` (chunk store, quotas, crash-safe writes), `@teamshare/native-network`,
`@teamshare/webrtc-gateway`, `@teamshare/distributed-engine` (`repair`) and `@teamshare/protocol`.

> **Status: development build, not production-ready.** Everything below was tested only in-process
> on localhost (see [Limitations](#limitations)).

## Architecture

```
AgentDaemon (src/daemon.ts)
 ├─ config (JSON file + TEAMSHARE_* env, validated)   src/config.ts
 ├─ persistent Ed25519 identity + control token        src/identity.ts
 ├─ structured JSON-lines logger (secret redaction)    src/log.ts
 ├─ loopback control API + local dashboard             src/control.ts, src/dashboard.ts
 └─ modules: AgentModule[]  (src/module.ts)
     └─ TeamShareModule (src/teamshare/module.ts)
         ├─ state.json (creators, pins, blocklist, schedule, pause, assignments)
         ├─ chunks/ (ChunkStore, quota = storageBytes + liveBytes)
         ├─ manifests/<creator>/<id>.cbor
         ├─ HyperDHT server + peer links (PeerLink from @teamshare/native-network)
         ├─ scheduler loop → planRound → drops / hash-verified fetches via repair()
         ├─ claim verification, integrity scan, discovery/announce loops
         └─ optional WebRTC agents (one per signaling URL)
```

### Module interface

`AgentModule` is `{ id, start(ctx), stop(), status(), routes() }`. `ctx` gives the module its own
data directory (`<dataDir>/modules/<id>`), the Agent identity, region, network config and a child
logger. Routes mount at `/v1/<id>/…` on the control API. Modules start in order and stop in
reverse; a failed start rolls back the modules already started. TeamShare is the only module.
A future backup module would plug in the same way, reusing the shared engine (`ChunkStore`,
`repair`, native-network). Inverted Backup itself is out of scope.

### Agent wire protocol (v1)

The protocol lives in `packages/native-network/src/wire.ts` (exported from
`@teamshare/native-network` as `PeerLink`, `openSocket`, `encodeMessage`/`decodeMessage`), so the
Agent, the Publisher Server and the desktop publisher share one implementation. It runs over
HyperDHT Noise streams, which authenticate both ends by their Ed25519 keys.
It uses length-prefixed CBOR frames, capped at 8 MiB. The first message is `hello`, carrying
capabilities, region and role (`agent` or `publisher`); capabilities are negotiated with
`@teamshare/protocol`. The other messages are:

| Message      | Purpose                                                                                                |
| ------------ | ------------------------------------------------------------------------------------------------------ |
| `get`/`data` | Request a chunk by object id (BLAKE2b-256) and reply with bytes or `null`. Every chunk is hashed before use. |
| `report`     | Per-creator inventory claim: allocation, free space, accepting, holdings, releasing.                   |
| `assignment` | Signed publisher assignment. Relayed between Agents while the Publisher is offline.                    |
| `manifest`   | Signed manifest. Requested with `want(hash)` for manifests the current assignment references.          |
| `trust`      | Root-signed delegations and revocations, so a relayed assignment can be verified.                      |

A peer's role only affects counting: `publisher` peers are fetch sources but never counted as
replicas. Agents send their `report`s to publisher peers too: the Publisher Server treats them as
candidates and counts a replica only after fetching and hash-checking sampled chunks from the
Agent itself (see [PUBLISHER.md](../phase5/PUBLISHER.md#agent-peer-protocol-server-and-desktop)).

### TeamShare module behaviour

- **Enrollment and pinning.** Enrollment takes an invitation JSON (`src/invitation.ts`): `v`,
  `creator` (root key hex), `name`, and optionally `origin`, `publisherKey`, `signalingUrls`,
  `delegations`, `revocations` and `sig`. The volunteer must pass `consent: true`; blocked
  creators are refused.
  - When an `origin` is given, it is pinned to the root key. A different key from the same origin,
    or the same key from a different origin, is refused with 409.
  - A present `sig` must verify against the root key. Unsigned invitations are accepted: the
    volunteer trusting the HTTPS page is the trust decision.
  - Assignments and manifests are verified through the creator's `TrustStore`: delegated keys,
    `assign`/`publish` scopes, revocations.
- **Allocations.** Each creator gets a manual storage allocation and a separate live allocation
  (`AgentAllocations`). Their sum may not exceed the module's `storageBytes` and `liveBytes`.
  Shrinking below current use starts a graceful shrink with a deadline of `graceSeconds`.
  Removal ("leave graceful") does the same:
  - copies are released only when the scheduler sees enough fresh, verified replacements, or when
    the deadline passes;
  - "leave immediate" and "block" purge at once (the volunteer's hard override).
- **Pause and schedules.** While paused or outside the UTC schedule windows, the Agent does not
  fetch or serve. The `participating` status flag shows this. Holdings are kept.
- **Scheduler loop.** One round runs at a time:
  1. Drop copies superseded by a re-published manifest.
  2. Call `planRound` with signed assignments, allocations, holdings, verified peer reports, uptime
     prediction, local browser demand and the previous round's announced releases.
  3. Execute drops.
  4. Request missing manifests.
  5. Run fetches through `repair()`, with sources ordered: claimed holders, then Publishers, then
     other peers.
  6. Broadcast reports and persist state.

  The delay to the next round is `nextScanSeconds`, clamped to
  `[minRoundDelayMs, maxRoundDelayMs]`. New assignments, peers or enrollments trigger an earlier
  round.
- **Verification.**
  - Every fetched chunk is hashed against the manifest id before `ChunkStore.put`. The store
    re-verifies on read and evicts corruption, and a periodic `integrityScan` removes damaged chunks
    from holdings so they are repaired.
  - Peer claims count only after spot-checks: `verifySamples` random claimed chunks fetched and
    hashed, at most every `verifyFreshSeconds / 2` per peer and publication.
  - Wrong bytes earn a strike, and 3 strikes ban the peer for 10 minutes. A strike also discards
    that peer's reports and verifications.
  - When a link closes, the peer's claims are discarded (preservation first).
- **Serving.** Chunks are served only for held publications of member creators, and only while
  participating. Native and browser traffic share one token bucket (`uploadBytesPerSecond`, where
  `0` means unlimited). Only browser requests count as demand for recent-demand extras.

## Configuration

Values are resolved in this order: defaults, then the JSON file, then `TEAMSHARE_*` environment
variables, then CLI `--data`. The file location is `--config`, `$TEAMSHARE_CONFIG` or
`<dataDir>/agent.json`. Sizes accept numbers or strings such as `"50 GiB"` or `"20GB"`.

| Key                                     | Env                                      | Default                       | Notes                                                                                                 |
| --------------------------------------- | ---------------------------------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------- |
| `dataDir`                               | `TEAMSHARE_DATA_DIR`                     | `~/.teamshare-agent`          | Identity, token, module data.                                                                         |
| `region`                                | `TEAMSHARE_REGION`                       | `unknown`                     | Self-declared, coarse; diversity hint only.                                                           |
| `logLevel`                              | `TEAMSHARE_LOG_LEVEL`                    | `info`                        | One of `debug`, `info`, `warn`, `error`.                                                              |
| `control.enabled`, `.host`, `.port`     | `TEAMSHARE_CONTROL_HOST`, `_PORT`        | `true`, `127.0.0.1`, `47621`  | The host **must** be loopback (`127.0.0.0/8` or `::1`).                                   |
| `network.name`, `.bootstrap`            | `TEAMSHARE_NETWORK_NAME`, `_BOOTSTRAP`   | `teamshare`, `[]`             | Independent DHT (ADR-001); bootstrap is required, given as `host:port` entries, comma-separated in env. |
| `modules.teamshare.storageBytes`        | `TEAMSHARE_STORAGE_BYTES`                | 10 GiB                        | Module-wide storage cap (sum of creator allocations).                                                 |
| `modules.teamshare.liveBytes`           | `TEAMSHARE_LIVE_BYTES`                   | 1 GiB                         | Module-wide live cap, independent of storage.                                                         |
| `graceSeconds`                          |                                          | 7 days                        | Grace period for shrink and removal.                                                                  |
| `scheduler`                             |                                          | `{}`                          | Overrides for `planRound` params (see REPLICATION.md); unknown keys are rejected.                     |
| `minRoundDelayMs`, `maxRoundDelayMs`    |                                          | 1 s, 3600 s                   | Clamp for the adaptive scan interval.                                                                 |
| `discoveryIntervalMs`, `announceIntervalMs` |                                      | 60 s, 10 min                  | DHT lookups and announces per creator topic.                                                          |
| `verifyIntervalMs`, `verifySamples`     |                                          | 10 min, 2                     | Claim spot-checks.                                                                                    |
| `requestTimeoutMs`, `connectTimeoutMs`  |                                          | 15 s, 10 s                    |                                                                                                       |
| `fetchConcurrency`, `maxPeers`          |                                          | 4, 64                         |                                                                                                       |
| `maxManifestsPerCreator`                |                                          | 100000                        |                                                                                                       |
| `uploadBytesPerSecond`                  |                                          | 0 (unlimited)                 | Global, shared by native and browser serving.                                                         |
| `demandWindowSeconds`                   |                                          | 86400                         | Window for counting browser demand.                                                                   |
| `integrityScanIntervalMs`               |                                          | 6 h                           | Full re-hash of stored chunks.                                                                        |
| `webrtc.signalingUrls`, `.iceServers`, `.maxPeers` | `TEAMSHARE_SIGNALING_URLS`    | `[]`, `[]`, 64                | Browser serving is enabled when any URL is configured or supplied by an invitation.                   |

## Control API

Base `http://127.0.0.1:<port>`. Every `/v1/*` route needs `Authorization: Bearer <token>`, where the
token is the content of `<dataDir>/control.token`. Request bodies must be JSON, at most 8 MiB.
Errors are returned as `{error, message?}`.

| Method & path                                     | Body                                                       | Result                                                   |
| ------------------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------------- |
| `GET /` or `/dashboard`                           | none                                                       | Local dashboard (no auth; the token is entered in the page). |
| `GET /v1/status`                                  | none                                                       | Agent id, version, uptime, network, module statuses.    |
| `GET /v1/teamshare/status`, `/creators`, `/peers` | none                                                       | Module status.                                           |
| `POST /v1/teamshare/enroll`                       | `{invitation, storageBytes, liveBytes?, consent: true}`    | `{creator, signed}`; 400, 403 (blocked) or 409 (pin).   |
| `PUT /v1/teamshare/creators/:creator/allocation`  | `{storageBytes?, liveBytes?}`                              | Shrinks below use are released gracefully.               |
| `POST /v1/teamshare/creators/:creator/leave`      | `{mode: "graceful" \| "immediate"}`                        |                                                          |
| `POST /v1/teamshare/creators/:creator/block`      | `{}`                                                       | Purges, then blocklists.                                 |
| `DELETE /v1/teamshare/blocked/:creator`           | none                                                       | Unblock.                                                 |
| `POST /v1/teamshare/pause`, `/resume`             | `{}`                                                       |                                                          |
| `PUT /v1/teamshare/schedule`                      | `{windows: [{days: [0-6], startMinute, endMinute}]}`      | UTC windows; `[]` means always on.                       |
| `POST /v1/teamshare/assignments`                  | `{assignment: hex}`                                        | Manual import (e.g. sneakernet from the Publisher).      |
| `POST /v1/teamshare/manifests`                    | `{manifest: hex}`                                          | Manual import.                                           |
| `POST /v1/teamshare/scan`                         | `{}`                                                       | Runs the integrity scan now.                             |

## CLI and packaging

```
node apps/agent/dist/main.js start  [--config f] [--data d]
node apps/agent/dist/main.js status [--config f] [--data d]
node apps/agent/dist/main.js enroll --invite <file|https-url> --storage "20 GiB" [--live "2 GiB"] --yes
```

`start` runs in the foreground and stops gracefully on SIGINT/SIGTERM.

The Docker image is defined in `apps/agent/Dockerfile`, built from the repository root:
`docker build -f apps/agent/Dockerfile .`.
- It is multi-stage and runs as the non-root `node` user under `tini`, with a `/data` volume.
- Nothing secret is baked in: the identity and token are generated on first start in `/data`.
- The control API stays on loopback inside the container, so use
  `docker exec <c> node dist/main.js status|enroll`.
- `Dockerfile.dockerignore` keeps `node_modules`, `dist` and `.git` out of the build context.

**The desktop tray app is pending (Phase 8 packaging).** The local dashboard at
`http://127.0.0.1:47621/` is the interim UI. It covers status, pause/resume, enrollment, per-creator
allocations, leave, purge and block.

## Security model

- **Control API.**
  - It refuses non-loopback binding, both in config validation and in the server itself.
  - It needs a 256-bit random bearer token, compared in constant time and stored in
    `control.token` with mode `0600`. On Windows, file permissions come from the user profile
    directory: no ACL hardening is done.
  - It rejects Host headers other than loopback names (DNS rebinding) and cross-origin `Origin`
    headers (CSRF from web pages).
  - Responses use `no-store` and `nosniff`. The dashboard has a nonce CSP and keeps the token only
    in `sessionStorage`. Logs redact secret-like fields.
- **Identity.** `identity.json` holds the Ed25519 secret key with mode `0600`. Anyone who can read
  the data directory can impersonate the Agent.
- **What is trusted:**
  - Creator root keys pinned at enrollment.
  - Delegated server and desktop keys, through `TrustStore` (scopes and revocations).
  - Content, by BLAKE2b hash only.
- **What is not trusted:**
  - Peers' bytes: always hashed.
  - Peers' claims: counted only after spot-checks, and only while fresh and connected.
  - Peers' roles and regions: self-declared and used only as hints.
  - Relayed assignments and manifests: signature-checked.
- **Isolation.**
  - Each creator's chunks live in its own namespace with its own allocation, so one creator never
    borrows another's space. This is tested.
  - Blocklisted creators cannot re-enroll or push content.
  - Manifests are stored only if the current assignment references them.

## Test evidence

Tests are in `apps/agent/test`. They use a real local HyperDHT testnet (4 nodes, same topology as
`hyperdht/testnet.js`), real Noise connections and a real `ChunkStore` on disk. Nothing is mocked.
The `startSeed` helper (`src/seed.ts`) is a minimal Publisher-like peer speaking the Agent wire
protocol.

| File                  | What it proves                                                                                                                                                         |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `replication.test.ts` | Three Agents plus a seed reach `minReplicas = 2` with hash-verified bytes, then settle at exactly two. After the seed and one holder stop, the spare repairs from the remaining Agent. A restarted Agent keeps its identity, holdings and assignment from disk. A new Agent receives the assignment and manifest relayed by peers while the Publisher is offline. |
| `safety.test.ts`      | No cross-creator borrowing: one creator is full and flags insufficient capacity while the other is unaffected. A corrupted peer's chunks are rejected, the peer gets a strike, and correct bytes come from elsewhere. Pause stops all fetching, and resume restarts it. Graceful leave keeps the copy while the only other holder is offline (stale), and releases only once two fresh, verified replacements exist. A connected peer's stale claim (older than `reportFreshSeconds`) does not justify a release. |
| `api.test.ts`         | Enrollment through the control API (refused without consent), replication and WebRTC signaling registration. Then allocation change, schedule validation, pause, the origin pin (409 for an impostor key), block (purge, then 403 on re-enroll) and unblock. |
| `unit.test.ts`        | Config precedence and loopback enforcement; identity and token persistence, plus `0600` permissions on POSIX; wire codec malformed-frame rejection; invitation signature and tampering; CLI parsing. Control API: 401 without a token or with a wrong one, Host and Origin checks, dashboard CSP, and that tokens are not logged. |

Commands, run from the repository root:

```
pnpm exec vitest run apps/agent
pnpm exec tsc -b apps/agent
pnpm exec eslint apps/agent
```

## Limitations

- **Localhost only.** All networking tests run on one machine. There is no NAT, packet-loss,
  latency or multi-host testing, and no long-running churn or load test. Real-world replication
  times and capacity are unmeasured.
- **Desktop tray app** is not implemented (Phase 8). Signed updates and multi-platform installers
  are pending too.
- **Docker image** is built and smoke-tested (non-root, entry module loads) in the `Containers`
  GitHub Actions workflow; x64 + ARM64 builds run on tags. It has not been run as a long-lived
  service on real networks.
- **Peer reports are not signed.** They are only authenticated by the Noise channel, so they can't
  be shown to third parties.
- **Claim verification is a spot-check.** A peer can proxy chunks from someone else. Phase 7
  storage challenges and receipts are the real fix.
- **Strict manifest match.** A manifest is accepted only when its publication, kind, `size` and
  `chunkSize` equal the policy. Publishers must emit policies accordingly.
- **Tombstones.** Only assignment tombstones are honoured. The Agent doesn't follow the catalog
  chain.
- **Bandwidth** is limited globally, not per creator. There are no per-peer request quotas beyond
  the strike/ban system.
- **Network migration.** There is no default public bootstrap: one must be configured. Dual-network
  migration (ADR-001) isn't implemented in the Agent yet.
- **Orphaned data.** Chunks of a publication whose manifest is unknown at restart aren't counted in
  holdings. They stay in the store until the creator is purged. Holdings over-count duplicate chunk
  ids within one publication.
- **Live allocations** are enforced and reported, but Phase 6 live ingest and DVR use is not wired
  into the Agent yet.
- **Restart over budget.** If persisted allocations exceed a reduced module cap, the affected
  creator is restored with a zero allocation and released gracefully.
- **WebRTC reconnect.** `webrtc-gateway` now re-registers with capped exponential backoff after a
  signaling WebSocket drop (on by default). This is covered by unit tests only, not by long-running
  network tests.
