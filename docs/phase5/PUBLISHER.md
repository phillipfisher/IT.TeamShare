# Phase 5 — Publisher Server, Desktop Publisher and CMS integration

Status: implemented and tested on localhost (Windows, Node 24). **Not production-ready.**
Several items depend on CMS changes that ADR-005 says need separate approval; they are listed
in [Required CMS extensions](#required-cms-extensions-pending-approval). The desktop **GUI**
does not exist yet; this phase delivers the desktop engine plus a CLI.

## Architecture

```
packages/publisher-core   shared pipeline (server + desktop)
  jobs.ts         persistent SQLite job queue (synchronous=FULL), sequential JobRunner,
                  idempotency keys, cancellation, crash re-queue
  pipeline.ts     probe -> encode (planLadder target size) -> package (public or AEAD) ->
                  store chunks -> sign manifest (delegated key) -> commit -> seed
  catalog.ts      authoritative single-writer catalog: monotonic seq, hash chain,
                  tombstones, signed by the delegated server key, exclusive lock file
  commit.ts       server commit: refuses unless the complete server copy verifies
  servercopy.ts   re-hashes every chunk of the server copy (ADR-010 / D-4 invariant)
  schedule.ts     release modes immediate | scheduled | ready, public pre-release view
  keys.ts         per-publication AEAD keys (KEK-wrapped at rest), key-release decision
  assignments.ts  signed replication assignments (replication package) + slider settings
  seeding.ts      Seeder: speaks the Agent peer protocol (role "publisher") over HyperDHT,
                  membership, signed Agent inventory claims, independent replica
                  verification (server fetches + hash-checks over the same protocol)
  transfer.ts     resumable chunk-level desktop -> server package transfer
  cleanup.ts      desktop cleanup gate (N verified replicas AND fresh verified server copy)
  handoff.ts      CMS upload-handoff / metadata-return payload, HMAC-signed callback
  pkce.ts         system-browser PKCE client (pending CMS), credential store
  desktop.ts      DesktopPublisher: isolated profiles, offline prep, queue, desktop-first
                  seeding, cleanup
  paths.ts        import-root confinement, upload-name and relative-path validation,
                  playlist-input sniffing (FFmpeg LFI/SSRF mitigation)

apps/publisher-server
  src/server.ts       node:http server: job API, uploads, packages, catalog, keys,
                      assignments, Agent inventory, dashboard API
  src/auth.ts         CmsJwtAuthenticator (ES256 via jose), Principal mapping
  src/http.ts         CSRF (HMAC double-submit), security headers, body limits, rate limits
  src/uploads.ts      resumable source uploads (offset-based PUT)
  src/config.ts       env / *_FILE configuration
  src/main.ts         CLI: serve | keygen | delegate | revoke
  src/desktop-cli.ts  desktop CLI: init | login | set-token | add | run | status | cleanup
  public/             static dashboard (no build step, no inline script)
  Dockerfile          multi-stage, non-root, /data volume, no secrets baked in
```

### Pipeline and durability

Every stage writes its result to the job's persisted state, so a restarted job skips the
stages it already finished. If an encode is interrupted, it restarts from scratch, because a
partial FFmpeg output is never trusted. Once an encode completes it writes a
`.encoded-complete` marker. A commit failure that can be retried puts the job in `waiting`,
and the retry does **not** re-encode (tested). Cancelling a job discards its uncommitted
output: its chunks, its key and its work directory. After commit, cancelling no longer
applies; to delete a publication, tombstone it. The source file is opened read-only and is
never modified or deleted. The one exception is a server upload: that file is the server's
own transfer copy and is removed once the job is done or cancelled.

### Server-copy invariant (ADR-010 / D-4)

- **Server jobs:** `localCommitter` re-hashes every stored chunk before it writes the catalog
  entry.
- **Desktop jobs:** `PackageReceiver.commit` re-verifies the complete received package before
  it writes the entry.
- **Status checks:** status reports re-verify the copy when the cached result is older than
  `serverCopyRecheckSeconds` (default 300 s).

The dashboard shows `server-copy-missing` if verification fails.

### Desktop cleanup gate

`evaluateCleanup` allows deleting local _encoded_ data only when all of these hold:

- the server reports the publication as committed;
- the manifest hash matches;
- the server copy is complete, with a verification younger than `maxVerificationAgeSeconds`;
- `verifiedReplicas >= minVerifiedReplicas` (default 2).

The `never` mode keeps everything.

A replica counts only after the **server itself** connects to the Agent over HyperDHT and
hash-verifies the chunks it fetches. An Agent's claim alone never counts, and the server's
own key is excluded.

### Agent peer protocol (server and desktop)

The Publisher Server and the desktop seed Agents with the same PeerLink wire protocol the Agents
use among themselves (`packages/native-network/src/wire.ts`, see
[AGENT.md](../phase4/AGENT.md#agent-wire-protocol-v1)), as role `publisher`. The `Seeder` in
`packages/publisher-core/src/seeding.ts`:

- admits only Agents allowed by the membership policy (DHT firewall; at most 2 links per key)
  and drops links of Agents that become blocked;
- pushes the trust objects (root, delegations, revocations) and the current signed replication
  assignment on connect, and the assignment again whenever the catalog or the sliders change;
- answers `want` for manifests of active publications;
- serves `get` only for chunks of committed, active (non-tombstoned) publications;
- accepts `report`s only from role `agent` peers of this creator and ignores pushed
  assignments, manifests and trust from peers. It never serves viewers.

**Verified replicas.** Agent `report`s (holdings, `releasing`) and signed HTTP claims
(`POST /api/agents/inventory`) only produce **candidates**: full holdings of active
publications, minus anything the Agent is releasing, with a fresh timestamp (?300 s). Withdrawn
claims drop the replica at once. For each candidate the server fetches up to `replicaSample`
(default 8) randomly chosen chunks from that Agent over the wire and hash-checks them itself.
Missing or wrong bytes drop the replica; an unreachable Agent changes nothing, and its earlier
verification ages out after the TTL. Programmatic server options: `replicaSample` (8),
`replicaTtlSeconds` (86 400), `replicaRecheckSeconds` (3600; re-verify an already verified
replica after this) and `replicaRetryMs` (15 000; minimum gap between attempts per Agent and
publication). Server logs show `replica verified` / `replica not verified` lines. `assertNotSource` guarantees that the source file is outside the
directories being cleaned.

### Release modes and key withholding

| mode        | metadata visible             | key released                                                  |
| ----------- | ---------------------------- | ------------------------------------------------------------- |
| `immediate` | at commit                    | at commit (to entitled viewers)                               |
| `scheduled` | at commit (`released:false`) | not before `publishAt`, latched by `tick()`                   |
| `ready`     | at commit (`released:false`) | once the server copy is complete and minReplicas are verified |

Keys are withheld from **everyone** before release, including publishers and admins.

Private manifests carry no plaintext title. The public pre-release view
(`/api/publications`) shows the title from the catalog record, which is deliberate: the spec
allows public pre-release metadata. Creators who want the title hidden can use a neutral title.

## HTTP API (Publisher Server)

All routes live under `/api/`; the spec's endpoint names are provisional. JSON responses are
sent with `cache-control: no-store`.

Auth uses either the CMS JWT in the `token` cookie or `Authorization: Bearer`. The roles are:

- **publish:** `owner`, `admin`, `con_publisher`;
- **admin:** `owner`, `admin`.

A "mutation" is a non-GET request authenticated by cookie. It needs an `Origin` in
`publicOrigin ∪ allowedOrigins`, plus `x-csrf-token` matching the `ts_csrf` cookie, with an
HMAC bound to the user. Bearer requests skip CSRF, but a foreign `Origin` is still refused.

| method & path                                    | auth                   | purpose                                                                                 |
| ------------------------------------------------ | ---------------------- | --------------------------------------------------------------------------------------- |
| GET `/healthz`                                   | none                   | liveness                                                                                |
| GET `/dashboard/` (+ `.js`, `.css`)              | none (data needs auth) | static dashboard                                                                        |
| GET `/api/trust`                                 | none, CORS `*`         | creator root, delegations, revocations (base64 signed objects)                          |
| POST `/api/trust`                                | admin + mutation       | add `{delegations?, revocations?}` (base64 root-signed objects); see "Live trust" below |
| POST `/api/trust/reload`                         | admin + mutation       | re-read `TEAMSHARE_DELEGATIONS_FILE`/`_REVOCATIONS_FILE`; 409 when neither is set       |
| GET `/api/catalog?since=N`                       | none, CORS `*`         | signed catalog entries `{seq, entry(b64)}` (≤1000), head                                |
| GET `/api/catalog/checkpoint`                   | none, CORS `*`         | signed `catalog-checkpoint` (CBOR) for replica bootstrap; see `docs/PROTOCOL.md` ?5         |
| GET `/api/publications`, `/api/publications/:id` | none, CORS `*`         | public (pre-release) metadata incl. `released`                                          |
| GET `/api/manifests/:id`                         | none, CORS `*`         | signed manifest (CBOR); 404 after tombstone                                             |
| GET `/api/assignments`                           | none                   | current signed replication assignment (CBOR)                                            |
| POST `/api/agents/inventory`                     | signed Agent claim     | queues server-side HyperDHT verification; 202                                           |
| OPTIONS/POST `/api/keys/:id`                     | viewer JWT             | **interim** key release `{key: hex, keyEpoch}` / 401 / 403 / 404                        |
| GET `/api/session`                               | any user               | user, roles, CSRF token (also sets `ts_csrf` cookie)                                    |
| GET `/api/dashboard`                             | publish                | metrics, settings, independent warnings, publications                                   |
| GET/PUT `/api/policy`                            | publish / admin + mut. | sliders `{replication:{minReplicas,maxExtraReplicas,recentWindowDays}, membership}`     |
| GET `/api/publications/:id/status`               | publish                | `{committed, manifestHash, serverCopy, verifiedReplicas}` (desktop cleanup gate)        |
| POST `/api/publications/:id/tombstone`           | admin + mutation       | catalog tombstone; deletes key, server chunks, replica records                          |
| POST `/api/jobs`                                 | publish + mutation     | create job from `{source:{uploadId}}` or `{source:{importPath}}`                        |
| GET `/api/jobs`, `/api/jobs/:id`                 | publish                | own jobs (all for admins); includes the `handoff` payload                               |
| POST `/api/jobs/:id/cancel`                      | publish + mutation     | cancel                                                                                  |
| POST `/api/uploads`                              | publish + mutation     | `{name, size}` → 201 `{id, offset:0}`                                                   |
| GET / PUT `?offset=` / DELETE `/api/uploads/:id` | owner (+ mutation)     | resumable upload; wrong offset → 409, overflow → 413                                    |
| POST `/api/packages`                             | publish + mutation     | desktop: begin transfer with signed manifest (+ key for private)                        |
| GET `/api/packages/:id`                          | publish                | missing chunk list                                                                      |
| PUT `/api/packages/:id/chunks/:i`                | publish + mutation     | idempotent, hash-verified chunk                                                         |
| POST `/api/packages/:id/commit`                  | publish + mutation     | verify complete copy, write catalog entry                                               |

### Live trust

Delegations and revocations change without a restart. `POST /api/trust` takes
`{"delegations": [b64...], "revocations": [b64...]}` with root-signed objects as printed by
`teamshare-publisher-server delegate|revoke`, and returns `{added: {delegations, revocations},
root, delegations, revocations}`.

- **Verification.** Every object must be the canonical encoding of a `delegation`/`revocation`
  signed by the creator root for this creator. The batch is dry-run on a scratch `TrustStore`
  replaying the current state, so it is all or nothing: a forged, unsigned, foreign or
  non-canonical object, a stale epoch or a delegation of a revoked key gets 400 and changes
  nothing. Known objects are ignored (idempotent). Each list holds at most 256 objects, the
  Agent's limit.
- **Durability.** New objects are written to `dataDir/trust.json` (temp file, fsync, rename)
  before they take effect. At start the server loads the configured objects (invalid ones fail
  start-up, as before) plus `trust.json` (invalid entries are logged and skipped); delegations
  are applied in epoch order, then revocations.
- **Effect.** The objects are applied to the `TrustStore` shared by the catalog writer, the
  package receiver and the pipeline, so a revoked key's next `begin`, chunk `PUT` or `commit` is
  refused with 400 at once, and new delegates can publish at once. The full lists are then
  pushed as a wire `trust` message to every connected Agent (and to every Agent on connect).
- **Files.** When `TEAMSHARE_DELEGATIONS_FILE` or `TEAMSHARE_REVOCATIONS_FILE` is set,
  `POST /api/trust/reload` re-reads them through the same path. There is no file watcher or
  signal handler: SIGHUP does not exist on Windows. Removing an object from a file does not
  remove it; use a revocation.

### Job creation body

`POST /api/jobs` takes these fields; the source is required.

| field            | type                                                | required | default         | notes                                               |
| ---------------- | --------------------------------------------------- | -------- | --------------- | --------------------------------------------------- |
| `source`         | `{uploadId}` or `{importPath}`                      | yes      |                 | `importPath` is relative to `TEAMSHARE_IMPORT_ROOT` |
| `kind`           | `"vod"` or `"file"`                                 | no       | `"vod"`         |                                                     |
| `title`          | string                                              | no       | the source name |                                                     |
| `private`        | boolean                                             | no       |                 |                                                     |
| `targetBytes`    | integer                                             | no       |                 |                                                     |
| `maxRenditions`  | integer, 1–8                                        | no       |                 |                                                     |
| `segmentSeconds` | integer, 1–30                                       | no       |                 |                                                     |
| `release`        | `"immediate"`, `"scheduled"` or `"ready"`           | no       |                 |                                                     |
| `publishAt`      | unix seconds                                        | no       |                 |                                                     |
| `access`         | `{minSubscriptionLevel?: number, roles?: string[]}` | no       |                 |                                                     |
| `externalRef`    | string                                              | no       |                 | CMS reference                                       |
| `idempotencyKey` | string                                              | no       |                 | can be sent as the `Idempotency-Key` header instead |

If a create is retried with the same idempotency key, it returns the original job with 200.
Reusing the key for a different upload returns 409.

## CMS contract used (verified in `docs/phase0/CMS-FINDINGS.md`)

- **Token:** an ES256 JWT, verified against the configured **public** JWK
  (`TEAMSHARE_CMS_JWK`). A private JWK is refused at startup.
- **Algorithms:** only `ES256` is accepted. `alg=none`, HS256 key confusion, a forged
  signature or a tampered payload all return 401 (tested).
- **Required claims:** `exp` and `sub` are required. `nbf`/`exp` are checked with a 30 s
  tolerance.
- **Audience:** the CMS issues no `iss`/`aud`. An `aud` check runs only when
  `TEAMSHARE_JWT_AUDIENCE` is set.
- **Claims mapped:** `Id` (falling back to `sub`), `Display`, repeated `role`, and
  `SubscriptionLevel` (a number or numeric string).
- **Unverified assumption:** the role claim name is `role`. This should be confirmed against
  a real CMS token before deployment.
- **Revocation (D-3, interim mitigation only):**
  - `TEAMSHARE_JWT_MAX_AGE_SECONDS` rejects tokens whose `iat` is older than the limit;
    `iat` is required when this is set.
  - `CmsJwtAuthenticator` accepts a `revalidate(principal)` hook, which fails closed.
  - **Real revocation needs the CMS.** Without it, a stolen token stays valid until `exp`,
    which can be up to 7 days.

## Required CMS extensions (pending approval)

| #   | Extension                                                                                                       | Why                                                | TeamShare side today                                                                                                                                                                                                         |
| --- | --------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | Authorization endpoint + PKCE (S256) token endpoint for a native client with a loopback redirect                | system-browser desktop login                       | `pkceLogin` client implemented and tested against a local fixture authorization server; `desktop-cli login` reads `TEAMSHARE_CMS_AUTHORIZE_URL/TOKEN_URL/CLIENT_ID`. Interim: `set-token` stores a JWT obtained out of band |
| 2   | Key-release endpoint in the CMS (entitlement is CMS data)                                                       | ADR-005                                            | Interim `POST /api/keys/:id` on the Publisher Server, using the JWT's `SubscriptionLevel`/`role` and the publication access policy                                                                                           |
| 3   | Token revocation / session check (D-3)                                                                          | 7-day tokens with no revocation                    | `maxTokenAgeSeconds` + `revalidate` hook                                                                                                                                                                                     |
| 4   | `aud` claim (e.g. `teamshare`)                                                                                  | prevent cross-service token reuse                  | optional `expectedAudience`                                                                                                                                                                                                  |
| 5   | Upload-handoff consumer that accepts the signed callback and stores the publication id/status per content item  | metadata return                                    | `HttpHandoffNotifier` + payload below                                                                                                                                                                                        |
| 6   | Cookie scope so the CMS `token` cookie reaches the Publisher Server (same site, cookie `Domain` set)             | dashboard cookie auth and credentialed key release | otherwise only Bearer works                                                                                                                                                                                                  |
| 7   | Service tokens for server-to-server calls (CMS → Publisher job creation)                                        | automation without a user session                  | a user JWT with a publish role works today                                                                                                                                                                                   |

No CMS repository was modified. Tests use a locally generated ES256 key pair, clearly marked
as a test fixture.

## Upload handoff / metadata return (TeamShare-side contract)

1. The CMS creates an upload (`POST /api/uploads`) and PUTs the bytes.
2. It creates a job with `externalRef` (the CMS content id) and an `Idempotency-Key`.
3. When the job finishes (`done`, `failed` or `cancelled`), the server POSTs JSON to the
   **operator-configured** `TEAMSHARE_HANDOFF_URL`. It never uses a caller-supplied URL, so
   this is not an SSRF vector.
   - The URL must be https; loopback is the only exception.
   - Redirects are refused and there is a 10 s timeout.
   - The same payload is always available at `GET /api/jobs/:id` (`handoff`), so the CMS can
     poll instead.

```json
{
  "v": 1,
  "jobId": "…",
  "externalRef": "cms:42",
  "status": "done",
  "stage": "done",
  "progress": 1,
  "publication": "…",
  "manifestHash": "hex",
  "catalogSeq": 7,
  "private": true,
  "release": "scheduled",
  "publishAt": 1900000000,
  "warnings": [],
  "error": null,
  "at": 1760000000
}
```

The callback carries two headers:

- `x-teamshare-timestamp: <unix seconds>`;
- `x-teamshare-signature: hex(HMAC-SHA256(TEAMSHARE_HANDOFF_SECRET, "<ts>.<body>"))`.

The receiver must use a constant-time compare and reject timestamps more than ±300 s from its
clock. `verifyHandoff` in publisher-core is the reference implementation.

## Desktop publisher

`DesktopPublisher` (publisher-core) gives each profile its own isolated set of state:

- **Profile directory:** `<home>/profiles/<name>`, where `<name>` matches `[a-z0-9-]`.
- **Keys:** its own desktop key, which the creator root delegates offline with role
  `desktop`, scope `publish`.
- **Credential:** stored in a 0600 file. An OS keychain is pending.
- **Storage:** its own chunk store, key store and sequential job queue.

The workflow:

1. **Offline preparation.** Probe, encode, package and sign need no network. The job waits
   in `waiting` until the server is reachable (tested).
2. **Resumable transfer.** `POST /api/packages` returns the missing chunk indices, and only
   those are PUT. The tested scenario:
   - an outage after 3 chunks;
   - the server process restarts;
   - only the `total-3` missing chunks are uploaded afterwards.
3. **Desktop-first seeding.** After the server commits, the desktop serves its chunks to
   Agents over HyperDHT with the Agent peer protocol, relaying the server's signed assignment
   and trust objects and answering manifest wants (tested with a real Agent). Agents choose
   their sources themselves (peers that claim the publication first, then publishers), so the
   desktop is not guaranteed to be preferred over the server.
4. **Cleanup** runs only through the gate above. The source is never touched (tested).

CLI: `node apps/publisher-server/dist/desktop-cli.js <init|login|set-token|add|run|status|cleanup> --profile NAME`.
The **GUI shell** (tray, system-browser login button, progress UI) is **pending**.

## Configuration (server)

Every variable also accepts `<NAME>_FILE`, which reads the value from a file (for Docker
secrets).

**Core and keys**

| Variable                    | Default  | Meaning                                                  |
| --------------------------- | -------- | -------------------------------------------------------- |
| `TEAMSHARE_DATA_DIR`        | `/data`  | data directory                                           |
| `TEAMSHARE_HOST`            |          | listen host                                              |
| `TEAMSHARE_PORT`            | `8080`   | listen port                                              |
| `TEAMSHARE_CREATOR_ROOT`    |          | creator root public key, hex                             |
| `TEAMSHARE_SERVER_KEY_SEED` |          | server signing seed, hex; keep it secret and use `_FILE` |
| `TEAMSHARE_DELEGATIONS`     |          | base64 signed delegations, comma-separated               |
| `TEAMSHARE_REVOCATIONS`     |          | base64 signed revocations, comma-separated               |
| `TEAMSHARE_KEK`             |          | 32-byte hex KEK for private publication keys at rest     |

With `TEAMSHARE_DELEGATIONS_FILE` / `TEAMSHARE_REVOCATIONS_FILE` (objects separated by commas
or whitespace), `POST /api/trust/reload` re-reads the files at runtime; objects added at runtime
are kept in `dataDir/trust.json`.

**CMS authentication**

| Variable                        | Meaning                    |
| ------------------------------- | -------------------------- |
| `TEAMSHARE_CMS_JWK`             | public JWK JSON            |
| `TEAMSHARE_JWT_AUDIENCE`        | optional `aud` to require  |
| `TEAMSHARE_JWT_MAX_AGE_SECONDS` | optional maximum token age |

**Origins and CSRF**

| Variable                        | Default          | Meaning                                      |
| ------------------------------- | ---------------- | -------------------------------------------- |
| `TEAMSHARE_PUBLIC_ORIGIN`       |                  | the dashboard's origin                       |
| `TEAMSHARE_ALLOWED_ORIGINS`     |                  | extra mutation origins                       |
| `TEAMSHARE_KEY_RELEASE_ORIGINS` |                  | website origins for credentialed key release |
| `TEAMSHARE_CSRF_SECRET`         | random per start | CSRF secret                                  |

**Network**

| Variable                | Meaning                                                   |
| ----------------------- | --------------------------------------------------------- |
| `TEAMSHARE_IMPORT_ROOT` | imports are disabled when unset                           |
| `TEAMSHARE_DHT_SEED`    | DHT key seed; default is persisted at `dataDir/dht-seed` |
| `TEAMSHARE_BOOTSTRAP`   | `host:port,...`                                           |
| `TEAMSHARE_DHT_NAME`    | DHT name                                                  |

**Limits**

| Variable                      | Meaning                               |
| ----------------------------- | ------------------------------------- |
| `TEAMSHARE_QUOTA_BYTES`       | storage quota                         |
| `TEAMSHARE_MAX_UPLOAD_BYTES`  | maximum upload size                   |
| `TEAMSHARE_STORAGE_LOW_BYTES` | threshold for the storage-low warning |

**Handoff**

| Variable                   | Meaning                          |
| -------------------------- | -------------------------------- |
| `TEAMSHARE_HANDOFF_URL`    | operator-configured callback URL |
| `TEAMSHARE_HANDOFF_SECRET` | HMAC secret                      |

**Desktop CLI**

| Variable                      | Meaning                                       |
| ----------------------------- | --------------------------------------------- |
| `TEAMSHARE_DESKTOP_HOME`      | default `~/.teamshare-desktop`                |
| `TEAMSHARE_CMS_AUTHORIZE_URL` | PKCE authorization endpoint (pending the CMS) |
| `TEAMSHARE_CMS_TOKEN_URL`     | PKCE token endpoint (pending the CMS)         |
| `TEAMSHARE_CMS_CLIENT_ID`     | PKCE client id (pending the CMS)              |

Operator CLI:

- `main.js keygen` prints a seed and public key.
- `main.js delegate --root-seed-file F --delegate HEX --role server|desktop|live [--scopes] [--days] [--epoch]`:
  run this on the offline root machine.
- `main.js revoke`.
- `main.js serve`.

## Security model

- **Authentication.** The CMS JWT is the only user system; there are no local accounts.
  Missing or invalid tokens get 401 with `WWW-Authenticate`; a wrong role gets 403.
- **CSRF.**
  - The double-submit token is `nonce.HMAC(secret, userId.nonce)` in an HttpOnly
    SameSite=Strict cookie plus the `x-csrf-token` header.
  - An `Origin` allowlist (with Referer as fallback) applies to every cookie-authenticated
    mutation.
  - Bearer clients with a foreign Origin are refused.
- **Security headers.**
  - CSP: `default-src 'none'` with `self`-only scripts and styles and no inline code.
  - `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP,
    `CORP: same-origin` (public catalog routes are cross-origin) and a Permissions-Policy.
  - HSTS when the public origin is https.
  - The dashboard renders with `textContent` only.
- **Path safety.**
  - Imports are confined to `TEAMSHARE_IMPORT_ROOT` after `realpath`, so symlink escapes are
    refused.
  - `..`, absolute, drive, UNC, `%`-encoded, backslash and Windows device names are refused,
    and only regular files are accepted.
  - Upload names are restricted to a safe character set.
  - Upload and job ids are `[A-Za-z0-9_-]` only.
- **FFmpeg input.** Inputs that look like playlists or concat lists (`#EXTM3U`, `ffconcat`,
  `[playlist]`, SDP, XML) are refused before probing, to block FFmpeg local-file and SSRF
  tricks. `@teamshare/media` also passes `-protocol_whitelist file` to FFmpeg and ffprobe
  and refuses reference-following demuxers (hls, concat, sdp, ...) after probing.
- **Keys.**
  - Private publication keys are wrapped with the KEK at rest.
  - They are released only by the interim endpoint, with `no-store`, after the JWT, the
    access policy and the schedule all pass. Every release is logged.
  - Tombstoning a publication deletes its key.
- **Integrity.**
  - Manifests are signed by delegated keys and checked against the `TrustStore`.
  - The catalog is a hash-chained, signed, single-writer log with an exclusive lock file.
  - Chunks are hash-verified at every hop.
  - The server and desktop catalogs reject manifests from another creator or an undelegated
    key (tested).
- **Agents.**
  - Inventory claims are Ed25519-signed and carry a fresh timestamp (±300 s).
  - Timestamps must increase per agent (replay protection), and each agent may claim once
    per 5 s.
  - The membership allow/block list applies.
  - Wire `report`s and HTTP claims are candidates only. Replicas count only after the server's
    own verification over HyperDHT, and records expire after 24 h.
- **Limits.** Request and body size limits apply, plus per-IP and key-release rate limits.
  Rate limits are kept in memory.
- **Logging.** Key-release log lines include the CMS user id. Treat them as personal data.

## Test evidence (localhost, Windows, Node 24, ffmpeg-static)

Command: `npx --yes pnpm@12.29.0 exec vitest run packages/publisher-core apps/publisher-server`.
Result: **6 files, 32 tests passed**, in about 9 s wall time.

| file                                                | what it proves (real components)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/publisher-core/test/core.test.ts` (13)    | path traversal (`..`, absolute, UNC, encoded, device), import-root confinement, playlist rejection; catalog seq/chain/tombstone/lock/reopen + `CatalogReplica` acceptance; wrong-creator/undelegated rejection; scheduled key withholding incl. for admins, entitlement, tombstoned 404; readiness; server-copy verification; cleanup reasons; signed assignments accepted by `AssignmentBook`; job idempotency + crash re-queue; handoff HMAC; PKCE (S256 verifier checked by a local fixture AS, forged state rejected, non-https refused) |
| `packages/publisher-core/test/pipeline.test.ts` (4) | real FFmpeg encode → package → store → sign → commit; crash mid-encode + restart resumes; retryable commit does not re-encode; cancel discards output but not the source; private AEAD key decrypts chunk 0                                                                                                                                                                                                                                                                                                                      |
| `apps/publisher-server/test/auth.test.ts` (7)       | real HTTP: valid Bearer/cookie; missing/expired/forged/`alg=none`/HS256-confusion/tampered → 401; viewer → 403, publisher on admin route → 403; `aud`, max-age, revalidate (fail-closed); private JWK refused; CSRF missing/mismatched/no-Origin/wrong-Origin/other-user → 403; Bearer + foreign Origin → 403; import and upload-name traversal → 400; headers and static whitelist                                                                                                                                              |
| `apps/publisher-server/test/publish.test.ts` (3)    | upload interrupted mid-PUT resumes from the persisted offset (wrong offset → 409); private scheduled VOD via the job API; idempotent retry; signed handoff callback; server-copy complete; dashboard warnings; admin sliders change the signed assignments; pre-release metadata public; key 403 `not-released` before `publishAt` (also for admins), 200 after, decrypts the stored chunk; 401/403 for unauthenticated, under-entitled, bad Origin; tombstone (catalog op, manifest/key 404, assignment tombstone, 409 on repeat)  |
| `apps/publisher-server/test/desktop.test.ts` (1) | desktop prepares offline ? `waiting`; server outage injected after 3 chunk PUTs **and the server process restarted**; only `total-3` chunks are re-sent; desktop catalog record; cleanup refused (`insufficient-replicas`); a **real Agent** (blocked at the server) replicates all chunks **from the desktop** over the Agent peer protocol on a real HyperDHT testnet; after unblocking, the server verifies the replica over HyperDHT; cleanup is then allowed, local chunks are deleted and the source remains |
| `apps/publisher-server/test/replication.test.ts` (4) | real Publisher Server + 3 real Agents on a HyperDHT testnet: Agents replicate from the server on their own and `verifiedReplicas >= 2` via the API and dashboard; a forged report (wrong bytes) and a stale report never count, an honest fresh one does; HTTP claims: forged signature/replay ? 400, unreachable Agent never counted; a blocked member is ignored and disconnected; a tombstoned publication's chunks and manifest are not served |
| `apps/publisher-server/test/trust.test.ts` (5) | live trust on the real server + a real Agent on a HyperDHT testnet: `POST /api/trust` 401 unauthenticated, 403 for publishers, foreign Origin and cookie without CSRF; self-signed, foreign-creator, wrong-signer, tampered, garbage, wrong-type and mixed batches → 400 and nothing changes; a live delegation lets the new desktop key publish (begin/PUT/commit) and reaches the Agent; a live revocation refuses the in-flight commit and new packages at once, blocks re-delegation, reaches the connected Agent; delegations/revocations persist across a restart; `POST /api/trust/reload` re-reads a delegations file (409 when none is configured) |

Static checks for these dirs are clean: `tsc -b`, `tsc -p tsconfig.tests.json`, `eslint` and
`prettier`.

Manual smoke test: `main.js keygen` + `delegate`, then `serve` with an unreachable bootstrap.
`/healthz` returns 200, `/api/trust` 200, `/api/jobs` 401 and `/dashboard/` 200. The API is
up immediately, while seeding starts in the background.

## Limitations (not production-ready)

- **Untested environments.** Testing has been on localhost and the HyperDHT testnet only. No
  multi-network/NAT test and no load test.
- **Docker.** The image is built and smoke-tested (non-root, entry module loads) by the
  `Containers` CI workflow. It has not been run as a long-lived service on real networks.
- **Pending desktop pieces.**
  - The desktop GUI is pending.
  - There is no OS keychain: the credential is a 0600 file.
  - PKCE is pending the CMS endpoints.
- **Interim CMS-side features.** Key release is interim and TeamShare-side (ADR-005).
  Revocation is mitigation-only (D-3).
- **Single process.**
  - Rate limits and the CSRF secret live in memory per process. Set `TEAMSHARE_CSRF_SECRET`
    for stability across restarts.
  - There is a single writer per creator; HA is out of scope.
- **Memory.** `packageHls` (media) holds a full HLS package in memory, so very large VODs
  need memory proportional to their encoded size. `packageLargeFile` streams.
- **Replica verification.** Verification samples 8 random chunks per check (`replicaSample`);
  an Agent could pass by holding only most chunks until the next re-check.
- **Trust changes.** Trust only grows: a delegation can be ended only by a revocation (or its
  expiry), not by deleting it from the configuration. Revoking the server's own key stops its
  catalog writes until a new server key is configured and the server restarted. Agents that are
  offline learn a revocation only when they reconnect.
- **Agent claims.** Claims are not yet tied to the Phase 7 storage-challenge and receipt
  system.

## Bugs / gaps found in other packages (not modified — out of scope)

1. Fixed: `@teamshare/protocol` `CatalogReplica` could not replay history signed by delegations
   that later expired or were revoked, or that referenced tombstoned manifests. Replicas now
   bootstrap from a signed `catalog-checkpoint` (`GET /api/catalog/checkpoint`,
   `CatalogWriter.checkpoint()`, `CatalogReplica.fromCheckpoint`). The checkpoint must be signed
   by a key currently delegated for `server`/`catalog`, and manifests are accepted by the hash it
   endorses.
2. Fixed: `@teamshare/replication` policies now carry an optional signed `chunkCount` for
   multi-file packages (set by `AssignmentIssuer` when it differs from
   `ceil(size/chunkSize)`); previously Agents rejected HLS package manifests.
3. Fixed: `@teamshare/media` passes `-protocol_whitelist file` and refuses reference-following
   demuxers.
4. `@teamshare/media` `packageHls` reads the whole package into memory (see Limitations).
