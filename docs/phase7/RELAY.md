# TeamShare community relay (Phase 7)

`apps/relay` (`@teamshare/relay`) is the community-infrastructure service from spec §2/§7 and
ADR-001/ADR-006. It is a standalone daemon (`node dist/main.js`, Docker image) and an embeddable
library (`startRelayServices(config)`) so an Agent can host the same services later (Agent
integration is a separate step; `apps/agent` is unchanged).

All cryptographic primitives come from `@teamshare/verification` (see `VERIFICATION.md`): service
announcements, `InfrastructurePool`, `LocalReputation`, `TurnCredentialIssuer`/`TurnRelayAuthorizer`,
`StorageVerifier`, `ReceiptLedger`, `ContributionScorer`, stats reports and `CreatorAnalytics`.
The relay adds networking, policy enforcement, orchestration, crash-safe state persistence and HTTP endpoints.

> Status: tested on localhost only (real UDP/TCP/WebSocket/HyperDHT sockets). No internet-scale,
> multi-network or abuse testing has been done. Not production-ready.

## Services

| Service                | Module                     | Notes                                                                                                                                                                                                                                                                                     |
| ---------------------- | -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| HyperDHT bootstrap     | `src/dht.ts`               | `mode: "isolated"` runs `HyperDHT.bootstrapper(port, publicHost)`, which defines an independent TeamShare network (ADR-001); other relays can chain via `bootstrap`. `mode: "public"` joins the public Holepunch DHT as a regular node (it does not and cannot "bootstrap" the public DHT). |
| Signaling              | `src/signaling-gate.ts`    | `webrtc-gateway`'s `startSignaling` on 127.0.0.1 behind a TCP admission gate.                                                                                                                                                                                                             |
| TURN (dev/test)        | `src/turn.ts`              | Embedded node-turn 0.0.6 with a policy layer (credentials, quotas, open-proxy prevention).                                                                                                                                                                                                |
| TURN (production)      | `src/coturn.ts`            | REST credentials for an external coturn; `coturnConfig()` generates `turnserver.conf`.                                                                                                                                                                                                    |
| Announcements          | `src/announcer.ts`         | Signed, expiring `service-announcement` envelopes; periodic re-announcement over the DHT and HTTP.                                                                                                                                                                                        |
| Shared pool (client)   | `src/directory.ts`         | `InfrastructureDirectory`: ingest from DHT/HTTP, validate, reputation, creator restrictions, health probes, circuit breaker.                                                                                                                                                               |
| Contribution           | `src/contribution.ts`      | Storage challenges (token based), receipt ingestion, confidence.                                                                                                                                                                                                                          |
| Stats/analytics        | `src/stats.ts`             | Voluntary public stats with opt-out; creator-controlled analytics.                                                                                                                                                                                                                        |
| HTTP API               | `src/http-api.ts`          | All HTTP endpoints, per-IP rate limits, bounded bodies.                                                                                                                                                                                                                                   |
| Persistence            | `src/state.ts`, `persistence.ts` | Snapshot + append-only journal under `dataDir`; replayed at startup. See [Persistent state](#persistent-state).                                                                                                                                                                          |
| Orchestration          | `src/services.ts`          | `startRelayServices(cfg, {log, clock})` → `RelayServices` (`close()` tears everything down).                                                                                                                                                                                              |
| CLI / config           | `src/main.ts`, `config.ts` | `--config`, `--print-coturn-config <file or ->`, env/`*_FILE` secrets, SIGINT/SIGTERM shutdown.                                                                                                                                                                                           |
| STUN/TURN test client  | `src/stun.ts`              | Minimal RFC 5389/5766 client used by tests and the TURN health probe.                                                                                                                                                                                                                     |

### HTTP API

| Route                           | Auth                     | Purpose                                                                                           |
| ------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------- |
| `GET /v1/health`                | none                     | Operator id and enabled services.                                                                 |
| `GET /v1/announcements`         | none                     | `{announcements: base64(CBOR envelope)[]}` – HTTP mirror of this relay's signed announcements.    |
| `POST /v1/turn/credentials`     | optional bearer          | `{urls, username, credential, ttl, expiresAt}`; fresh random scope per call; per-IP rate limited. |
| `POST /v1/challenges/tokens`    | admin bearer             | `{chunkSize, tokens}` (base64 CBOR `ChallengeToken[]` from `precomputeChallengeTokens`).          |
| `POST /v1/challenges`           | admin bearer             | `{agent, chunkId}` → `{challenge}` (base64 CBOR `StorageChallenge`), consumes one token.          |
| `POST /v1/challenges/response`  | signed by agent          | `{response}` (base64 envelope) → `ChallengeOutcome`; challenge ids are single use.                |
| `POST /v1/receipts`             | signed by client         | `{receipt, countersignature?}`; 409 on replay/duplicate/self-receipt.                             |
| `GET /v1/contribution/<hex>`    | none                     | `ConfidenceReport` for an agent.                                                                  |
| `POST /v1/stats/reports`        | signed by reporter       | Voluntary `SignedStatsReport`.                                                                    |
| `POST /v1/stats/opt-out`        | signed by reporter       | Deletes the reporter's data and refuses reports issued at or before the opt-out.                  |
| `GET /v1/stats`                 | none                     | k-thresholded, bucketed (optionally Laplace-noised) aggregate.                                    |
| `POST /v1/analytics/settings`   | signed by creator root   | `anonymous` / `authenticated` / `disabled` (disable deletes data; monotonic timestamps).          |
| `POST /v1/analytics/events`     | none (viewer-originated) | Recorded only if the creator enabled analytics.                                                   |
| `POST /v1/analytics/summary`    | signed by creator root   | k-thresholded summary; 403 if disabled or signer is not the creator.                              |

Every route shares a per-IP request limiter (default 120/min); bodies are capped (64 KiB, 1 MiB for
token uploads); responses are JSON with `nosniff`. TLS: set `http.tls` or terminate in a reverse
proxy.

## Configuration

JSON file (`--config`, or `TEAMSHARE_RELAY_CONFIG`) plus environment. See
`apps/relay/relay.example.json` and the `RelayConfig` type in `src/config.ts`.

| Variable                                                 | Meaning                                                                       |
| -------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `TEAMSHARE_RELAY_OPERATOR_SEED` / `_FILE`                | 32-byte hex seed of the operator (announcement signing) key. Ephemeral if unset. |
| `TEAMSHARE_RELAY_TURN_SECRET` / `_FILE`                  | TURN REST shared secret (≥ 16 chars), identical to coturn's `static-auth-secret`. |
| `TEAMSHARE_RELAY_TURN_ACCESS_TOKEN` / `_FILE`            | Optional bearer token required to obtain TURN credentials.                    |
| `TEAMSHARE_RELAY_ADMIN_TOKEN` / `_FILE`                  | Bearer token for challenge-token upload and issuance; admin routes are disabled if unset. |
| `TEAMSHARE_RELAY_PUBLIC_HOST`, `_REGION`, `_HTTP_PORT`   | Overrides.                                                                    |
| `TEAMSHARE_RELAY_DATA_DIR` (config `dataDir`)            | Persistent state directory (Docker image: `/data`). Unset = in memory only.   |

`development: true` lets announcements carry private endpoints and lets TURN relay to private peers
(never the relay's own address). It must never be set on a public deployment.

Docker: `docker build -f apps/relay/Dockerfile -t teamshare/relay .` (multi-stage,
`node:24-bookworm-slim`, runs as `node`, tini, healthcheck on `/v1/health`, no secrets baked in).
The glibc base is required because `@teamshare/webrtc-gateway` loads `node-datachannel`.
The image sets `TEAMSHARE_RELAY_DATA_DIR=/data` and declares `VOLUME /data` (owned by `node`,
mode 700); mount a named volume there (the compose demo uses `relay-data`).

## Persistent state

With `dataDir` set, everything the relay must remember across restarts is written to that
directory (Node built-ins only, no native dependencies):

| File          | Content                                                                                                         |
| ------------- | --------------------------------------------------------------------------------------------------------------- |
| `state.snap`  | Compacted snapshot, replaced atomically (write `state.snap.tmp`, fsync, rename, directory fsync on POSIX).      |
| `state.log`   | Append-only journal of changes since the snapshot.                                                              |
| `operator.seed` | Generated operator seed (mode 600), only if no seed is configured, so the operator id and the contribution verifier key stay stable. |

What is persisted: accepted receipts (receipt-id replay protection and per-pair counters), challenge
token uploads and consumptions (a consumed token is never re-issued), challenge outcomes (scorer and
local reputation), public-stats reports (latest per reporter, until expiry) and opt-outs, creator
analytics settings (including `disabled` tombstones) and events (whitelisted fields only, within the
creator's retention, newest 100 000 per creator), and embedded-TURN per-credential byte usage (until
the credential expires) plus lifetime counters.

Not persisted (by design): outstanding storage challenges (a response after a restart is rejected as
"unknown or already used challenge", i.e. it fails closed and is not counted), signaling sessions,
live TURN allocations, nonces, rate-limiter windows and announcements (re-signed at startup).

Format and crash safety:

- Every line is `<first 16 hex of SHA-256(json)>\t<json>\n`; each file starts with a header line
  `{h, v, gen}`. A line with a bad checksum, bad JSON or no trailing newline (torn write) is skipped
  and counted; startup logs `relay: WARNING state <dir>: ...` and continues with every valid record.
  Unreadable files (e.g. permissions) and a newer state format version are fatal.
- Security-relevant records (receipts, tokens, token use, outcomes, opt-outs, analytics settings)
  are fsynced before the HTTP response; stats reports and analytics events are fsynced within
  `state.flushIntervalMs` (default 2 s); TURN usage is saved at that interval and on shutdown.
- Records are replayed through the same validation code at their original acceptance time, so the
  restored state equals the pre-restart state.
- At startup (after replay) and whenever `state.log` exceeds `state.maxLogBytes` (default 16 MiB),
  the snapshot is rewritten from the in-memory model and a new, empty log with the next generation
  is started. A log whose generation is older than the snapshot's (crash between the two renames)
  is ignored, so nothing is applied twice. Opt-outs and analytics settings changes trigger a
  compaction within about 1 s so deleted data leaves the files.
- State of a feature that is currently disabled in the config is carried over unchanged.

Bounds: the log is bounded by `maxLogBytes`; the snapshot is bounded by the in-memory limits
(receipt ledger 1 000 000 receipts, 100 000 tokens, stats reporters 100 000, analytics creators
10 000 x 100 000 events). Challenge outcomes are, as in memory, not capped. Replay re-verifies
every signature, so startup time grows with the number of stored receipts.

One relay process per data directory: there is no cross-process lock. Back up by copying the
directory while the relay is stopped (or copy `state.snap` then `state.log`; a torn copy is
recovered as described above).

## TURN: node-turn evaluation and production recommendation

DECISION-LOG D-9 deferred the production TURN choice to Phase 7. **Recommendation: coturn
(BSD-3-Clause) as an external service, with the relay issuing REST credentials from the same shared
secret. Embedded node-turn is for development and tests only.**

node-turn 0.0.6 (MIT) was read in full; findings:

- UDP only: no TCP/TLS (`turns:`) listener, so clients behind UDP-blocking firewalls (the main TURN use case) are not served. ChannelData from clients is ignored.
- `checkQuota` is a TODO; there is no allocation or bandwidth quota of any kind.
- The requested LIFETIME is never read (attribute name typo); Refresh computes `NaN` lifetimes.
- A second Allocate on the same 5-tuple overwrites and leaks the first allocation and its socket.
- Any permitted peer datagram < 4 bytes that starts like a channel number (e.g. `"e2e"`) throws an uncaught `RangeError` in a socket handler, which crashes the process. Peer datagrams that happen to parse as ChannelData are unwrapped (data corruption; WebRTC packets do not collide).
- Nonces use `Math.random`, port 0 is replaced by 3478, `start()` does not wait for `listening`, and there is no permission filtering whatsoever (open proxy to any address including loopback).
- Unmaintained.

The relay's `turn.ts` patches node-turn through its server object: an authentication hook verifies
REST credentials (`TurnCredentialIssuer` HMAC, expiry, scope) and optionally a `TurnRelayAuthorizer`
session (strict mode: only peers registered by signaling). It also caps lifetime to the credential
expiry, refuses re-Allocate on a live 5-tuple (437), and enforces per-scope/per-client-IP/global
allocation quotas (486), a per-scope byte quota (terminating the allocation) and per-allocation
token-bucket bandwidth. It refuses CreatePermission/ChannelBind/Send towards non-public peers (403 or
discard), drops runt peer datagrams, and replaces Refresh. Despite this it remains a
development/test server because of the UDP-only limitation and code quality.

coturn with `use-auth-secret` accepts exactly the credentials produced by `TurnCredentialIssuer`
(`username = "<expiry>:<scope>"`, `password = base64(HMAC-SHA1(secret, username))`; verified by
test). Generate a matching config:

```sh
TEAMSHARE_RELAY_TURN_SECRET_FILE=/run/secrets/turn node dist/main.js \
  --config relay.json --print-coturn-config /etc/coturn/turnserver.conf
```

The generated file enables `use-auth-secret`, `fingerprint`, `stale-nonce`, `no-cli`,
`no-multicast-peers` and `no-tcp-relay`. It sets `user-quota`/`total-quota`/`max-bps`/
`max-allocate-lifetime` from the relay quotas, uses TLS (`no-tlsv1`, `no-tlsv1_1`) when `cert`/`pkey`
are given, and adds `denied-peer-ip` for loopback, RFC 1918, CGNAT, link-local, multicast,
documentation, 6to4/Teredo/NAT64/IPv4-mapped and ULA ranges plus the relay IP. Values are validated
(no newline injection, IPs must be IPs). coturn limitations: no per-user byte quota (only
`max-bps` × lifetime), and no secret-file option, so the file must be mode 0600 (the CLI writes it
that way). Keep coturn's default of not relaying to loopback peers.

## Security and abuse model

- **Open proxy.** Peer policy (`net-policy.ts`) allows only public unicast IP literals, canonicalised (IPv4-mapped/compatible, NAT64, 6to4, Teredo forms are unwrapped or refused). Multicast/unspecified are always refused; the relay's own addresses are refused unless explicitly allow-listed; `denyPeers`/`allowPeers` CIDR lists are supported. TURN credentials are short-lived (default 600 s), scoped to a random id per issuance, per-IP rate limited and optionally gated by a bearer token (e.g. issued by a CMS-backed page). Strict mode binds TURN use to signaling sessions.
- **Signaling DoS.** The gate enforces global and per-IP concurrent connections, per-IP connects/minute, per-connection inbound byte rate (TCP backpressure) and idle timeouts before bytes reach the WebSocket server; the gateway caps messages per session (1008 close) and message size (16 KiB).
- **Malicious announcements.** Rejected by `InfrastructurePool`: bad/forged signature, impersonated signer, expired or too long lived, clock skew, older or conflicting sequence (replay/rollback), malformed or private/loopback/link-local/`.local`/`.internal` endpoints, too many services per operator or operators per host, per-source rate limits. `InfrastructureDirectory` additionally resolves hostnames before probing and refuses non-public resolutions (DNS rebinding), applies local operator blocks and creator allow/deny/disabled-kind policies, and opens a circuit breaker after consecutive failures. Selection is reputation-weighted (`LocalReputation`).
- **Announcement publication.** The relay refuses to sign announcements that would not validate (e.g. private endpoints outside development). Signaling is announced only with a `wss://`/`https://` URL. DHT records are mutable records keyed by a per-service key derived from the operator secret; `seq` equals the announcement sequence so older records cannot overwrite newer ones.
- **Contribution verification.** The relay never holds content; challenges come from single-use tokens uploaded by a party that holds the bytes (admin endpoint; a leaked token lets an agent answer without data). Challenge ids are single use; receipts are replay-protected (receipt id, per-pair counters, windows, plausibility); only the relay's own verifier key is trusted by its scorer. Confidence is an economic bound, not proof (see collusion test).
- **Privacy.** The relay publishes nothing about itself unless `publicStats.optIn`. Collected reports are k-thresholded and bucketed; opt-out deletes and blocks replays. Creator analytics are off until the creator enables them with a root-key signature; `disabled` deletes data and leaves a tombstone so an old "enable" cannot be replayed; summaries require a fresh creator signature (60 s skew).
- **Secrets.** Env or `*_FILE`; never logged; timing-safe token comparison; TURN credential responses are `no-store`. With `dataDir` set, state is persisted with mode 700/600 files; the generated operator seed (only when no seed is configured) is a secret and lives in the data directory.

## Test evidence

`npx --yes pnpm@12.29.0 exec vitest run apps/relay`: 8 files and 40 tests, all passing on Windows in
about 5 s. All network tests use real sockets on 127.0.0.1.

| File                     | What it proves                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `turn.test.ts`           | Real UDP TURN: valid REST credential allocates and relays to an allow-listed peer (lifetime capped by credential); expired, forged, tampered and absent credentials get 401; allocation quota gives 486; byte quota terminates the allocation; 16 loopback/private/link-local/multicast/translated peers get 403; unpermitted Send is dropped; a runt datagram no longer crashes; strict-mode authorizer; policy unit tests. |
| `dht.test.ts`            | Real HyperDHT: two nodes bootstrap through the relay's bootstrapper, discover each other and open an authenticated Holepunch connection; a node on a second isolated network sees nothing. Announcements are published to the DHT by the relay and fetched and verified by a third node; the strict pool rejects the loopback endpoint; network B sees no records; replayed older sequence is rejected. |
| `announcements.test.ts`  | Forged (tampered body, impersonated signer), expired, replayed and private/metadata/localhost endpoints are rejected; the announcer refuses to sign private endpoints; creator allow/deny/disabled kinds, local blocks, circuit breaker and reputation preference; skipped probes are not recorded.                                                                     |
| `signaling.test.ts`      | Real WebSocket through the gate: welcome/list protocol; per-IP and global caps; per-IP connect rate; message cap closes with 1008; idle timeout; byte-flood throttling.                                                                                                                                                                                                 |
| `services.test.ts`       | `startRelayServices` end to end: announcements over HTTP verified by a client pool (TURN probed with a real STUN binding); HTTP-issued TURN credentials relay real UDP; credential rate limit 429; challenge tokens (admin 401), challenge pass, replay rejected, wrong data fails, tokens exhausted 409; receipt replay 409; stats opt-in/opt-out/forged opt-out/replay after opt-out; analytics off by default, creator-only reads, disable deletes, replayed enable refused. |
| `collusion.test.ts`      | A 6-agent ring exchanging 50 GB receipts without data scores ≤ 0.2 with all flags; a smarter ring that stores and cites one real chunk is bounded by reciprocity (1/4 weight), the 1 GB per-counterparty cap and diversity, so it stays below an honest agent; verified byte-hours reflect only stored data; self-receipts and replays are refused. |
| `persistence.test.ts`    | Restarted `startRelayServices` instances (real HTTP/UDP): a pre-restart receipt is rejected as duplicate and its pair counter as rollback; consumed challenge tokens stay consumed and outcomes keep counting; the replayed challenge response fails; opted-out reporter's replayed report is refused; analytics events survive, a disabled creator's data is gone from disk and the old "enable" is refused; no stray viewer field is written; TURN usage survives so the byte quota terminates after the restart; the generated operator id is stable. Corrupted (flipped byte, garbage line, torn tail, random bytes) files: startup warns, recovers the valid records and keeps persisting. Stale log after a crashed compaction is not re-applied. A real `node dist/main.js` process killed with SIGKILL right after acknowledging rejects the receipt replay and keeps the opt-out after restart. |
| `coturn.test.ts`         | `TurnCredentialIssuer` output equals coturn's REST HMAC; generated config contents and injection checks; external mode issues coturn credentials and announces coturn URIs; env/`*_FILE` secret loading; weak secrets and bad seeds refused.                                                                                                                         |

The CLI was also started manually against a development config. `/v1/health` and
`/v1/announcements` answered and `--print-coturn-config -` printed the config. The Docker image
was **not** built: the Docker daemon was not running in the development environment.

## Limitations

- Localhost only. No internet-scale or multi-network testing, no NAT traversal through real TURN by browsers in this phase (the Phase 1 browser E2E covers WebRTC over node-turn), and no load or abuse testing. The public DHT mode is not tested here.
- The bootstrap health probe is not implemented (it is marked skipped). A bootstrap's liveness is only observed by joining.
- DHT publication needs enough persistent (non-ephemeral) DHT nodes; on a fresh, tiny network the relay logs `Too few nodes responded` and retries at the next interval, while the HTTP mirror keeps working.
- One relay instance serves one DHT network. ADR-001 dual-network migration is a node (Agent) concern; operators run two relay instances during a migration window.
- State persistence requires `dataDir` (`TEAMSHARE_RELAY_DATA_DIR`); without it all state is in memory and lost on restart. Up to `state.flushIntervalMs` of stats reports, analytics events and TURN byte usage can be lost on a crash or power failure (receipts, tokens, outcomes, opt-outs and analytics settings are fsynced first). Outstanding challenges are dropped on restart. If the disk write fails after a change was applied in memory, the request fails with 500 but the in-memory state keeps the change until the next restart. Deleted data (opt-outs, disabled analytics) is removed by rewriting the files; the filesystem or backups may still retain old blocks. No cross-process lock; external coturn usage is held by coturn, not the relay.
- Viewer analytics events are unauthenticated by nature; a client can inflate a creator's counts (bounded by rate limits). Analytics read requests can be replayed within 60 s (read-only).
- Contribution confidence is not proof. A Sybil star of non-reciprocal fake clients around an agent that really stores a little data is limited only by per-counterparty caps, corroboration and diversity, and rewards must treat the score as advisory. `RewardsBindingVerifier` (CMS rewards association) is CMS-side and not hosted by the relay.
- Embedded TURN: UDP only, single process, and only the quotas described above. Per-IP limits use the TCP/UDP source address, so CGNAT users share limits. Behind a reverse proxy the HTTP per-IP limiter sees the proxy address (no `X-Forwarded-For` support, intentionally, to avoid spoofing).
- coturn: no per-user byte quota and the secret lives in the config file.
