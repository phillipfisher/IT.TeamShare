# Architecture Decision Records (all PROPOSED, none approved except ADR-010)

Format: Context, Proposal, Alternatives, Validation (Phase 1/2 test that can falsify it), Risk.

## ADR-001 DHT isolation and migration
- **Context.** Spec §2 wants an independent TeamShare DHT by default, with public Holepunch DHT, custom bootstraps and dual-network migration. Content IDs and identity must not depend on the DHT.
- **Proposal.** Run native nodes with an explicit `bootstrap` list in HyperDHT (`hyperdht@6.37.0`). A TeamShare bootstrap node is the only thing that defines the network. Migration = a node holds two HyperDHT instances (old and new) and announces/looks up on both for a configurable window. Topic = BLAKE2b keyed hash of the creator root public key with a domain-separation string, independent of network.
- **Alternatives.** Public DHT only (simpler, weaker isolation, shared load); fork the DHT (heavy).
- **Validation (Phase 1).** Three nodes on network A and three on B, with bootstrap lists differing; prove no cross-discovery. Prove a dual-homed node bridges only when configured. **Do not assume a different bootstrap list guarantees isolation** (spec §2, §10).
- **Risk.** A single bootstrap is a de-facto IT dependency; community bootstrap list and signed announcements mitigate (ADR-006).

## ADR-002 Native transport and browser WebRTC
- **Context.** Browsers cannot use UDP HyperDHT. Native agents must speak WebRTC data channels to browsers, with HTTPS/WSS signaling.
- **Proposal.** Candidate native WebRTC stacks: `node-datachannel` 0.33.7 (MPL-2.0, libdatachannel binding, native binaries), `werift` 0.29.3 (MIT, pure TypeScript), `@roamhq/wrtc` 0.10.0 (BSD-2, prebuilt binaries). Phase 1 benchmarks all three for browser interop, throughput, TURN, binary availability on win/linux x64/arm64 and mac. The signaling service relays only SDP/ICE over WSS; media never passes through it. Wire protocol over the data channel: length-prefixed frames carrying chunk requests and responses, with backpressure by `bufferedAmount` thresholds.
- **Alternatives.** WebTransport (not universal; Safari support unverified); WSS relay (violates the no-relay principle unless used as an explicit fallback).
- **Validation.** Phase 1 interop matrix across Chrome, Edge, Firefox and Safari where available, direct and TURN, with signaling vs media byte counters.
- **Risk.** Native binary availability on arm64 and macOS; licence (MPL-2.0 is GPL-compatible but file-level copyleft; acceptable as an unmodified dependency).

## ADR-003 Chunk storage vs Hypercore
- **Context.** Spec §4 requires individually addressable chunk files plus a lightweight database, and no duplicate payloads. Hypercore may authenticate the catalog and offer sparse replication.
- **Proposal.** Payload chunks live as files in the content-addressed layout `<creator>/<publication>/<hash>` with atomic write (temp, fsync, rename), indexed in SQLite (`better-sqlite3` 13.2.0, MIT, native binary; fallback `node:sqlite`). **Hypercore is used only for the authoritative catalog** (single-writer append-only log of signed manifests, tombstones and policies), not for payload. This avoids duplicate payloads and keeps native and browser object IDs equal (BLAKE2b-256 of ciphertext bytes).
- **Alternatives.** Hyperdrive for files (Apache-2.0, but its block store duplicates the chunk layout and complicates quotas and per-creator purge).
- **Validation.** Phase 2 crash and quota tests; Phase 1 spike checks that catalog replication to a browser-reachable agent works.
- **Risk.** Catalog is single-writer; key loss means the catalog is lost (documented spec limitation).

## ADR-004 Crypto and catalog
- **Proposal.** Ed25519 via `sodium-native` 5.2.2 (libsodium, audited), BLAKE2b hashing, XChaCha20-Poly1305 per-chunk AEAD with per-publication key, random 192-bit nonces recorded per chunk, and associated data = (creator, publication ID, chunk index, key epoch). The manifest hash cannot be in the AD because the manifest contains the chunk hashes (circular); integrity of the chunk set is instead bound by the signed manifest. Implementation uses `node:sqlite` rather than `better-sqlite3` (no native binary). Canonical encoding: deterministic CBOR (RFC 8949 §4.2) or canonical JSON (RFC 8785); proposal is **CBOR** for binary compactness, with JSON fixtures for conformance. Domain-separated signature contexts per object type. Delegation certificates: root signs (delegate key, scope, role, epoch, sequence, expiry). Signed revocation with epoch bump. Browser verification uses `@noble/ed25519` and `@noble/hashes` (MIT, audited) or libsodium WASM, to be checked for bundle size.
- **Validation.** Phase 2 fixtures (tamper, replay, rollback, wrong creator, revoked key).
- **Risk.** Offline root revocation limits (documented). Browser WebCrypto lacks XChaCha20, so a library is needed.

## ADR-005 CMS integration (needs approval, see CMS-FINDINGS.md)
- **Proposal.** (a) Dashboard and API accept the existing `token` cookie or Bearer ES256 JWT, verified against `JWT_PUB_KEY`, with role claims mapped as in CMS-FINDINGS #8. (b) Desktop auth: system browser to a **new CMS endpoint** issuing an authorization code with PKCE to a loopback redirect, exchanging it for a scoped, short-lived, independently revocable credential; stored in OS keychain. (c) Service-to-service (CMS to Publisher Server, key release): a new minimal CMS extension, mTLS or signed short-lived service token with `service` role plus `aud=teamshare`; the commented-out `ServiceService` shows prior intent. (d) Key release endpoint in CMS checks entitlement and schedule, and returns the publication key over TLS only to the authenticated viewer. **All of (b)-(d) are CMS changes and need your approval before any work in those repos.**
- **Risk.** No revocation (finding #1) and no `aud` (finding #2).

## ADR-006 Shared infrastructure announcements
- **Proposal.** Signed, expiring service records (ed25519 by the Agent identity) published as mutable items using HyperDHT's supported `mutablePut/mutableGet` primitives, **verified in Phase 1/7 before relying on them**, plus configurable HTTPS bootstrap endpoints. TURN credentials are short-lived HMAC (coturn REST scheme) scoped by creator and quota.

## ADR-007 Resource scheduling and replication
- **Proposal.** Per-creator, per-module quotas, with no borrowing. Scheduler order: (1) minimum redundancy across the whole library, rarest-first; (2) recent and demand extras within remaining capacity; (3) geographic diversity. Assignments are signed by the Publisher Server with sequence numbers. Inventories expire (TTL), with jitter and backoff. A replica is deleted only after an independent verification of a replacement, never on a stale claim. Preservation metric per spec §7 (min verified replica count, complete single-node copies, estimated recoverable distributed copies, Publisher excluded). Defaults (chunk size 1 MiB proposed, recent window 14 days proposed) are placeholders to be benchmarked.

## ADR-008 Live manifests
- **Proposal.** Append-only signed live log: each entry is (stream ID, sequence, discontinuity flag, segment hash, duration, timestamp, rendition) signed by a delegated live key. Two-second segments initially. DVR is the retained prefix of the log; eviction oldest-first emits a signed "window start" record. Private streams reuse ADR-004 AEAD with a per-stream key and per-segment unique nonce. Ingest via FFmpeg (RTMP and SRT listeners) in a sandboxed process.
- **Validation.** Phase 6 only; latency target 15-30 s is a goal, not a guarantee.

## ADR-009 Browser support
- **Proposal.** HLS.js custom loader over MSE (`hls.js` 1.7.5, Apache-2.0). Safari native HLS cannot use custom loaders; Safari uses MMS/MSE where available and otherwise is documented as limited (optionally uses the configured HTTPS fallback if the creator enables it). Support claims are made only from the Phase 1 and 3 matrix.

## ADR-010 Server copy and desktop cleanup (decided by you)
- **Decision.** Option A + C: the server keeps the complete encoded publication; originals are never touched or required; desktop cleanup happens only after verified replicas **and** a durable server copy.
- **Status.** Approved by user on 2026-12-11.

## ADR-011 Workspace and toolchain
- **Proposal.** The spec's suggested layout (`packages/*`, `apps/*`) in this empty repo, pnpm workspaces (install via `corepack enable`), TypeScript strict, ESLint + Prettier, Vitest, Playwright for browser E2E, GitHub Actions CI, Node 24 LTS (local is v24.21.0). Nothing scaffolded yet.
