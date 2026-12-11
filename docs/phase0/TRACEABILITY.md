# Requirement traceability matrix and test matrix

Legend: P = phase implementing; ADR = governing decision; Tests = proving evidence. Status for every row is **Not started** at end of Phase 0.

| Spec § | Requirement area | P | ADR | Tests |
|---|---|---|---|---|
| 1 | Monorepo, strict TS, lockfile, CI | 1-2 | 011 | CI lint/typecheck/test; license allow-list check |
| 1 | Publisher Desktop | 5 | 005, 010 | Desktop E2E: offline prep, sequential queue, auth |
| 1 | Publisher Server (Docker) | 5 | 005, 010 | Docker integration; server-copy invariant |
| 1 | Agent (daemon, tray, Docker x64/ARM64) | 4, 8 | 007 | Multi-instance integration; arm64 image smoke |
| 1 | TeamShare.js Player/Downloader, CSS contract | 3 | 009 | Playwright browser matrix; a11y checks |
| 1 | Bootstrap/signaling/TURN services | 1, 7 | 001, 002, 006 | Real-network integration; abuse tests |
| 1 | Open protocol, conformance fixtures | 2, 8 | 004 | Conformance harness runs against reference impl |
| 2 | Network isolation/migration | 1 | 001 | Real-DHT isolation and dual-network tests |
| 2 | Keys, delegation, revocation, rollback | 2 | 004 | Tamper, replay, rollback, wrong-creator, revoked-key vectors |
| 2 | Enrollment and consent, TOFU pinning | 4 | 007 | Invitation/pinning tests; no silent key replace |
| 3 | Browser connectivity, signaling, TURN, fallbacks | 1, 7 | 002, 006 | Direct/TURN/disabled-fallback; NAT and churn |
| 3 | No viewer seeding; adaptive peer selection | 3 | 002, 009 | Browser never accepts inbound requests; stale-request cancellation |
| 4 | Chunk storage, quotas, crash safety | 2 | 003 | Crash, restart, quota-race, corruption repair |
| 4 | Manifest authentication of every byte | 2-3 | 004 | Corrupted-playlist/init/segment rejection |
| 4 | Private AEAD, tombstones | 2-3 | 004 | Nonce uniqueness, AD binding, tombstone reintroduction |
| 5 | Server catalog, jobs, API, dashboard, CSRF | 5 | 005 | Real CMS login, role checks, CSRF, path traversal |
| 5 | Desktop-first seeding, server copy | 5 | 010 | Server-copy invariant; cleanup gating |
| 6 | VOD ladder, target size, preencoded HLS | 3 | - | FFmpeg encoding tests; ladder and size warnings |
| 6 | File delivery, downloader, resume | 3 | - | Large-file bounded-memory and resume tests |
| 7 | Allocations, reclamation, pause/schedule | 4 | 007 | No cross-creator borrowing tests; grace-period tests |
| 7 | Hybrid replication, repair, preservation metric | 4 | 007 | Churn simulations; stale-claim deletion guard |
| 7 | Dashboard and warnings | 5 | 007 | Metric correctness tests; independent warnings |
| 8 | Live ingest, manifests, DVR, archive | 6 | 008 | Long broadcast, churn, overload, storage exhaustion |
| 9 | Contribution verification, analytics, stats | 7 | 006 | Forged receipts, collusion sims, small-cell privacy |
| 9 | Updates, version negotiation, hardening | 8 | 004 | Downgrade refusal; signed-update tests; security review |
| 10 | Open decisions | 0-8 | - | See PHASE0-REPORT, section "Spec §10 conflicts and decisions" |

## Test matrix (dimensions)

| Dimension | Values | First exercised |
|---|---|---|
| OS | Windows (now), Linux via Docker/WSL, macOS (later) | Phase 1 |
| Arch | x64; ARM64 (container, later) | Phase 8 |
| Browser | Chrome, Edge, Firefox, Safari (Safari only if hardware is available; else recorded unsupported) | Phase 1 |
| Network path | Direct, TURN, fallback disabled, IPv6, NAT types | Phase 1 (local simulation only until external infra is approved) |
| Level | Unit (mocks allowed), integration (real sockets/DHT), E2E (real browser and CMS) | Phase 1 |

**Constraint:** infrastructure is local only for now. Real multi-NAT and multi-network claims cannot be made from localhost; they will be marked "unverified" until you approve external infra.

## Protocol versioning scheme (proposed)
Every signed object carries `schema` (string id) and `version` (integer major.minor); unknown major is rejected, unknown minor fields are ignored but covered by the signature. Handshake negotiates capabilities and secure minimum version; downgrade to an insecure mode is refused. CSS contract versioned by class prefix `ts1-`.
