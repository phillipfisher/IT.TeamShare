# Copilot agent execution instructions — TeamShare

Read TEAMSHARE-SPEC.md in full before any implementation. It is the authoritative product scope. This file governs execution. Do not treat live streaming, private content, desktop/server publishers or volunteer infrastructure as post-launch features. Inverted Backup itself is out of scope; shared engine is in scope.

## Working rules
Inspect repository and CMS contracts first. Preserve existing code and conventions. If starting empty, propose workspace layout from spec. Do not invent existing endpoints, JWT claims, package APIs or completed tests. Verify dependency licenses, platform binaries and compatibility. Use strict TypeScript, reproducible lockfile, lint/format/typecheck, unit/integration/E2E tests, documented commands, CI and small reviewable commits. Use real networking in integration acceptance tests; mocks only for isolated unit tests. No deployment, cloud spending, public bootstrap launch or destructive operations without approval. Keep a decision log, requirement traceability matrix and status checklist. At end of EACH phase report changes, commands/results, failures, security implications, unresolved decisions and next plan; STOP for user approval. Do not automatically proceed to next phase. Do not claim production readiness based on localhost tests.

## Phase 0 — discovery and architecture
Inventory existing repositories, CMS authentication, deployment/reverse proxy and permission model. Produce ADRs for DHT isolation/migration, native transport, chunk storage vs Hypercore, crypto/catalog, CMS integration, resource scheduling, live manifests and browser support. Map every section of spec to implementation and tests. Flag conflicts in spec section 10 and request approval for proposed resolutions. Define threat model, protocol schema/versioning, package license inventory and test matrix. No large scaffold until approved.

## Phase 1 — real networking spike
Minimal native nodes discover on public and independent DHT configurations; verify isolation and migration with real connections. Exchange authenticated data via Holepunch. Browser connects to native agent using HTTPS/WSS signaling and WebRTC; test direct and TURN paths, disabled fallback, different NATs and network churn. Verify content hash in browser. Test Chrome/Edge/Firefox/Safari where available, record unsupported cases. Instrument signaling vs media bytes and prove Publisher not serving viewer bytes. Deliver runnable demo and measured results. If native WebRTC or DHT assumptions fail, stop with alternatives.

## Phase 2 — protocol and shared engine
Implement canonical signed manifests, root/delegated keys, revocation, authoritative single-writer catalog, tombstones, capability negotiation, authenticated chunk transport, independent chunk storage/index, quotas, crash-safe writes and repair. Define module interfaces for future backup, no erasure coding/dedup. Test tampering, replay, rollback, wrong creator, revoked keys, corrupted chunks, quota races, restarts, stale inventories and isolation. Publish protocol fixtures and conformance harness.

## Phase 3 — VOD, files and private content
FFmpeg automatic encoding and target-size control; signed HLS master/media/init/segments, ordinary files, per-publication AEAD. Implement browser core, HLS.js loader and embeddable player/downloader, CSS contract and accessibility. Integrate CMS entitlement/key release using verified contract. Demonstrate public and private playback, seek, adaptive bitrate, cancellation, file integrity/resume, denied key access and corrupted peer rejection. Test large files with bounded memory. Browser never serves content. Publisher offline playback test with adequate agents and reachable signaling/auth.

## Phase 4 — Agent and replication
Modular background daemon, TeamShare module, desktop tray and headless/Docker packaging. Website enrollment/pinning, manual per-creator allocations, independent live allocations, pause/schedules, graceful reclamation, membership controls. Signed publisher assignments and offline autonomous repair. Preservation-first scheduler, recent demand extras, geographic diversity, uptime prediction, adaptive scans. Simulate churn, insufficient capacity, stale reports, disk failure, creator withdrawal and offline Publisher; verify no cross-creator borrowing or deletion below target due to stale claims.

## Phase 5 — Publishers and CMS
Server Docker service authoritative catalog, complete copy, job API, standalone dashboard with CMS JWT cookie and CSRF. Desktop system-browser auth, isolated profiles, offline preparation, sequential queues, desktop-first seeding, resumable transfer, configurable cleanup only after verified replicas and durable server copy. CMS upload handoff and metadata return; scheduled/readiness publishing, public pre-release visibility and private key withholding. Dashboard sliders, metrics and independent warnings. Test actual CMS login/permissions, revocation, CSRF, path traversal, interrupted jobs, server outage and server-copy invariant. No separate user system, routine viewer serving or automatic backup.

## Phase 6 — live streaming
Implement OBS ingest, signed rolling/live manifests, adaptive rendition and latency, deadline propagation, dedicated live quotas, full DVR with oldest-first eviction, reconnect timeout without outage buffering, optional archive with gaps disclosed. CMS private stream keys, quality degradation then admission control, live dashboard. Test long broadcast, churn, overload, storage exhaustion, reconnect, archive and private access. Measure latency and capacity; no untested guarantees.

## Phase 7 — community infrastructure and contribution verification
Standalone and Agent bootstrap/signaling/TURN, signed expiring service announcements, shared infrastructure pool, local reputation and creator restrictions. Secure TURN credentials/quotas and abuse tests. Storage challenges, probes, signed receipts, replay protection, confidence scoring, optional CMS rewards association. Creator analytics controls and voluntary aggregate public stats with privacy safeguards. Test forged receipts, collusion simulations, malicious announcements, open proxy prevention and opt-out. Document limitations.

## Phase 8 — release hardening
Signed desktop updates, version pinning, protocol compatibility, multi-platform packages, x64/ARM64 containers, nonroot and secrets handling. Docker Compose local demo with CMS integration or clearly labeled test fixture, independent Agent instances and optional relay. Document deployment, TLS, NAT, manual backups, key rotation, resource limits, embed examples, API, protocol, conformance and troubleshooting. Run security review, real multi-network E2E, load/churn tests and browser matrix. Report measured limits and remaining blockers. Launch gate requires all spec requirements implemented or explicit user-approved exceptions.

## First agent response
Return repository inventory, proposed ADR list, CMS integration findings, dependency verification plan, initial test plan and any blockers. Ask only questions that materially block implementation. Stop for approval before Phase 1.
