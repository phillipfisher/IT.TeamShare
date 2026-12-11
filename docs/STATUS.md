# Status checklist

- [x] Phase 0 - discovery and architecture: delivered
- [ ] Phase 1 - real networking spike: **partial** (see `docs/phase1/PHASE1-REPORT.md`). Verified locally and in CI: native DHT discovery, authenticated exchange, isolation and migration; browser (Chrome, Edge) to native Agent over WebRTC via WS signaling with in-browser hash verification; corrupted-peer rejection; churn; TURN relay path (local fixture); disabled fallback; signaling-vs-media byte accounting; Publisher serves no viewer bytes. NOT done: public Holepunch DHT, real NAT matrix, production TURN, Firefox/Safari, WSS with real certificates.
- [ ] Phase 2 - protocol and shared engine: **partial**. Signed canonical manifests, delegation/revocation, single-writer hash-chained catalog with tombstones, capability negotiation, per-chunk AEAD, chunk store (quota, crash recovery, corruption eviction), conformance fixtures v1, autonomous repair (`packages/distributed-engine`: hash-verified, bad-source exclusion, Publisher-offline repair from Agents, quota-safe with no eviction), module interfaces for a future backup module (no erasure coding/dedup). NOT done: wire-level transport conformance vectors.
- [ ] Phase 3 - VOD, files, private content
- [ ] Phase 4 - Agent and replication
- [ ] Phase 5 - Publishers and CMS
- [ ] Phase 6 - live streaming
- [ ] Phase 7 - community infrastructure and verification
- [ ] Phase 8 - release hardening

Commands: `pnpm run typecheck | lint | format | test | licenses:check` (pnpm 12.29.0; use `npx --yes pnpm@12.29.0` if not installed). All validation so far is localhost only; nothing here is production ready.

Phase 0 artifacts: `docs/phase0/{PHASE0-REPORT,ADRs,CMS-FINDINGS,THREAT-MODEL,DEPENDENCIES,TRACEABILITY}.md`, `docs/DECISION-LOG.md`.
