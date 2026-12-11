# TeamShare pre-release

Early development snapshot. **Not production ready.** No installers, desktop/server packages or player exist yet; artifacts are the source archive and the protocol fixtures.

Included:

- Shared engine: crypto primitives, canonical signed protocol objects, trust/catalog engine, chunk storage, protocol conformance harness and fixtures.
- Native transport over HyperDHT (discovery, authenticated exchange, network isolation and migration).
- Phase 1 spike: WS/WSS signaling service, native WebRTC Agent (`node-datachannel`), and browser core that fetches and BLAKE2b-verifies content over WebRTC data channels, with peer failover and creator-controlled fallback (off by default).

Validation: localhost/LAN and GitHub-hosted CI runners only, with real Chrome and Edge, real HyperDHT testnets and a local TURN fixture. Not yet validated: the public DHT, real NAT traversal, production TURN, Firefox, Safari/macOS, or any CMS integration. See `docs/phase1/PHASE1-REPORT.md` and `docs/STATUS.md`.
