# TeamShare pre-release

Early development snapshot. **Not production ready.** There are no installers, and no desktop or server packages yet. The artifacts are the source archive and the protocol fixtures.

Included:

- **Shared engine:** crypto primitives, canonical signed protocol objects, a trust/catalog engine, chunk storage, a protocol conformance harness and fixtures, and autonomous hash-verified repair.
- **Native transport over HyperDHT:** discovery, authenticated exchange, network isolation and migration.
- **Browser to Agent transport:**
  - WS/WSS signaling and a native WebRTC Agent (`node-datachannel`);
  - Agent identity proven to the browser by signing the DTLS fingerprints;
  - a browser core that verifies every chunk (BLAKE2b and signed manifests with delegation and revocation) and decrypts private content (XChaCha20-Poly1305).
- **Phase 3, VOD and files:**
  - FFmpeg HLS ladder with target-size control;
  - multi-file signed packages;
  - an embeddable HLS.js player whose custom loader verifies every playlist and segment;
  - an accessible player UI with a CSS contract;
  - a resumable verified downloader.
- **Phase 4 (library only):** replication scheduler with signed assignments, per-creator allocations and churn simulations.
- **Phase 7 (library only):** verification primitives (service announcements, TURN credentials, storage challenges, receipts, confidence scoring, privacy-preserving analytics).

Validation covers localhost and GitHub-hosted CI runners only, with real Chrome and Edge, real FFmpeg, real HyperDHT testnets and a local TURN fixture. Private playback uses a clearly labelled CMS key-release **test fixture**.

Not yet validated:

- the public DHT;
- real NAT traversal;
- production TURN;
- Firefox;
- Safari/macOS;
- the real CMS.

See `docs/STATUS.md` and the per-phase reports in `docs/`.
