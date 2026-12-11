# Dependency inventory and verification plan

Versions and licenses below come from `npm view` on 2026-12-11. **Not yet verified:** platform binary availability, API behaviour, transitive licenses, maintenance state. Project license is undecided; constraint (user): permissive or GPL-compatible.

| Package | Version | License | Role | Status |
|---|---|---|---|---|
| hyperswarm | 4.17.2 | MIT | Peer discovery | Candidate |
| hyperdht | 6.37.0 | MIT | DHT, isolation | Candidate (verify isolation) |
| hypercore | 11.41.4 | MIT | Catalog log | Candidate |
| hyperbee | 2.27.3 | MIT | Catalog index | Candidate |
| hyperdrive | 13.3.4 | Apache-2.0 | Evaluate only | Evaluate |
| protomux | 3.13.1 | MIT | Stream multiplexing | Candidate |
| sodium-native | 5.2.2 | MIT | Ed25519, BLAKE2b, AEAD | Candidate (check win/mac/linux arm64 prebuilds) |
| hls.js | 1.7.5 | Apache-2.0 | Browser HLS | Candidate |
| node-datachannel | 0.33.7 | MPL-2.0 (GPL-compatible, file-level copyleft) | Native WebRTC | Phase 1 benchmark |
| werift | 0.29.3 | MIT | Native WebRTC (pure TS) | Phase 1 benchmark |
| @roamhq/wrtc | 0.10.0 | BSD-2-Clause | Native WebRTC | Phase 1 benchmark |
| electron | 45.7.0 | MIT | Desktop shell | Candidate |
| better-sqlite3 | 13.2.0 | MIT | Chunk index | Candidate (fallback `node:sqlite`) |

Not in the list yet: FFmpeg itself (LGPL/GPL depending on build; **must choose an LGPL build or dynamic invocation and document**, no static linking of GPL encoders such as x264 without a licensing decision), coturn (BSD), noble crypto libs (MIT).

## Verification plan (executed progressively, starting in Phase 1)
1. `pnpm licenses list` plus an automated allow-list check in CI (MIT, BSD, Apache-2.0, ISC, MPL-2.0 permitted, GPL-3-compatible only).
2. Install each candidate on Windows now, Linux via Docker/WSL, and macOS later, and record whether prebuilds exist for x64 and arm64.
3. `pnpm audit` and review of maintainers and release cadence.
4. API smoke tests against actual installed versions before any design depends on them (e.g. HyperDHT `bootstrap` option, mutable records).
5. Pin exact versions; commit lockfile.

## Local toolchain (checked)
Node v24.21.0, Docker, FFmpeg, .NET SDK, and git are present. `pnpm` is **not installed**; use `corepack enable` (needs your approval to modify the global environment, or I use `npx pnpm`).
