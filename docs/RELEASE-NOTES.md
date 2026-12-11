# TeamShare pre-release

Early development snapshot. **Not production ready** and not launch-ready. See
`docs/phase8/PHASE8-REPORT.md` for the launch blockers.

## Artifacts

- `teamshare-<version>-<platform>.zip|tar.gz`: Agent, relay and Publisher Server (with the
  desktop CLI) bundles for linux-x64, linux-arm64, windows-x64 and macos-arm64.
  - They require **Node.js 24**.
  - **FFmpeg is not included.** Install it and set `TEAMSHARE_FFMPEG`/`TEAMSHARE_FFPROBE`, or put
    it on `PATH`. On Linux, SRT ingest needs a distro ffmpeg build: ffmpeg-static's SRT listener
    does not work there.
- Container images (x64 and ARM64, non-root):
  - `ghcr.io/phillipfisher/teamshare-agent:<version>`
  - `ghcr.io/phillipfisher/teamshare-relay:<version>`
  - `ghcr.io/phillipfisher/teamshare-publisher-server:<version>`
- The source archive, protocol fixtures (`v1`), the embeddable player zip and `SHA256SUMS`.
- Build provenance: `gh attestation verify <file> -R phillipfisher/IT.TeamShare`. Desktop
  binaries are **not** code-signed, and there are no installers or auto-updates.

## Included

- **Shared engine:** signed canonical protocol objects, delegation/revocation, a single-writer
  catalog with tombstones and signed checkpoints, chunk storage, a conformance harness, and
  autonomous hash-verified repair.
- **Transports:** native transport over HyperDHT; browser to Agent over WebRTC with WS/WSS
  signaling and TURN; per-chunk verification and decryption in the browser.
- **VOD and files:** FFmpeg target-size HLS ladder, multi-file packages, private content (AEAD),
  an embeddable HLS.js player and a resumable downloader.
- **Agent daemon:** enrollment, per-creator allocations, schedules, repair, WebRTC serving, a
  control dashboard, CLI and Docker.
- **Publisher Server:** jobs, resumable uploads, catalog, signed assignments, and a dashboard with
  CMS JWT cookie auth and CSRF. It replicates to Agents over the wire protocol and counts only
  independently hash-verified replicas. The desktop CLI covers offline preparation,
  desktop-first seeding and verified cleanup.
- **Operations:** live trust updates on the Publisher Server (`POST /api/trust`, no restart), crash-safe relay state (`TEAMSHARE_RELAY_DATA_DIR`) and bounded-memory packaging for VOD and live archives.
- **Live:** RTMP/SRT ingest, an adaptive ladder, a signed live log, DVR quotas, reconnect,
  archives, and private live.
- **Community infrastructure:** a relay (bootstrap, signaling, TURN credentials, signed
  announcements, storage challenges, receipts, privacy-preserving stats).
- **Deployment:** a Docker Compose local demo and `docs/DEPLOYMENT.md`; the protocol reference is
  in `docs/PROTOCOL.md`.

Validation covers localhost and GitHub-hosted CI runners only, with real Chrome and Edge, real
FFmpeg, real HyperDHT testnets, a local TURN fixture and a clearly labelled CMS key-release
**test fixture**.

## Not yet validated

- The public DHT.
- Real NAT traversal.
- Production TURN.
- Firefox and Safari.
- The real CMS.
- Multi-host load and soak testing.
