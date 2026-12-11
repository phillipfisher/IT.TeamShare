# Phase 8 report: release hardening

Status: **pre-release packaging and hardening delivered. NOT production ready and NOT
launch-ready.** The launch gate in `.github/copilot-instructions.md` requires every spec
requirement to be implemented, or excepted with the user's approval. Several are not, as listed
below. All validation ran on localhost and on GitHub-hosted runners.

## Delivered

- **Release artifacts** (`.github/workflows/release.yml`, `scripts/build-bundles.mjs`).
  - Per-platform bundles of the Agent, relay and Publisher Server (with the desktop CLI) for
    linux-x64, linux-arm64, windows-x64 and macos-arm64. Each bundle is built on a native runner
    with production dependencies only, and smoke-tested by loading the native modules
    (node-datachannel, sodium, hyperdht).
  - Also published: the source archive, protocol fixtures, the embeddable player zip and
    `SHA256SUMS`.
  - Sigstore build-provenance attestations on tags (`gh attestation verify <file> -R
    phillipfisher/IT.TeamShare`).
  - Manual `workflow_dispatch` dry runs upload the artifacts without releasing.
  - Bundles require Node 24 and do not include FFmpeg.
- **Containers** (`.github/workflows/containers.yml`).
  - Non-root images for the Agent, relay and Publisher Server, smoke-tested on every push.
  - Multi-arch (x64 and ARM64) images pushed to GHCR on version tags.
  - The Publisher image uses Debian's ffmpeg.
- **Docker Compose local demo** (`deploy/compose`, `docs/DEPLOYMENT.md`).
  - Services: a private HyperDHT bootstrap plus DHT nodes, the Publisher Server, two independent
    Agents and the optional relay, using a clearly labelled CMS test fixture.
  - The CI `compose-smoke` job publishes a file and a VOD, then asserts that both reach
    `verifiedReplicas >= 2` through the Publisher API.
- **Publisher ↔ Agent integration** (release blocker found while building the demo, now fixed).
  - The wire protocol moved to `@teamshare/native-network`. The Publisher Server joins as role
    `publisher`, pushes signed assignments and trust, answers manifest wants, and serves chunks
    only for active publications.
  - Agent reports and HTTP inventory claims are only candidates. The server independently fetches
    random chunks from each Agent and hash-checks them before counting a replica.
  - Real-network test: one server and three Agents on a HyperDHT testnet. Negative tests cover
    forged and stale reports, claim replay, a blocked member, and a tombstoned publication.
- **Catalog checkpoints.** Replicas can now bootstrap from a signed `catalog-checkpoint`, so
  history signed by expired or revoked delegations no longer blocks new replicas. Replicas reject
  publishing the same id twice. Fixtures were added; the change is additive only.
- **Normative protocol reference:** `docs/PROTOCOL.md`.
- **Security review** of the full repository by a dedicated review agent: no exploitable
  findings. This is not a substitute for an external audit.
- **CI hardening.**
  - Root cause of the SRT ingest failure on Linux: ffmpeg-static's Linux build accepts SRT
    connections as a listener but never delivers data. This was verified on ubuntu-latest, where
    Ubuntu's ffmpeg works both with and without a passphrase.
  - CI and release now run the SRT test with the distro ffmpeg (`TEAMSHARE_SRT_FFMPEG`).
    `TEAMSHARE_REQUIRE_SRT=1` forbids skipping it.
  - Production containers were never affected: they use Debian's ffmpeg. Operators running
    bundles on Linux must use a distro ffmpeg for SRT ingest.

## Measured limits (localhost and CI runners only)

These numbers come from the phase reports. They are not capacity guarantees.

- **Live:** about 7 s ingest-to-browser latency (Chrome/Edge, single host). DVR eviction and
  reconnect were tested over runs of tens of seconds, not hours.
- **Replication simulations:** invariants held across seed sweeps mixing churn, withdrawal, disk
  failure and silence. This is a simulation, not a measurement of real networks.
- **No multi-host, real-NAT or public-DHT measurements exist.** No load test beyond the
  simulations has been run.

## Remaining blockers before any launch

1. Desktop GUI (tray and publisher app), signed desktop installers and signed auto-updates. Only
   Sigstore provenance exists today.
2. Real multi-network E2E: public Holepunch DHT, a NAT matrix, production TURN (coturn) and WSS
   with real certificates.
3. Browser matrix: Firefox and Safari are untested.
4. CMS integration: the ADR-005 endpoints (key release, rewards, role claim) need approval and
   implementation in the CMS repos. A test fixture is used today.
5. Agent-to-Agent live replication over Holepunch, a live dashboard and an OBS client test.
6. Coturn deployment tests. Relay state now persists under `TEAMSHARE_RELAY_DATA_DIR`; see
   `docs/phase7/RELAY.md`.
7. Phase 7 storage challenges are not wired into the Agent. Dual-network migration is not in the
   Agent.
8. Browser-side memory for multi-GB downloads is unmeasured. Publisher packaging and live
   archives now stream with bounded memory (1 GB input: about 73 MB peak RSS growth; see
   `docs/phase3/PHASE3-REPORT.md`).
9. Spec §10 operating thresholds are still engineering proposals.
10. Sampled replica verification can pass a mostly complete Agent until its next recheck.

## Security implications

- Release artifacts carry provenance, but desktop binaries are not code-signed.
- Containers run as non-root. Secrets are supplied through `*_FILE` env vars. The Compose demo
  uses demo secrets and must not be exposed.
- The Publisher counts only replicas it has hash-verified itself. Agents can no longer inflate
  `verifiedReplicas` through claims.

## Commands

`npx --yes pnpm@12.29.0 run typecheck | lint | format | test | licenses:check`. Set
`TEAMSHARE_REQUIRE_FFMPEG=1`, `TEAMSHARE_REQUIRE_BROWSER=1` and, on Linux,
`TEAMSHARE_SRT_FFMPEG=/usr/bin/ffmpeg` with `TEAMSHARE_REQUIRE_SRT=1` to forbid skips. The bundles
are built with `node scripts/build-bundles.mjs`, and the Compose demo is documented in
`docs/DEPLOYMENT.md`.
