# Phase 4 report: Agent and replication

Status: **implemented and tested on localhost and in CI only. Not production ready.**

## Delivered

- `packages/replication`: a preservation-first scheduler, with tests and simulations.
  - Creator-signed assignments.
  - Per-creator manual allocations, with no cross-creator borrowing.
  - Independent live allocations.
  - Recent-demand extras.
  - Geographic diversity.
  - EWMA uptime prediction.
  - Adaptive scan intervals.
  - Graceful two-step release (D-14). See `REPLICATION.md`.
- `apps/agent`: a modular background daemon with a module interface (TeamShare is the first
  module).
  - Enrollment and pinning from creator invitations, per-creator and live allocations,
    pause/resume and schedules, graceful reclamation, membership controls.
  - Offline autonomous repair from peer Agents.
  - Agent wire protocol v1 over HyperDHT/Noise.
  - WebRTC serving through `webrtc-gateway`.
  - A token-protected loopback control API with a local dashboard, a CLI, and a headless Docker
    image. See `AGENT.md`.
- `webrtc-gateway`: the agent re-registers after the signaling connection drops, with capped
  exponential backoff.
- The `Containers` CI workflow builds the Agent image, checks that it runs as a non-root user and
  that its entry module loads. On tags it also builds x64 and ARM64 images.

## Tests

- `packages/replication`: 34 tests. Simulations cover churn, insufficient capacity, stale reports,
  disk failure, creator withdrawal and an offline Publisher.
  - Assertion: no cross-creator borrowing.
  - Multi-file (HLS-style) package replication over the testnet. This exposed and fixed a policy
    chunk-count mismatch that made Agents reject package manifests.
  - Assertion: no deletion below target caused by stale claims. This regression was found and
    fixed during the phase.
- `apps/agent`: 23 tests, using real HyperDHT testnet nodes on localhost.
  - Covered: consented enrollment, replication to `minReplicas`, Publisher-offline repair and
    assignment relay, allocation and schedule changes, pause/resume, the origin pin and blocklist,
    no cross-creator borrowing, graceful leave with stale claims, and restart with the same
    identity and holdings.
  - Also covered: corrupted-peer rejection with strikes, control-API loopback binding, token checks,
    DNS-rebinding and CSRF defences, and the dashboard CSP.
- Commands:

  ```
  npx --yes pnpm@12.29.0 exec vitest run packages/replication apps/agent
  ```

## Not done or open

- The desktop tray app is not built; the local dashboard is the interim UI. Signed desktop updates
  and installers are not built either.
- There is no multi-host, NAT, packet-loss or long-duration churn testing. Replication speed and
  capacity are unmeasured.
- Peer reports are authenticated by the channel but not individually signed. Claim verification is
  a spot-check. Phase 7 challenges are not yet wired into the Agent.
- ADR-001 dual-network migration is not implemented in the Agent, and there is no default public
  bootstrap.
- `Holdings` has no restore API (holdings are rebuilt from the store on restart).
- File permissions are not hardened on Windows.

## Security implications

- The control API binds to loopback and requires a random token stored in the data directory.
- Assignments must be signed by the creator root or by a delegated key.
- Agents never serve a publication without a verified manifest that matches the policy.
- A peer that sends corrupted chunks gets strikes and then a ban.
- A stale replica claim can never cause deletion below the target.
