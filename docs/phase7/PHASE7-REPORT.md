# Phase 7 report: community infrastructure and contribution verification

Status: **implemented and tested on localhost and in CI only. Not production ready.** The
primitives have not been deployed anywhere, and no public bootstrap has been launched (D-5).

## Delivered

- `packages/verification`: protocol primitives. See `VERIFICATION.md`.
  - Signed, expiring service announcements, with rollback/equivocation detection and SSRF
    filtering.
  - A shared infrastructure pool with local reputation and creator restrictions.
  - Time-limited TURN REST credentials with scope and quotas.
  - Nonce-keyed storage challenges and range spot-checks.
  - Signed receipts with replay, counter and window checks.
  - Confidence scoring that is resistant to collusion and reciprocity.
  - Optional CMS rewards association (disabled by default).
  - Creator analytics controls (anonymous by default, can be disabled with deletion).
  - Opt-in aggregate public statistics with k-anonymity, merging, rounding and optional noise.
- `apps/relay`: a standalone service. See `RELAY.md`.
  - HyperDHT bootstrap.
  - WebSocket signaling with connection and message caps.
  - TURN credential issuance, with an embedded dev TURN or an external coturn (D-12).
  - Signed announcements published to the DHT, plus an HTTP mirror.
  - Verifier endpoints for challenges and receipts.
  - Analytics and stats endpoints.
  - Secrets supplied through `*_FILE` env vars.
  - A Dockerfile. The image is built and smoke-tested as non-root in CI.

## Tests

- `packages/verification`: 53 tests.
  - Forged, tampered, replayed and rolled-back announcements.
  - Private and loopback endpoints.
  - Announcement floods.
  - Open-proxy prevention.
  - Forged, expired and wrong-scope TURN credentials, and TURN quotas.
  - Replayed proofs and partial storage.
  - Forged and replayed receipts.
  - Collusion and Sybil-ring simulations.
  - Rewards binding theft and replay.
  - Small-cell privacy leakage, and opt-out.
- `apps/relay`: 36 tests over real localhost sockets: HTTP, WebSocket, UDP TURN and a HyperDHT
  testnet.

## Not done or open

- Contribution confidence is advisory, not proof. Sybil resistance comes only from caps, diversity
  and rate limits.
- Relay state (receipts and replay protection, challenge tokens/outcomes, stats reports and opt-outs, creator analytics, embedded-TURN usage) is persisted crash-safely under `TEAMSHARE_RELAY_DATA_DIR` (snapshot + checksummed append-only journal; see RELAY.md "Persistent state"). Without a data dir it stays in memory. Outstanding challenges are dropped on restart, and up to the flush interval (2 s) of stats reports, analytics events and TURN usage can be lost on a crash.
- The bootstrap health probe is not implemented.
- The node-turn dev TURN crashes on malformed 3-byte datagrams. Use coturn in production.
- There has been no load or abuse testing on real networks, and no browser test through coturn.
- Numeric thresholds (k = 10, caps, weights, rate limits) are engineering proposals pending the
  operating-thresholds ADR (spec §10).
- The CMS rewards endpoints are not implemented: CMS changes need approval (ADR-005).

## Security implications

- The relay never forwards to private or loopback addresses.
- TURN credentials are HMAC-signed, compared in constant time, scoped and expiring.
- Admin endpoints require a token.
- The HTTP per-IP limiter deliberately ignores `X-Forwarded-For`, so behind a proxy all clients
  share one limit.
