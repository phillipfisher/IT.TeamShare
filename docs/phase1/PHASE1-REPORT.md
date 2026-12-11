# Phase 1 report: real networking spike

Status: **partial**. Everything below was measured on one Windows 11 machine (localhost/LAN sockets) and on GitHub-hosted CI runners. Nothing here demonstrates NAT traversal across real networks or production readiness.

## What was built

| Component | Location | Notes |
|---|---|---|
| Native transport | `packages/native-network` | HyperDHT discovery by creator topic, Noise-authenticated chunk exchange, pinned keys, firewall |
| Signaling service | `packages/webrtc-gateway/src/signaling.ts` | WS/WSS JSON relay; 16 KiB message cap; binary rejected; per-session rate limit; agents register by signing a per-connection challenge (Ed25519); viewers may only address registered agents, agents may only answer sessions that contacted them |
| Native WebRTC agent | `packages/webrtc-gateway/src/agent.ts` | `node-datachannel` 0.33.7 (MPL-2.0, prebuilt binaries, no compile); serves hash-addressed chunks over a data channel with backpressure and a peer limit |
| Browser core (spike) | `packages/browser-core` | `RTCPeerConnection` client, BLAKE2b-256 verification via `@noble/hashes`, peer failover, bad-peer exclusion, creator-controlled fallback (off by default) |

## Measured results (local run, 2026-12-11)

| Test | Chrome | Edge | Result |
|---|---|---|---|
| Direct path, 3 MiB publication from 2 Agents, hashes verified in browser | pass | pass | Selected candidate type `prflx` (Chrome hides host IPs via mDNS; peer-reflexive learning still connects). Signaling total ~10 KB vs 3.16 MB served by Agents |
| Corrupted Agent | pass | - | Browser rejected bad chunk, excluded that Agent, completed from honest Agent |
| Agent disappears mid-transfer (churn) | pass | - | Completed from remaining Agent |
| TURN relay path (relay-only policy, local `node-turn` fixture) | pass | - | Selected candidate type `relay`. Fixture must bind a routable interface address; loopback-bound relay cannot reach the Agent |
| No path + fallback disabled | pass | - | Clear "unavailable from all peers" error, zero fallback requests |
| No path + fallback enabled | pass | - | All chunks from HTTPS fallback, still hash-verified |
| Publisher never serves viewers | pass | pass | Publisher served exactly 2x publication bytes, only to the 2 Agents over HyperDHT; it has no WebRTC endpoint |
| DHT isolation / dual-network migration | n/a | n/a | pass on two independent localhost testnets |

## Findings

- `node-datachannel` interoperates with Chrome and Edge data channels without flags. `werift` and `@roamhq/wrtc` were not needed and were not benchmarked.
- `node-turn` is used only as a **test fixture** (dev dependency). Production TURN selection remains a Phase 7 decision.
- Chrome's mDNS host-candidate obfuscation does not block the native Agent because the Agent learns peer-reflexive candidates. Across real NATs, STUN/srflx or TURN will be required; this is untested.
- CI (GitHub-hosted `ubuntu-latest` and `windows-latest`, run 48865303403): all browser tests passed in Chrome and Edge, including TURN; there the selected candidate type was `host`.

## Not done / unverified

- Public Holepunch DHT (external network; requires approval).
- Real NAT matrix (symmetric NAT, CGNAT, IPv6), real TURN with short-lived scoped credentials, network-change (ICE restart) behavior.
- Firefox (not installed locally), Safari/macOS (no hardware), mobile browsers.
- WSS with real certificates: the server supports TLS, but tests run plain WS on localhost.
- Agent identity binding to the DTLS fingerprint (browser currently trusts content hashes, not Agent identity). Integrity holds regardless; scheduled with the Phase 3 browser core.

## Security implications

- Content integrity does not depend on transport: every chunk is BLAKE2b-verified in the browser before use; a malicious Agent can only waste bandwidth and is excluded.
- Signaling cannot carry media (size cap, binary rejected) and cannot be used as a viewer-to-viewer relay.
- TURN in tests uses static long-term credentials; production requires short-lived scoped credentials and destination restrictions.
