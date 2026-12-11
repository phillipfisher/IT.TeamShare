# Threat model (initial, STRIDE-oriented)

Assets: creator root key; delegated keys; private-publication keys; catalog integrity; volunteer disks/bandwidth/IPs; viewer privacy; CMS tokens.
Actors: malicious volunteer Agent; malicious or colluding viewer; network attacker; hostile signaling/TURN/bootstrap operator; compromised desktop; compromised Publisher Server; stolen CMS token; malicious uploaded media file; Sybil identities.

| # | Threat | Mitigation (proposed) | Residual / test |
|---|---|---|---|
| T1 | Serving corrupted/forged bytes | Every byte (playlists, init, segments, files) hash-verified against signed manifest before use | Phase 2 corrupted-chunk, Phase 3 corrupted-peer tests |
| T2 | Forged manifest or wrong creator | Pinned root key, delegation chain, domain-separated Ed25519 | Wrong-creator tests |
| T3 | Replay and rollback of catalog or policy | Sequence numbers, key epochs, rollback detection (highest-seen persisted) | Offline Agent can be fed stale data until it syncs; documented |
| T4 | Revoked key still accepted | Signed revocations replicated via catalog | Offline clients may miss revocation; documented |
| T5 | Competing catalog writers | Single-writer Hypercore; writer secret never shared | Server compromise = catalog compromise |
| T6 | Private content leak | Encrypt before swarm; keys only via CMS; Agents and relays never get keys | Released keys cannot be recalled |
| T7 | Nonce reuse in AEAD | Random 192-bit nonces (XChaCha20-Poly1305) plus recorded per chunk, AD binding | Unit tests plus fixture vectors |
| T8 | Stolen CMS cookie/CSRF | HttpOnly cookie, CSRF token, Origin check, same-origin proxy | CMS has no SameSite/Secure and no revocation (see CMS-FINDINGS) |
| T9 | Open proxy via TURN or signaling | Short-lived scoped credentials, quotas, destination deny-lists (no private ranges), signaling carries no media | Phase 7 abuse tests |
| T10 | Hostile media file attack on FFmpeg | Sandboxed process, resource limits, safe paths, bounded parsing | Phase 3/5 fuzz and path-traversal tests |
| T11 | Disk exhaustion or quota races | Atomic reservations including temp data | Phase 2 quota race tests |
| T12 | Fake storage claims and Sybil | Random challenges with deadlines, probes, signed receipts, confidence scores | Collusion cannot be fully prevented; documented |
| T13 | Viewer IP exposure | Disclosed to direct peers; optional TURN; analytics minimized | Inherent to P2P |
| T14 | Malicious service announcements | Signed, expiring, verified against allow/block lists, local reputation | Phase 7 tests |
| T15 | Malicious bootstrap | Multiple bootstraps; identity independent of DHT | Eclipse attacks possible; documented |
| T16 | Supply chain | Lockfile, license and audit review, pinned versions, signed updates | Ongoing |
| T17 | Parsing DoS | Bounded frame sizes, rate limits, fuzzing | Phase 2 |
| T18 | Secrets in logs/URLs | Redaction, no keys in URLs/logs | Log scanning test |
