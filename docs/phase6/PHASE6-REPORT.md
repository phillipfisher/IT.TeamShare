# Phase 6 report: live streaming

Status: **implemented and measured on a single Windows host (localhost) and in CI only. Not
production ready.** The full design, record formats and measurements are in `LIVE.md`.

## Delivered

- `packages/live`
  - RTMP ingest (the protocol OBS uses; tested with FFmpeg as the client, not OBS) through a proxy that checks stream keys. The key comparison is
    constant-time, and FFmpeg listens on loopback only. SRT ingest is also supported.
  - FFmpeg adaptive rendition ladder.
  - A signed live log, with these entry types: `start`, `init`, `segment`, `window`, `policy`,
    `end`.
  - Delegated `live` role with per-stream scopes.
  - Deadline propagation.
  - Dedicated live quotas, with full DVR and oldest-first eviction.
  - Reconnect timeout. Segments are not buffered during an outage, and gaps are marked as
    discontinuities.
  - Optional live-to-VOD archive, which discloses gaps.
  - Overload policy: quality is degraded first, then new viewers are refused.
  - An Agent-side live relay store.
  - Private streams use XChaCha20-Poly1305 encryption.
- **Protocol:** the `live-entry` object type with shape checks.
- **Browser:** browser-core live verification and decryption; the player adds `createLive`,
  latency reporting, an `ended` state, and level capping from the signed policy.

## Measured (single host, localhost; not guarantees)

| metric                                       | value                                    |
| -------------------------------------------- | ---------------------------------------- |
| first segment after push start               | 2325 ms                                  |
| segment time → browser playhead (public)     | Chrome 7161 ms, Edge 7370 ms             |
| segment time → browser playhead (private)    | Chrome 6946 ms                           |
| DVR under a 700 kB quota                     | 4033 ms kept, 8 segments evicted oldest-first |

## Tests

53 tests across `live`, `protocol`, `conformance`, `player` and `browser-core`. They include:

- real FFmpeg RTMP and SRT ingest;
- live playback in Chrome and Edge, both public and private;
- verifier rejection of forks, window rollback, entries after `end`, evicted segments and
  unknown renditions;
- quota eviction, reconnect and archive.

## Security implications

- **SRT passphrase:** it appears on the FFmpeg command line.
- **No sandbox:** FFmpeg is not OS-sandboxed.
- **Public metadata:** live stream metadata (timing, sizes, ladder) is public.
- **Log chaining:** the live log is not hash-chained. A malicious Agent can withhold entries,
  but it cannot forge or reorder them.
- **CMS stream keys:** private stream keys from the CMS need the ADR-005 CMS changes. A labelled
  fixture is used in tests.

## Not done

- No long-broadcast soak, load, multi-network or TURN tests.
- Not tested with a real OBS client, Firefox or Safari.
- Live propagation between Agents works in-process only. There is no Holepunch live replication
  between Agents yet.
- The capacity policy is unit-tested only.
- Key-epoch rotation is not exercised.
- The live dashboard is not wired in.
