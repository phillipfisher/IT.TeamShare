# Phase 6: live streaming

Status: implemented and tested on a single Windows host over real localhost sockets. This is
**not** production-ready. The numbers below are localhost measurements, not guarantees; see
[Limitations](#limitations).

Related documents: spec §8 (live streaming) and ADR-008 (live manifests).

## Components

| Area                                          | Location                                                                                                                            |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Protocol records                              | `packages/protocol/src/objects.ts`<br>`LiveEntry`, `checkLiveEntryShape`, `liveScopes`, `liveSlotId`, `liveAad`, object type `live-entry` |
| Live log (writer, verifier, state machine)    | `packages/live/src/log.ts`<br>`LiveLogWriter`, `verifyLiveEntry`, `LiveLogState`                                                    |
| Stream-key auth (RTMP)                        | `packages/live/src/rtmp.ts`<br>`startRtmpAuthProxy`, `streamKeyMatches`, `RtmpClientSniffer`                                        |
| FFmpeg ingest / ladder                        | `packages/live/src/ingest.ts`<br>`planLiveLadder`, `liveFfmpegArgs`, `spawnIngest`, `parseMediaPlaylist`                             |
| DVR and quota                                 | `packages/live/src/store.ts`<br>`LiveQuota`, `LiveDvr`, `LiveQuotaError`                                                            |
| Session (watcher, signing, reconnect, status) | `packages/live/src/session.ts`<br>`LiveSession`, `LiveStatus`                                                                       |
| Overload policy                               | `packages/live/src/policy.ts`<br>`decideLiveCapacity`, `admitStream`, `ViewerAdmission`, `isPastDeadline`, `planPushes`              |
| Agent-side live store                         | `packages/live/src/relay.ts`<br>`LiveRelay`, `followUpstream`; a `ChunkSource` for the WebRTC gateway                               |
| Archive to VOD                                | `packages/live/src/archive.ts`<br>`buildLiveArchive`                                                                                |
| Browser verification / follower               | `packages/browser-core/src/live.ts`<br>`verifyLiveEntry`, `LiveLog`, `LiveFollower`, `decryptLiveObject`, `httpLiveKeyProvider`     |
| Player                                        | `packages/player/src/live.ts` and `player.ts`<br>`TeamSharePlayer.createLive`, `createLiveLoaderClass`, `liveLatencyMs()`           |

The following additive changes were made to existing APIs:

- **browser-core `manifest.ts`:** exports `decodeSigned`, `verifySigned`, `Delegation` and `Signed`.
- **browser-core `PeerPool`:** gains `getWith(id, limit, accept, signal?, timeoutMs?)`. The new `accept` parameter lets live log slots, which are not content-addressed, be validated by signature instead of by hash.
- **`PeerPool.get`:** unchanged behaviour; it now delegates to `getWith`.

## Data flow

```
OBS / ffmpeg --RTMP--> RtmpAuthProxy (public port, validates key)
                          | loopback only, after a valid "publish"
                          v
                       FFmpeg (-listen 1, child process, no shell)
                          | fMP4 HLS: 2 s segments, aligned keyframes, N renditions
                          v
                       LiveSession watcher -- hash, (encrypt), sign --> LiveDvr (quota, eviction)
                          | signed live-entry log + objects
                          v
                       Agents (LiveRelay: verify every entry, hash-check every object, follow window)
                          | WebRTC data channels (existing gateway, ChunkSource)
                          v
                       Browser LiveFollower -> LiveLog -> synthesised playlists -> HLS.js
```

The Publisher does not serve viewers. Agents follow the log and objects upstream (in-process
`followUpstream` in the tests) and serve browsers through the existing WebRTC gateway.

## Record format (`live-entry`)

Each entry is an ordinary `Signed<LiveEntry>` with these properties:

- canonical CBOR;
- domain `teamshare/v1/live-entry`;
- the signer is a **delegated key with role `"live"`** and scope `"live"` (any stream) or `"live:<stream>"` (one stream);
- each encoded entry is at most 64 KiB.

All entries share the common fields `creator`, `stream`, `seq` (≥ 1, strictly +1) and `op`, plus
`at`, which is wall-clock ms. Each op then has an **exact** field set: extra or missing fields are
rejected, so encodings stay canonical.

| op        | Fields                                                                                                          | Meaning                                                                                                                                                                                                                |
| --------- | --------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `start`   | `renditions[{name,width,height,bandwidth}]`, `segmentMs`, `encryption` (`null` or `{alg:"xchacha20poly1305-ietf",keyEpoch}`) | Must be `seq` 1. Fixes the ladder and whether the stream is private.                                                                                                                                                   |
| `init`    | `rendition`, `hash`, `size`                                                                                     | fMP4 init segment (BLAKE2b-256 of the stored bytes; ciphertext for private streams).                                                                                                                                  |
| `segment` | `rendition`, `hash`, `size`, `index`, `durationMs`, `discontinuity`, `pdt`, `deadline`, `init`                  | `index` is the media sequence, aligned across renditions. `pdt` is the program date time (ms). `deadline` = `pdt + duration + deadlineMs`. `init` is the hash of the init segment it depends on. |
| `window`  | `firstIndex`                                                                                                    | Signed DVR window start, emitted after oldest-first eviction.                                                                                                                                                          |
| `policy`  | `allowed[]`, `admitting`                                                                                        | The renditions currently offered (top ones dropped first under overload) and whether new viewers are admitted.                                                                                                        |
| `end`     | `reason` (`stopped`\|`timeout`\|`error`), `lastIndex`, `retainUntil`                                            | Terminal. Nothing may follow.                                                                                                                                                                                          |

### Verifier rules

`LiveLogState` (Node) and `LiveLog` (browser) mirror each other and enforce these rules:

- **Signature and authority:**
  - a valid signature;
  - a delegation for `creator` with role `live` and an authorising scope;
  - inside its validity window;
  - not revoked.
- **Stream binding:** the `stream` field must match. The `creator` field must match the trusted creator.
- **Sequence integrity:**
  - **Fork:** a different entry at an existing `seq` is a fork and an error.
  - **Duplicate:** an identical entry is reported as a duplicate.
- **Window and DVR rules:**
  - **Rollback:** a `window` entry may not move backwards; a window rollback is an error.
  - **Stale segments:** segments below the current window are ignored.
- **Stream lifecycle:**
  - **After end:** no entries are accepted after `end`.
  - **Unknown rendition:** segment and init entries must name a rendition from `start`.
  - **Allowed renditions:** `policy.allowed` must also be a subset of the renditions from `start`.
- **Replay and staleness:**
  - **Replay:** replaying an old entry yields nothing new.
  - **Stale head:** a stale head pointer is an availability problem only. Followers also probe `maxSeq+1`, so a withheld head cannot roll back verified state.

The log is **not** hash-chained. Integrity comes from three things:

- per-entry signatures;
- `seq` uniqueness (fork detection);
- the monotone window and end rules.

A malicious Agent can withhold entries (availability), but it cannot forge, reorder or substitute them.

### Lookup ids

`liveSlotId(creator, stream, seq)` = BLAKE2b-256 of the CBOR map
`{d:"teamshare/v1/live-slot", creator, stream, seq}`.

- `seq` 0 is the mutable head pointer, which holds the latest entry.
- Objects (init and segments) are looked up by their hash.
- Bytes served for a slot are trusted only after signature verification, never because of the id.

### Private streams

Private streams use a per-stream 32-byte key and `xchacha20poly1305-ietf`. The associated data is
`liveAad(creator, stream, kind, rendition, index, keyEpoch)` = CBOR `{creator, stream, kind,
rendition, index, keyEpoch}`, where:

- `kind` is `init` or `segment`;
- init segments use `index` 0.

A ciphertext therefore cannot be replayed into another stream, rendition, position or key epoch.
The key is released by the CMS to entitled viewers. In the E2E the key endpoint is a fixture at
`/cms/live-keys/<stream>` that returns 403 for a denied viewer. The log itself (sizes, timing,
ladder) is public metadata.

## Stream-key model (RTMP)

FFmpeg's `-listen 1` RTMP server accepts **any** stream name and serves exactly one connection, so
it cannot authenticate. Two measures address this:

- **Loopback-only FFmpeg.** FFmpeg binds a fresh loopback port per encoder run.
- **Authenticating proxy.** `startRtmpAuthProxy` is the only externally reachable RTMP endpoint. It:
  1. performs the RTMP handshake and answers the pre-publish commands itself (`connect`, `releaseStream`, `FCPublish`, `createStream`);
  2. checks that the app equals the configured app;
  3. compares the `publish` stream name with the secret key in constant time, using SHA-256 digests and `timingSafeEqual`;
  4. connects to FFmpeg only after the key matches, replays the recorded client chunks verbatim and then forwards raw bytes.

The proxy also enforces these limits:

- an auth timeout, so the connection must reach `publish` in time;
- an idle timeout for stalled encoders;
- at most 8 pending unauthenticated connections by default;
- one active publisher at a time ("another publisher is active").

A rejected client never reaches FFmpeg. The tests cover a bad version, an auth timeout and a wrong key. Warnings
redact the key.

Stream keys are random secrets generated per stream, and private and public streams use the same
mechanism. The OBS settings are `Server = rtmp://host:port/<app>` and `Stream key = <secret>`.

**SRT (optional)** uses the FFmpeg listener with `passphrase=<key>` (AES), so SRT itself rejects
wrong keys. The build must include libsrt; the test is skipped otherwise.

## Ingest and renditions

- **Ladder:** `planLiveLadder` produces the adaptive ladder. Tests use a small 2-rung ladder.
- **Encoder:** one FFmpeg process encodes all renditions (`liveFfmpegArgs`) using:
  - x264 with low-latency settings;
  - a GOP of `fps × 2` with scene-cut disabled, so keyframes are aligned and segments are 2 s;
  - AAC audio;
  - HLS fMP4 output.
- **Process:** `spawnIngest` runs FFmpeg without a shell, in a dedicated working directory, and kills it when the session ends.
- **Watcher:** the watcher polls each rendition playlist (`parseMediaPlaylist`) and then:
  1. reads new complete segments only;
  2. hashes them (and encrypts them if private);
  3. stores them in the DVR;
  4. appends `init` entries before the first `segment` that uses them;
  5. appends a `segment` entry.
- **`pdt`:** for RTMP, `pdt` is anchored at the authenticated publish time plus the cumulative media duration, per run. This avoids FFmpeg's start-of-process PDT skew. SRT uses FFmpeg's `#EXT-X-PROGRAM-DATE-TIME`.

## DVR, quotas and deadlines

- **Quota pool:** `LiveQuota` is a byte pool dedicated to live and separate from VOD storage. Several sessions can share one `LiveQuota`.
- **Reservation:** `LiveDvr` evicts the oldest segments first until the new object fits, and the session then signs a `window` record. If the object cannot fit even after evicting everything evictable, it throws `LiveQuotaError` **before** evicting anything, so the DVR is not wiped for an oversized segment. The session counts the drop and warns.
- **Concurrency:** concurrent reservations are covered by a unit test.
- **Full DVR:** the full DVR is retained up to the quota; there is no time-based truncation.
- **Init segments:** the latest init per rendition stays pinned.
- **Agent deadlines:** for Agents, `deadline` lets them drop stale push work at the live edge. `isPastDeadline` and `planPushes` order pushes by soonest deadline and drop expired ones. The browser does **not** drop DVR segments by deadline, because viewers may scrub back.
- **Stream admission:** `admitStream` refuses a new stream in two cases:
  - **Quota:** the live quota cannot hold `minDvrSeconds` of the full ladder (`LiveSession` default 20 s).
  - **Bandwidth:** the planned bandwidth (`activeDemandBps` plus the lowest rendition) exceeds the usable capacity.

  `LiveSession` applies this check when `capacityBps` or `minDvrSeconds` is configured.

## Reconnect and end

When the encoder disconnects:

1. The state becomes `reconnecting`. Nothing is buffered or synthesised during the outage: no outage buffering, no filler.
2. If a valid publish arrives within `reconnectTimeoutMs` (default 30 s), a new FFmpeg run starts. Its first segment in every rendition has `discontinuity: true` and the media sequence continues.
3. If the timeout passes, an `end` record with `reason:"timeout"`, `lastIndex` and `retainUntil` is signed, and the session ends.

`stop()` signs `reason:"stopped"`.

## Archive

`buildLiveArchive` does the following:

1. It re-verifies the signed log.
2. It fetches and hash-checks the objects, and decrypts them with the live key if the stream is private.
3. It writes a VOD HLS tree: a master playlist plus per-rendition VOD playlists with `EXT-X-DISCONTINUITY` at outages.
4. It calls `packageHls` (`preparePackage`-compatible), optionally with a VOD key for private archives.

The publication metadata discloses the gaps:

| Metadata field | Meaning |
| --- | --- |
| `archiveOf` | The source stream. |
| `liveFirstIndex`, `liveLastIndex` | The archived range. |
| `expiredBeforeIndex` | Content before this index was evicted. |
| `gaps` | `{afterIndex, beforeIndex, kind:"disconnect"\|"missing", gapMs}`. |
| `unavailableSegments` | Segments that were logged but whose bytes were unavailable. |
| `ended` | Whether the stream ended. |
| `complete` | True only if nothing was evicted, there are no gaps and nothing is unavailable. |

## Overload policy

`decideLiveCapacity` is a pure function of capacity estimate, viewers and ladder:

1. **Degrade first:** drop the top rendition(s) until `viewers × topBandwidth ≤ capacity × headroom`.
2. **Then refuse:** stop admitting new viewers when one more viewer at the lowest rendition would not fit.
3. **Hysteresis:** restoring a dropped rendition requires demand ≤ `restoreMargin` (0.9) of usable capacity.

`ViewerAdmission` hands out expiring leases. When the decision changes, the session signs a
`policy` entry. The browser applies it by capping HLS.js levels (`autoLevelCapping`) to the allowed
renditions. Viewer admission itself is enforced server-side (`LiveSession.admitViewer`, which throws
`LiveAdmissionError`). The capacity is an estimate from the Agents' dedicated live allocations; it
is not a network-wide guarantee.

## Dashboard data

`LiveSession.status()` returns a `LiveStatus` with the following groups of fields:

- **Stream state:** `state`, `publisherConnected`, `encrypted`.
- **Renditions:** `renditions`, `allowed`, `admitting`.
- **Ingest and log:** `ingestKbps`, `logSeq`, `segmentsLogged`.
- **DVR:** `firstIndex`/`lastIndex`, `dvrSpanMs`, `dvrBytes`/`quotaBytes`, `evictedSegments`, `droppedSegments`.
- **Continuity:** `discontinuities`, `reconnects`.
- **Viewers:** `viewers{current,admitted,refused}`.
- **Latency:** `latency{lastMs,avgMs,maxMs,samples}`, the ingest-to-available estimate.
- **Outcome:** `endReason`, `warnings` (with keys redacted).

It is plain data, ready for the Phase 5 dashboard. Wiring it into the dashboard is not done in
this phase.

## Browser playback

`TeamSharePlayer.createLive(...)` plays a stream as follows:

- **Following the log:** `LiveFollower` polls the head slot and backfills up to 240 entries in parallel (8 at a time). It also probes `maxSeq+1`. Each entry is verified (signature, role `live` delegation, scope, revocation, stream, creator) and accepted into `LiveLog`.
- **Playlists:** `LiveLog` synthesises the master playlist and `media-<r>.m3u8` playlists **only from verified entries**. Unsigned playlists are never fetched. The media playlists contain `TARGETDURATION`, `MEDIA-SEQUENCE`, `DISCONTINUITY-SEQUENCE`, `DISCONTINUITY`, `MAP`, `PROGRAM-DATE-TIME`, `EXTINF` and `ENDLIST` after `end`. Only the contiguous playable suffix is listed.
- **Segments:** the HLS.js loader maps `init/<r>/<hash>.mp4` and `seg/<r>/<index>.m4s` to hash-verified Agent fetches, then decrypts with the AEAD key and AAD.
- **Private streams:** the key comes from a `LiveKeyProvider` (by default `httpLiveKeyProvider`, which sends credentials). A denied key shows an access error, and no media is fetched.
- **End of stream:** on `end` the player emits `ended` and sets `data-state="ended"`.
- **Latency:** `liveLatencyMs()` is `now − (pdt at the playhead)`.

The browser never serves content.

## Measured results

These figures come from the final validation run, in which all five packages' tests ran in parallel
on a single Windows host. The setup used real FFmpeg (ffmpeg-static), a real RTMP push (`ffmpeg -re`
lavfi testsrc), real localhost sockets and real WebRTC.

| Measurement                                                        | Result                                                              |
| ------------------------------------------------------------------ | ------------------------------------------------------------------- |
| First segment available after push start                           | 2325 ms                                                             |
| Ingest bitrate (2-rung test ladder)                                | 892 kbps                                                            |
| Ingest → available (RTMP integration, 7 samples)                   | avg −15 ms, max 220 ms                                              |
| Ingest → available during the browser E2E                         | avg 54 ms (Chrome run), 46 ms (Edge run)                            |
| Browser join (create → playing), public stream                     | Chrome 1773 ms, Edge 2815 ms                                        |
| Browser join, private stream (Chrome)                              | 189 ms                                                              |
| Glass-to-glass-ish latency (segment pdt → playhead), public stream | Chrome median 7161 ms, Edge median 7370 ms                          |
| Glass-to-glass-ish latency, private stream (Chrome)                | median 6946 ms                                                      |
| DVR under a 700 kB quota                                           | 4033 ms span held in 525 773 bytes; 8 segments evicted oldest-first |

How to read these numbers:

- **Ingest → available:**
  - **What the metric is:** append time minus (publish anchor + cumulative media duration). It is an estimate, not a true capture timestamp.
  - **Why it can be slightly negative:** small negative values mean FFmpeg's start-up burst delivered media slightly ahead of real time.
  - **Clock dependence:** it is clock-dependent.
- **Glass-to-glass:**
  - **What it measures:** the time from the segment pdt to the playhead.
  - **Composition:** about 7 s is mostly HLS.js's live sync distance (about 3 segments) plus one segment of encoding.
  - **Against the goal:** it is under the 15–30 s goal in ADR-008.
  - **Real-world expectation:** real networks, TURN and multiple hops will add latency.

**No latency or capacity guarantees are made.**

## Test evidence

Run from the repo root with `npx --yes pnpm@12.29.0 exec vitest run packages/live`.

- **`test/live.unit.test.ts` (15 tests, under 1 s):**
  - **Log integrity:**
    - log shape;
    - tampered entry;
    - wrong signer;
    - unscoped vs stream-scoped delegation;
    - wrong stream or creator;
    - revoked key.
  - **Sequence and window rules:**
    - fork, replay;
    - evicted segment, window rollback;
    - stale head;
    - entry after end;
    - unknown rendition.
  - **Private-stream crypto:** slot ids and AAD binding.
  - **Deadlines:** deadline and `planPushes`.
  - **DVR and quota:**
    - DVR oldest-first eviction;
    - quota accounting;
    - oversized segment refused without eviction;
    - concurrent reservations.
  - **Relay:**
    - hash mismatch;
    - forged entry;
    - window following;
    - stale push work dropped at the edge.
  - **Overload policy:**
    - `decideLiveCapacity` degrade-then-refuse and hysteresis;
    - `admitStream`;
    - `ViewerAdmission` leases.
  - **Parsing:** `parseMediaPlaylist`.
  - **Stream key and proxy:**
    - constant-time key match;
    - RTMP sniffer framing errors;
    - proxy rejects bad version and auth timeout without contacting FFmpeg.
- **`test/ingest.test.ts`, real FFmpeg plus an RTMP push:**
  - **RTMP ingest:**
    - **Push:** a wrong key is refused before reaching FFmpeg, then a push with the right key.
    - **Logging:** segments are logged, signed and verified by a relay.
    - **DVR:** eviction under a small quota emits window records.
    - **Latency:** latency is printed.
  - **Reconnect:**
    - **Within the timeout:** stop and restart the push within the timeout, then assert a discontinuity.
    - **Timeout exceeded:** exceed the timeout, then assert a signed `end{reason:"timeout"}`.
    - **Archive:** archive to VOD with the `disconnect` gap disclosed and no unavailable segments.
  - **SRT ingest:** with a passphrase; skipped if ffmpeg lacks libsrt.
- **`test/live.e2e.test.ts`, a real browser:**
  - **Setup:** `LiveSession`, 2 `LiveRelay` Agents, real signaling, real WebRTC agents, and HLS.js in Chrome and Edge via playwright-core.
  - **Public stream:** plays to the signed end in every available browser (about 58 s).
  - **Private stream (about 30 s):**
    - the denied viewer gets an access error and no media loads;
    - the entitled viewer plays;
    - the stored objects are ciphertext.
  - **Skipping:** the test is skipped without a browser unless `TEAMSHARE_REQUIRE_BROWSER=1`. FFmpeg is required when `TEAMSHARE_REQUIRE_FFMPEG=1`.

## Security implications

- **Authority.** Only holders of a `live`-role delegation can publish log entries. Stream scope limits a leaked key to one stream, and revocation is honoured by every verifier.
- **Integrity.** Playlists are synthesised from signed entries, and every byte is hash-checked before it is used. Agents cannot inject, reorder or substitute content; they can only withhold it.
- **Confidentiality.** Private content is AEAD-encrypted before it leaves the Publisher, and Agents store ciphertext. The metadata (log timing, sizes, ladder) is public.
- **Ingest exposure.** The FFmpeg parsers are reached only by authenticated publishers, in a child process with no shell. FFmpeg itself is still a large attack surface; OS-level sandboxing (seccomp, AppContainer, containers) is deployment work and is not done here.
- **SRT passphrase.** The passphrase appears on the FFmpeg command line, so it is visible to other local users via the process list. Use RTMP via the proxy, or run on single-tenant hosts.
- **Port race.** The free-port selection for the loopback FFmpeg listener has a small race. Another local process could bind the port first; the proxy would then forward an *authenticated* publisher to it.

## Limitations

- **Single host only.** Everything was measured on one Windows host on localhost. There was no multi-network run and no TURN path for live. Linux CI has not been run.
- **No soak test.** There was no long-broadcast (hours) soak test, no load test with many viewers and no churn test at scale. The capacity policy is unit-tested only.
- **In-process propagation.** Agent propagation in the tests is in-process (`followUpstream`); there is no Holepunch live replication or live allocation scheduling in the Agent daemon yet.
- **Encoder compatibility.** OBS/librtmp compatibility with the auth proxy is untested; only FFmpeg was used as the client. RTMPS is not supported (TLS termination is left to a reverse proxy).
- **Browsers.** Safari and Firefox were not tested; the E2E covers Chrome and Edge.
- **Clock dependence.** Latency figures depend on the publisher and viewer clocks.
- **Bug fixed during validation.** Under CPU load, a lagging rendition made the watcher log the leading rendition's segment twice. Relays and browsers rejected the second copy as a fork, and the pdt drifted by one segment. This is fixed in `LiveSession.poll`, and the ingest test now asserts that every rendition/index pair is logged exactly once. The end record could also race a queued watcher pass; `finish()` now drains all passes, and `append` refuses entries after `end`.
- **Key rotation.** Key rotation inside a stream (a new `keyEpoch`) is representable in the format but not exercised.
