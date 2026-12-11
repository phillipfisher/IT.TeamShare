# Phase 3 report: VOD, files and private content

Status: **implemented and tested on localhost and GitHub-hosted CI only.** This is not production ready.

## What was built

| Area | Where | Notes |
|---|---|---|
| Deterministic CBOR shared by node and browser | `packages/cbor` | Split out of `protocol`; `protocol/src/cbor.ts` re-exports it. |
| Multi-file packages | `packages/protocol/src/chunking.ts` | `FileEntry` table in the manifest. Each file is chunked contiguously. AEAD associated data binds the global chunk index, so chunks cannot be swapped across files. Path rules (`checkPackagePath`) reject `..`, absolute, drive and UNC paths, backslashes and control characters. |
| FFmpeg encoding with target-size control | `packages/media` (`ladder.ts`, `encode.ts`, `ffmpeg.ts`) | `planLadder` never upscales, scales bitrates to hit a target size, drops renditions that would fall below quality floors, and reports warnings. `encodeHls` produces fMP4 HLS with aligned keyframes. FFmpeg runs without a shell. |
| HLS validation and packaging | `packages/media/src/hls.ts` | Checks every playlist reference resolves inside the package. `packageLargeFile` streams with bounded memory. |
| Browser manifest verification | `packages/browser-core/src/manifest.ts` | Ed25519 (`zip215: false`), root, delegation and revocation chain, shape checks, XChaCha20-Poly1305 decryption. |
| Peer pool and file fetch | `packages/browser-core/src/fetcher.ts` | Adaptive per-peer scoring; bans a peer that serves bad bytes; ordered streaming; resume through `skip`; abort; `httpKeyProvider` for CMS key release. |
| Agent identity binding | `webrtc-gateway/src/agent.ts`, `browser-core/src/index.ts` | The Agent signs `answerFingerprint\|offerFingerprint`. The browser checks it against the pinned Agent key, so a malicious signaling server cannot impersonate an Agent. |
| Embeddable player | `packages/player/src/player.ts`, `player.css` | HLS.js with a custom loader: every playlist, init segment and media segment is fetched from Agents and verified before HLS.js sees it. Accessible controls, keyboard contract, quality selector, and a stable `ts-player__*` CSS contract exposing `data-state`/`data-error`. It refuses to play on browsers without Media Source Extensions rather than fall back to unverified native HLS. |
| Downloader | `packages/player/src/downloader.ts` | Verified, resumable downloads to a File System Access sink, with a Blob fallback, plus an accessible download UI. |

## Evidence (real FFmpeg, real WebRTC, real Chrome and Edge)

The player E2E (`packages/player/test/player.e2e.test.ts`) passes locally on Windows and in CI on `ubuntu-latest` and `windows-latest` (run 48872294400). It encodes a 16 s clip with `ffmpeg-static` and seeds it to real WebRTC Agents. It covers:

1. **Public VOD in Chrome and Edge.** Playback starts, a seek to 9 s plays past 10 s, both renditions are used after a forced quality switch, and the master playlist is the first file fetched.
2. **Private VOD.** The viewer without an entitlement cookie is refused by the CMS key-release **test fixture**; the player shows "You do not have access" and fetches no content. The entitled viewer plays. The Agent only ever holds ciphertext.
3. **Corrupting Agent.** Chunks from it are rejected and the peer is banned. Playback continues from an honest Agent.
4. **Private file download.** The download is interrupted after 3 chunks and resumed. It writes exactly 10 chunks in total, and the SHA-256 computed in the browser matches the source.
5. **Undelegated signer.** A manifest signed by a key without a delegation is refused.

Other suites:

- `packages/media/test/media.test.ts`: 14 tests, including a real 720p encode.
- `packages/protocol/test/package.test.ts`: 5 tests.
- `packages/webrtc-gateway/test/identity.test.ts`: 2 tests.
- The browser never serves content: browser-core has no serving code path (it only initiates requests on channels it opens), and Phase 1 byte accounting shows all media bytes come from Agents.

**Bug found by the E2E and fixed.** HLS.js passes `rangeEnd: 0` for whole-file requests. The loader treated that as an empty byte range; it now follows HLS.js's own XHR-loader rule.

## Not done / limitations

- **CMS key release.** The real CMS has no key-release endpoint (CMS-FINDINGS #7, ADR-005). Tests use a clearly labelled local fixture. The TeamShare-side endpoint is Phase 5 work.
- **Browsers.** Firefox and Safari are untested (not available here). Browsers without MSE/ManagedMediaSource (e.g. older iPhone Safari) get an explicit "unsupported" error.
- **Large files.** Bounded memory is asserted in the Node-side package test (5 MB streamed with sink callbacks). It has not been measured in browsers with multi-GB files. The Blob fallback can exhaust memory on very large files; this is documented in code.
- **Adaptive bitrate.** Automatic adaptive bitrate is HLS.js's own estimator, fed by real timings from the loader. Only forced level switching is asserted.
- **Networking.** All networking is localhost. There is no NAT or public-network testing.

## Security implications

- Every byte rendered or saved is hash-verified against a signed manifest whose signer chains to the creator root.
- Private keys come only from the key service over the page's credentials, and Agents only ever see ciphertext.
- Signaling can no longer impersonate Agents.
- The remaining trust in the page origin (the script and root key it supplies) is inherent to web embedding and is documented in the threat model.
