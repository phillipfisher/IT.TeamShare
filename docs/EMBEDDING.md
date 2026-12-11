# Embedding the TeamShare player

> Pre-release API; it may change before 1.0. Nothing here is production ready.

Each release contains `teamshare-player-<version>.zip` with:

- `teamshare-player.js`: an IIFE exposing the global `TeamShare`;
- its source map;
- `teamshare-player.css`;
- `THIRD-PARTY-NOTICES.txt`: hls.js is Apache-2.0 and the noble crypto libraries are MIT.

To build locally, run `pnpm run build:embed`. It writes to `dist-embed/`.

## Minimal page

```html
<link rel="stylesheet" href="teamshare-player.css" />
<div id="player"></div>
<script src="teamshare-player.js"></script>
<script>
  (async () => {
    const { AgentPeer, PeerPool, verifyManifest, httpKeyProvider, fromHex, TeamSharePlayer } =
      TeamShare;
    // Values the creator's site supplies (see "Trust inputs").
    const creatorRoot = fromHex("<creator root public key hex>");
    const delegations = ["<signed delegation hex>"].map(fromHex);
    const manifestBytes = fromHex("<signed manifest hex>");
    const agents = ["<agent public key hex>", "<agent public key hex>"];

    const manifest = verifyManifest(manifestBytes, { root: creatorRoot, delegations });
    const peers = await Promise.all(
      agents.map((agentKey) =>
        AgentPeer.connect({ signalingUrl: "wss://signal.example.org", agentKey }),
      ),
    );
    await TeamSharePlayer.create(document.getElementById("player"), {
      manifest,
      pool: new PeerPool(peers),
      title: "My video",
      // Private publications only: the CMS decides entitlement from the viewer's session cookie.
      keyProvider: httpKeyProvider((id) => `/api/teamshare/keys/${encodeURIComponent(id)}`),
    });
  })();
</script>
```

`AgentPeer.connect` rejects if an Agent can't prove its pinned identity, so connect to Agents individually and skip the ones that fail.

## Trust inputs

- **The creator root public key is the trust anchor.** Serve it from the creator's own origin, never from an Agent or the signaling server.
- **Manifests and delegations can come from anywhere,** including Agents or the Publisher catalog. `verifyManifest` checks the signature chain back to the root, revocations, and the manifest's internal consistency.
- **The browser verifies every chunk** against the manifest's BLAKE2b hashes before the player or the downloader sees it. A peer that serves bad bytes is banned for the session.

## Downloads

```js
const { downloadFile, fileSystemSink, blobSink } = TeamShare;
const handle = await window.showSaveFilePicker({ suggestedName: "report.pdf" }); // Chromium only
const result = await downloadFile({
  manifest,
  pool,
  path: "report.pdf",
  sink: await fileSystemSink(handle),
  onProgress: (p) => localStorage.setItem("resume", JSON.stringify(p.completed)),
});
```

- To resume an interrupted download, pass the saved list back as `resume: [...]` together with `fileSystemSink(handle, true)`.
- `blobSink` works in every browser, but it holds the file in memory or browser-managed storage. Avoid it for very large files.

## CSS contract

- **Root element:** `.ts-player`, with the attributes `data-state` (`loading`, `ready`, `playing`, `paused` or `error`), `data-error` and `data-level`.
- **Parts:** `.ts-player__video`, `__controls`, `__play`, `__seek`, `__time`, `__mute`, `__volume`, `__quality`, `__fullscreen`, `__status` and `__error`.
- **Keyboard:**

  | Key | Action |
  |---|---|
  | Space or K | Play or pause |
  | Left / Right arrow | Seek 5 s back or forward |
  | Up / Down arrow | Volume up or down |
  | M | Mute |
  | F | Full screen |
  | Home / End | Jump to start or end |

## Browser support

- **Tested:** Chrome and Edge, in CI and locally.
- **Untested:** Firefox and Safari.
- **No Media Source Extensions:** the player shows an explicit error instead of falling back to native HLS. Native HLS could not be verified.
