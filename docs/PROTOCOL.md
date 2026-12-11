# TeamShare protocol reference (v1)

This page is the normative summary of the TeamShare wire formats. The source of truth is
`packages/protocol`, `packages/cbor` and `packages/crypto`. The browser mirror is
`packages/browser-core`, which must stay byte-for-byte compatible. Cross-implementation fixtures
are in `packages/conformance/fixtures/v1.json`.

The component documents describe the surrounding services:

| Topic                                  | Document                                                           |
| -------------------------------------- | ------------------------------------------------------------------ |
| Agent wire messages and control API    | [phase4/AGENT.md](phase4/AGENT.md)                                 |
| Assignments, policies, scheduler       | [phase4/REPLICATION.md](phase4/REPLICATION.md)                     |
| Publisher Server HTTP API, CMS handoff | [phase5/PUBLISHER.md](phase5/PUBLISHER.md)                         |
| Live log (`live-entry`)                | [phase6/LIVE.md](phase6/LIVE.md)                                   |
| Relay HTTP API, TURN, signaling        | [phase7/RELAY.md](phase7/RELAY.md)                                 |
| Announcements, challenges, receipts    | [phase7/VERIFICATION.md](phase7/VERIFICATION.md)                   |
| Browser embedding                      | [EMBEDDING.md](EMBEDDING.md)                                       |
| Deployment, key rotation, backups      | [DEPLOYMENT.md](DEPLOYMENT.md)                                     |

## 1. Primitives

| Primitive      | Algorithm                                                                     |
| -------------- | ----------------------------------------------------------------------------- |
| Identity keys  | Ed25519 (libsodium), 32-byte public keys                                       |
| Hash           | BLAKE2b-256 (`crypto_generichash`, 32 bytes)                                   |
| Signatures     | Ed25519 detached over `len(domain) ‖ domain ‖ message` (domain ≤ 255 bytes)    |
| Private data   | XChaCha20-Poly1305-IETF; stored as `nonce(24) ‖ ciphertext`, random nonce      |
| Encoding       | Deterministic CBOR subset (below)                                              |

### Deterministic CBOR

Values may only be null, booleans, non-negative or negative safe integers, UTF-8 text, byte
strings, arrays, and maps with text keys. The encoder uses shortest-form heads and sorts map keys
canonically (RFC 8949 §4.2). The decoder rejects:

- non-shortest heads, unsorted or duplicate keys, indefinite lengths;
- floats, tags, trailing bytes, and nesting deeper than 32.

Every value therefore has exactly one encoding, which makes object ids stable.

## 2. Signed objects

```
Signed<T> = { v: 1, type, body: T, signer: pubkey, sig }
sig       = Ed25519(domain = "teamshare/v1/<type>",
                    message = CBOR({ v, type, body, signer }))
objectId  = BLAKE2b-256(CBOR({ v, type, body, signer, sig }))
```

`decodeSigned` rejects any `v` other than 1 and any `type` other than the one the caller
expects. Unknown versions are refused, never downgraded. Peers negotiate versions and features
with `negotiate(local, remote, secureMinimum)`. That picks the highest common version and the
feature intersection, and refuses anything below the secure minimum.

| `type`               | Body                    | Signed by                                    |
| -------------------- | ----------------------- | -------------------------------------------- |
| `delegation`         | `Delegation`            | creator root                                 |
| `revocation`         | `Revocation`            | creator root                                 |
| `manifest`           | `Manifest`              | `server` or `desktop` key with `publish`     |
| `catalog-entry`      | `CatalogEntry`          | `server` key with `catalog`                  |
| `catalog-checkpoint` | `CatalogCheckpoint`     | `server` key with `catalog` (current)        |
| `live-entry`         | `LiveEntry`             | `live` key with `live` or `live:<stream>`    |

Other domains in use:

| Domain                                          | Use                                                                       |
| ----------------------------------------------- | ------------------------------------------------------------------------- |
| `teamshare/v1/assignment`                       | Publisher assignments (`@teamshare/replication`)                          |
| `teamshare/v1/agent-claim`                      | Agent replica claims to a seeding desktop (`@teamshare/publisher-core`)   |
| `teamshare/v1/webrtc-answer`                    | Agent-signed WebRTC answers verified by the browser                       |
| `teamshare/signal-register/v1`                  | Agent registration on the signaling server                                |
| `teamshare/v1/verification/<type>`              | Announcements, challenges, receipts (`@teamshare/verification`)           |
| `teamshare/topic/v1` (hashed with creator root) | DHT topic per creator (`@teamshare/native-network`)                       |
| `teamshare/v1/live-slot`                        | Content-independent lookup ids for live log slots                         |

## 3. Trust: roots, delegations, revocations

Each creator has an offline-capable Ed25519 **root** key. Its public key is the creator id. The
root signs:

- `Delegation { creator, delegate, role, scopes, epoch, notBefore, expires }`, where `role` is
  one of `server`, `desktop` or `live` and the scopes include `catalog`, `publish`, `live` and
  `live:<stream>`;
- `Revocation { creator, delegate, at }`.

`TrustStore.authorizes(key, role, scope)` is true for the root key itself. Otherwise it needs an
unrevoked delegation whose role and scope match and whose validity window contains the current
time. A revocation is permanent for that delegate key.

## 4. Publications

```
Manifest { creator, publication, kind: "vod"|"file"|"live", metadata, size, chunkSize,
           chunks: hash[], chunksRoot, encryption: {alg, keyEpoch} | null, createdAt,
           files?: FileEntry[] }
FileEntry { path, contentType, size, firstChunk, chunkCount }
```

- **Chunk sizes.** `chunkSize` is at most 4 MiB; the default is 1 MiB. `chunks[i]` is the
  BLAKE2b-256 of the **stored** bytes (ciphertext for private content), and
  `chunksRoot = H(chunks[0] ‖ … ‖ chunks[n-1])`.
- **Multi-file publications** (HLS packages, bundles). Each file is chunked on its own, so a
  chunk never spans two files. `files` lists them in order. Paths are relative and normalised,
  and must not escape the root. At most 100 000 files.
- **Private chunks.** Each chunk is AEAD-encrypted with associated data
  `CBOR({creator, publication, index, keyEpoch})`. That binds the chunk to its creator,
  publication, slot and key epoch, so a ciphertext cannot be replayed under another slot.
  Publication keys are released only by the Publisher Server, after a CMS entitlement check.
- **Integrity.** Every chunk is hashed and compared with the manifest before use (`verifyChunk`),
  in Agents and in browsers alike.

## 5. Catalog

Each creator has exactly one authoritative catalog writer: the Publisher Server's catalog
key.

```
CatalogEntry { creator, seq, prev, op: "publish"|"tombstone", publication,
               manifestHash | null, at }
```

- `seq` starts at 1 and increases by exactly one. `prev` is the objectId of entry `seq-1`, or 32
  zero bytes for the first entry.
- A replica rejects:
  - `replay`: seq at or below the head;
  - `gap`: seq is not head + 1;
  - `fork`: prev does not match the head;
  - `tombstoned`: publishing an id that was deleted;
  - `duplicate`: publishing an id that is already committed;
  - `missing-manifest` or `manifest-mismatch`;
  - `unauthorized`: the signer is not delegated.
- Publication ids are immutable. A tombstone is permanent.

### Checkpoints

Replaying history is only possible while every past signer is still authorized. Once a server
key has expired or been revoked, its old entries no longer verify. To cover that case, a replica
can bootstrap from a signed snapshot instead:

```
CatalogCheckpoint { creator, seq, head, at,
                    publications: { publication, manifestHash }[], tombstones: string[] }
```

`CatalogReplica.fromCheckpoint(trust, checkpoint, manifests?)` requires:

- type `catalog-checkpoint`, the same creator, and a valid signature;
- a signer that is **currently** authorized for `server`/`catalog`;
- `seq ≥ 0`, a 32-byte `head` (zero when `seq = 0`), unique ids, no id that is both active and
  tombstoned, and at most 100 000 entries.

Manifests can be supplied immediately or later with `addManifest`. A manifest is accepted when:

- its objectId equals the hash the checkpoint endorses;
- its own signature verifies;
- its creator matches;
- its shape is valid.

The manifest signer's delegation may have expired; the checkpoint vouches for it. After the
bootstrap, normal `append` continues from `seq + 1`.

The Publisher Server serves the current checkpoint at `GET /api/catalog/checkpoint` (CBOR) and
the incremental log at `GET /api/catalog?since=N`.

## 6. Live streams

A live stream is an append-only log of individually signed `live-entry` objects. The ops are
`start`, `init`, `segment`, `window`, `policy` and `end`. Each op has an exact field set, so
encodings stay canonical. Lookup ids are `H(CBOR({d: "teamshare/v1/live-slot", creator, stream,
seq}))`; slot 0 is the mutable head. Bytes served for a slot are trusted only after the signature
has been verified. Private live objects use the associated data
`CBOR({creator, stream, kind, rendition, index, keyEpoch})`. Verifier rules, deadlines, DVR and
admission policy are covered in [phase6/LIVE.md](phase6/LIVE.md).

## 7. Transports

- **Agent ↔ Agent / Publisher.** HyperDHT Noise streams authenticate both ends by key. Messages
  are length-prefixed CBOR frames of at most 8 MiB. The first message is `hello`, carrying
  capabilities. The remaining messages are `get`/`data`, `report`, `assignment`, `manifest` and
  `trust`; see [phase4/AGENT.md](phase4/AGENT.md). The implementation is
  `packages/native-network/src/wire.ts`. The Publisher Server and the desktop publisher speak it
  as role `publisher`: they push trust and the signed assignment, answer `want`, serve `get` only
  for chunks of active publications, and treat Agent `report`s as candidates that they verify by
  fetching and hash-checking chunks. Each creator has its own topic,
  `H(CBOR(["teamshare/topic/v1", creatorRoot]))`.
- **Browser ↔ Agent.** Signaling runs over HTTPS/WSS. WebRTC data channels use STUN/TURN, and
  TURN can be switched off. The Agent signs its answer (`teamshare/v1/webrtc-answer`) and the
  browser verifies it. Browsers only download and verify; they never serve content.

## 8. Versioning and conformance

- Breaking changes bump `PROTOCOL_VERSION`. That changes every signing domain, so objects
  signed under one version cannot be verified under another.
- Additive optional fields are allowed only when an older verifier would reject them safely, or
  when they are encoded only when present. One example is the optional signed `chunkCount` on
  replication policies.
- `packages/conformance` provides JSON fixtures and `runConformance(fixtures, implementation)`.
  Alternative implementations should pass it. The fixtures include a signed checkpoint and the
  `duplicate` replay rule. Checkpoint bootstrap semantics are covered by the protocol unit tests.
