# Phase 5 report: Publishers and CMS

Status: **implemented and tested on localhost and in CI only. Not production ready.** The full
architecture, API, CMS contract, security model and test evidence are in `PUBLISHER.md`.

## Delivered

- `packages/publisher-core`: the publishing pipeline shared by the server and desktop
  Publishers.
  - A persistent, idempotent job queue that resumes interrupted encodes after a crash.
  - FFmpeg encoding, packaging, signing and commit.
  - An authoritative single-writer catalog, kept as a signed hash chain.
  - Server-copy verification.
  - Scheduled and readiness-based publishing.
  - Private key wrapping with withholding until release.
  - Signed replication assignments.
  - Desktop-first seeding.
  - Resumable, hash-verified desktop → server transfer.
  - Cleanup allowed only after enough verified replicas exist and the server copy is verified;
    the source file is never deleted.
  - A signed CMS upload-handoff callback.
  - PKCE desktop login (client side).
- `apps/publisher-server`: the Docker service.
  - Job API, resumable uploads, a public catalog with pre-release metadata, interim key release,
    Agent assignments, verified Agent claims, and admin endpoints.
  - A standalone dashboard authenticated by the CMS JWT cookie, with CSRF protection, policy
    sliders and independent warnings.
  - CLIs: `serve`, `keygen`, `delegate`, `revoke`, and the desktop CLI (`init`, `login`,
    `set-token`, `add`, `run`, `status`, `cleanup`).
- There is no separate user system. The server never routinely serves viewers, and there is no
  automatic backup.

## Tests

`publisher-core` and `publisher-server`: 28 tests, using real HTTP, FFmpeg and the HyperDHT testnet.
They cover:

- JWT forgery, `alg` confusion, expiry, roles, `aud`, maximum token age and revalidation;
- CSRF and Origin checks;
- path traversal;
- interrupted encodes, uploads and desktop transfers, including restarting the server mid-transfer;
- scheduled key withholding, including for admins;
- tombstones;
- the server-copy and cleanup invariants;
- Agent fetches from the desktop seeder, with signed, replay-protected claims.

The cross-package bugs the worker found are recorded in `PUBLISHER.md`:

- The multi-file policy chunk count was fixed in `2c746ed`. Agents previously rejected HLS
  package manifests.
- Missing FFmpeg protocol whitelisting was fixed in the same commit.
- Fixed after the phase: replicas bootstrap from a signed catalog checkpoint (`GET /api/catalog/checkpoint`), so history signed by expired or revoked delegations no longer has to be replayed.
- Still open: `packageHls` holds whole packages in memory.

## CMS changes required, pending approval (ADR-005; CMS repos unchanged)

These are implemented on the TeamShare side only and tested against labelled fixtures:

1. PKCE authorize and token endpoints.
2. A key-release endpoint.
3. Token revocation or session check (D-3).
4. An `aud` claim.
5. A consumer for the handoff callback.
6. A cookie scope that reaches the Publisher Server.
7. Service tokens.

The CMS role claim name (`role`) is assumed and must be verified against a real CMS token.

## Security implications

- **Token revocation:** until D-3 is resolved, a stolen CMS token remains valid for its lifetime
  (up to 7 days). The `maxTokenAge` setting and the revalidation hook only reduce that window.
- **In-memory state:** the CSRF secret and rate limits are per process. Set
  `TEAMSHARE_CSRF_SECRET` to keep tokens valid across restarts.
- **Desktop credential:** it is a 0600 file, not stored in an OS keychain.
- **Logs:** key-release logs contain CMS user ids, so treat them as personal data.

## Not done

- The desktop GUI does not exist yet; the CLI is the interim interface.
- No multi-network, NAT or load testing.
- Single process: no high availability.
- Agent claims are not yet tied to Phase 7 challenges and receipts.
