# Phase 7 — community infrastructure and contribution verification

Package: `@teamshare/verification` (`packages/verification`). Pure TypeScript logic with injected
clocks (`Clock`) and randomness (`Rng`, `seededRng` for tests). It contains no network I/O; the
signaling, TURN, Agent and CMS services call these functions. Nothing here has been exercised
against real networks, real TURN servers or a real CMS yet.

Spec references: §3 (shared infrastructure, TURN, reputation), §2 (identity, optional CMS
association), §9 (contributions, analytics, public statistics).

## 1. Signed expiring service announcements (`announcements.ts`)

Envelope: `{ v: 1, type: "service-announcement", body, signer, sig }`, canonical CBOR, Ed25519
over a length-prefixed domain `teamshare/v1/verification/service-announcement`. Verification-layer
domains are distinct from catalog/manifest domains, so signatures cannot be replayed across types.

Body: `kind` (`bootstrap` | `signaling` | `turn`), `serviceId`, `endpoints`, `capabilities`,
`region`, `capacity {maxSessions, bandwidthMbps}`, `issuedAt`, `expiresAt`, `sequence`.
The operator identity is the signer key.

`validateAnnouncement` (stateless) rejects, in order: encodings over 4096 bytes, unknown kind,
unknown body fields, malformed fields (max 8 endpoints of 255 chars, 16 capabilities, bounded
strings/integers), bad signature, `issuedAt` more than 5 min in the future, expired, lifetime over
24 h, and bad endpoints:

| kind      | accepted endpoint form                          |
| --------- | ----------------------------------------------- |
| signaling | `https://` or `wss://` URL without credentials  |
| bootstrap | `host:port` / `[ipv6]:port` (HyperDHT UDP node) |
| turn      | RFC 7065 `turn:` / `turns:` URI                 |

Loopback, RFC 1918, CGNAT, link-local, ULA, multicast, unspecified, documentation ranges, IPv4-mapped
private addresses, `localhost`, `*.local`, `*.lan`, `*.internal` and dot-less names are rejected
unless the development flag `allowPrivateAddresses` is set. DNS names are checked syntactically
only; the connecting component must re-check the resolved address (DNS rebinding).

`InfrastructurePool` is network-wide (not per creator) and adds stateful checks:

- per `(operator, serviceId)` high-water sequence: lower sequence = replay/rollback, same sequence
  with different content = equivocation (rejected), identical = idempotent duplicate. High-water
  marks outlive eviction by one max lifetime so evicted announcements cannot be replayed;
- per-operator and per-source fixed-window rate limits; `source` is the delivering network prefix;
- identity-flood limits: distinct operator keys per endpoint host (default 2), per source (16),
  services per operator (8), total pool size (2000);
- invalid announcements penalise the delivering source in local reputation, never the claimed
  operator (anyone can forge a bad signature in someone else's name);
- `evictExpired()`; `list()` hides expired entries even before eviction.

`select(kind, {policy, region, count, rng})` applies creator restrictions
(`CreatorServicePolicy`: allow-list of operators, block-list of operators/hosts, disabled kinds;
block overrides allow) and then performs reputation-weighted sampling without replacement; a region
match doubles weight but never excludes other regions.

Not implemented here: transporting announcements over HyperDHT (must use supported DHT primitives,
e.g. mutable records or a topic plus direct authenticated request; see Phase 1/2 ADRs) and DNS/TLS
reachability probing.

## 2. Local reputation (`reputation.ts`)

`LocalReputation` keeps decayed success/failure counts (half-life 24 h) and a decayed mean latency
per subject. `reliability = (s+1)/(s+f+2)` (unknown subjects start at 0.5 so newcomers are still
explored); `score = reliability × (0.5 + 0.5 × target/(target+latency))`; `weight()` has a 0.01
floor. `penalize()` adds weighted failures for verified misbehaviour (e.g. corrupted bytes).
Memory is bounded (LRU).

**Reputation is not proof of honesty.** It is local, unsigned, never shared, and only describes
what this node observed. A reliable, fast service can still lie in receipts or be one of many Sybil
identities; content integrity is always enforced separately by hash/signature verification.

## 3. TURN credentials and relay restrictions (`turn.ts`)

Credentials follow the TURN REST API convention used by coturn `use-auth-secret`:
`username = "<unix expiry seconds>:<scope>"`, `credential = base64(HMAC-SHA1(secret, username))`.
HMAC-SHA1 is mandated by that convention. Scope is one signaling session id
(`[A-Za-z0-9._-]{1,128}`); TTL defaults to 600 s, max 3600 s. Verification is constant-time and
rejects malformed, forged, expired, over-long and wrong-scope credentials.

`TurnRelayAuthorizer` is the policy hook a TURN server integration calls:

- `registerSession(scope, {peers, byteBudget, maxAllocations})` — signaling registers the exact
  public IP addresses of the agents for that session; private peers are refused;
- `authorizeAllocation` — valid credential for a registered session, allocation quota;
- `authorizePeer` (CreatePermission/ChannelBind) — destination must be an IP literal registered
  for that session and public: **arbitrary destinations are refused, so the relay is not an open
  proxy**, and internal/metadata addresses (e.g. `169.254.169.254`) are never reachable;
- `chargeBytes` — per-session byte budget; once exhausted every further charge fails.

Relays only carry DTLS-encrypted data channels; they never receive private content keys.

## 4. Storage challenges and probes (`challenges.ts`)

Challenge: `{id(16B), verifier, agent, chunkId, nonce(32B), offset, length, issuedAt, deadline}`.
Proof: `BLAKE2b-256` keyed by the nonce over `chunkId || u64(offset) || u64(length) || bytes[range]`.
Response: agent-signed envelope `{challengeId, challengeDigest, proof, respondedAt}`.

`StorageVerifier` checks that the challenge id is outstanding (consumed on first response, pass or
fail ⇒ no replay), signer = challenged agent, signature, challenge digest, verifier-clock deadline,
and the proof. Outstanding challenges are bounded and expire.

Modes:

1. **Full chunk** — verifier holds the bytes; strongest, costs one chunk read per side.
2. **Range spot-check** (`rangeLength`) — verifier holds the bytes, random offset; cheap. An agent
   retaining a fraction _p_ of a chunk passes ≈ _p_ of challenges, so confidence comes from
   repetition (tested: half-retained chunk passes ≈ 50%).
3. **Precomputed tokens** — a party holding the bytes (Publisher) prepares single-use
   `{nonce, range, expectedProof}` tokens; a lightweight verifier holding only the chunk id issues
   them. The supply is finite, tokens must stay secret until used and never be reused.

Because the nonce is unpredictable, agents cannot precompute answers and a hash-only claim cannot
answer at all. Challenge outcomes double as availability probes (`availability` in the confidence
report).

Limitations: a challenge proves that the responder could access the bytes within the deadline, not
that it stores them on its own disk (it could fetch them from another peer or from the swarm in
time — short deadlines raise the cost but do not prevent outsourcing), nor that it serves them to
viewers. Several identities may be backed by one copy.

## 5. Signed receipts and confidence (`receipts.ts`, `confidence.ts`)

Receipt (signed by the **receiving** viewer/peer): `{receiptId(16B), server, client, sessionId,
counter, bytes, chunkCount, chunkIds(≤64 sample), windowStart, windowEnd}`; optional agent
countersignature over the canonical receipt encoding.

`ReceiptLedger` rejects: malformed, signer ≠ client (agent forging viewer receipts), self-receipts,
bad (counter)signature, missing countersignature when required, windows over 1 h, future windows,
receipts older than 24 h, throughput above a plausibility bound, duplicate receipt ids (kept for the
acceptance window, beyond which age rejection applies) and non-increasing per-pair counters.

`ContributionScorer.confidence(agent, ledger, reputation?)` combines:

- **challenges** from trusted, independent verifiers (self-verification and untrusted verifiers are
  ignored): Beta mean × evidence factor;
- **receipts**: bytes are corroborated only if a receipt names a chunk the agent passed a challenge
  for; uncorroborated bytes weigh 0.1, reciprocal counterparties (agent also signed receipts for
  them) weigh 0.25, each counterparty is capped (default 1 GB), diversity =
  `1 − exp(−effectiveCounterparties/10)`;
- **local reputation** (small weight).

`score = 0.5·challenge + 0.35·receipt + 0.15·reputation`, capped at 0.2 until at least 3 challenges
pass. The report also returns verified storage byte-hours (chunk size × interval between
consecutive passed challenges, gaps > 6 h not credited), availability, claimed vs credible bytes,
and flags (`insufficient-challenges`, `reciprocal-receipts`, `uncorroborated-receipts`,
`suspicious` when claimed > 10× credible, `failing-challenges`). Reward systems should use
`credibleBytes` and the score and cap suspicious agents; there are no financial guarantees, tokens
or transferable currency.

Collusion simulations (tests): a 10-identity ring exchanging 450 GB of fake receipts each gets
score ≤ 0.2 and credible bytes < 3% of the claim; a non-reciprocal Sybil ring around an agent that
really stores one chunk is capped at 1 GB per Sybil and flagged suspicious.

**What receipts do not prove:** colluding clients can sign arbitrary receipts; Sybil identities
are cheap; caps bound, but do not eliminate, fabricated credit. Credibility ultimately rests on
independent verifiers' challenges and diversity heuristics.

## 6. Optional CMS rewards association (`rewards.ts`)

Disabled by default (`DEFAULT_REWARDS_CONFIG.enabled = false`). When enabled, the CMS issues a
single-use nonce (10 min TTL) to the logged-in user; the Agent signs
`{agent, cmsIssuer, cmsUserId, cmsNonce, issuedAt, expiresAt}`; the CMS verifies signer = agent,
issuer, lifetime, nonce bound to the same user, then consumes the nonce. The CMS user signs nothing
and no CMS credentials reach the Agent. Wiring into real CMS endpoints is Phase 5/8 work and depends
on the verified CMS contract.

## 7. Analytics and privacy (`analytics.ts`)

Creator analytics (`CreatorAnalytics`): mode `anonymous` (default) | `authenticated` | `disabled`.
Disabled ⇒ nothing recorded; `disable()` also deletes stored events. Events are copied field by
field from a whitelist (publication, kind, ISO country, bytes, quality, buffering, completion,
time) — no viewer id, IP or user agent is ever retained. Retention default 30 days. Countries with
fewer than `minGeoCell` (5) events are merged into `other`. Direct peers inevitably see viewer IPs;
this must be disclosed to viewers.

Public network statistics are **opt-in** (`DEFAULT_PUBLIC_STATS.optIn = false`):
node-signed expiring reports (`region` = continent, capacity, used, relay bandwidth; ≤ 24 h
lifetime). `aggregatePublicStats` verifies, dedupes by reporter (latest wins), suppresses the whole
result below k = 10 distinct reporters, publishes only regions with ≥ k reporters, merges small
regions into `other` (and merges further regions so a suppressed cell cannot be recovered by
subtracting visible cells from the total), clamps per-node values, rounds counts to buckets of 5
and sums to 2 significant figures, and optionally adds Laplace noise (ε, seeded RNG). No viewer
activity, IPs or publication information is included. Bias: counts reflect only volunteers who
opted in and can be inflated by Sybil reporters; they are estimates, not measurements.

## Threat coverage summary

| Threat                                  | Mitigation                                             | Test                       |
| --------------------------------------- | ------------------------------------------------------ | -------------------------- |
| Forged/tampered announcement            | Ed25519 + domain separation                            | announcements.test.ts      |
| Expired / long-lived / replayed / rolled back | expiry, 24 h cap, per-service high-water, equivocation | announcements.test.ts |
| Private/loopback endpoints (SSRF)       | address classification, https/wss only                 | announcements.test.ts      |
| Identity flooding / announcement spam   | per-host, per-source, per-operator limits, rate limits | announcements.test.ts      |
| Open TURN proxy / internal reachability | session-registered public peers only                   | turn.test.ts               |
| Forged/expired/wrong-scope TURN creds   | HMAC, constant-time compare, expiry, scope             | turn.test.ts               |
| TURN bandwidth abuse                    | allocation + byte quotas                               | turn.test.ts               |
| Hash-only storage claims, replayed proofs | nonce-keyed proofs, single-use ids, deadlines        | challenges.test.ts         |
| Partial storage                         | random range spot-checks (probabilistic)               | challenges.test.ts         |
| Forged/replayed receipts                | client signature, ids, counters, windows               | receipts.test.ts           |
| Colluding receipt rings                 | caps, reciprocity, corroboration, diversity            | receipts.test.ts           |
| Rewards binding theft/replay            | agent signature, single-use user-bound nonce           | privacy-rewards.test.ts    |
| Small-cell leakage                      | k threshold, merging, rounding, noise, opt-in          | privacy-rewards.test.ts    |

## Not proven / open

- Sybil resistance is limited to rate limits, caps and diversity heuristics; there is no identity
  cost.
- Receipts are claims, not proof of honest serving; challenges do not prove independent physical
  copies.
- Numeric weights and thresholds (k = 10, caps, 0.5/0.35/0.15 weights, rate limits) are engineering
  proposals pending the ADR on operating thresholds (spec §10).
- Integration with real HyperDHT announcement transport, a real TURN server (coturn hooks), a real
  CMS and multi-network tests are outstanding.

## Commands

```
npx --yes pnpm@12.29.0 exec vitest run packages/verification
npx --yes pnpm@12.29.0 exec tsc -b packages/verification
npx --yes pnpm@12.29.0 exec eslint packages/verification
```
