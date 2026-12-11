# Phase 4 — Replication and placement (`@teamshare/replication`)

Status: **implemented as pure, deterministic logic with simulation tests.** No real networking, no
daemon integration and no persistence are included in this package; those are wired by the Agent
in later Phase 4 work. Nothing here has been tested on a real network.

## Model

| Concept            | Module          | Summary                                                                                                                                                                                         |
| ------------------ | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Signed assignment  | `assignment.ts` | Creator's server delegate states per-publication replication policy. Canonical CBOR, Ed25519, domain `teamshare/v1/assignment`.                                                                 |
| Assignment book    | `assignment.ts` | Per-creator latest verified assignment; rejects replay/rollback, expiry on introduction, wrong creator, unauthorised signer; relays signed bytes so peers can distribute while Publisher is offline. |
| Allocations        | `allocation.ts` | Manual per-creator byte limits for `storage` and independent `live` pools, module limits, pause, weekly UTC schedules, graceful or immediate removal, shrink with grace deadline.               |
| Holdings           | `allocation.ts` | Local chunk inventory; `add` throws `AllocationError("quota")` if a creator's own pool limit would be exceeded (cross-creator borrowing is structurally impossible).                          |
| Replica index      | `health.ts`     | Newest report per peer; freshness, verification age, claim cap, release exclusion; per-chunk stored/verified counts.                                                                            |
| Uptime             | `uptime.ts`     | 24 hourly EWMA buckets per agent (prior 0.5); availability and marginal availability gain of adding a holder.                                                                                   |
| Self report        | `report.ts`     | What this Agent tells peers: holdings, free bytes per pool, accepting flag, publications being released.                                                                                        |
| Scheduler          | `scheduler.ts`  | `planRound(input) → { fetch, drop, creators: CreatorStatus[], nextScanSeconds }`. Pure function; clock and RNG injected.                                                                         |

### Assignment

`Assignment { creator, seq, issuedAt, expires, policies[], tombstones[] }`, with
`PublicationPolicy { publication, kind (vod|file|live), manifestHash, size, chunkSize, minReplicas,
maxExtraReplicas, recentUntil, priority }`. The signer must be authorised by the creator's
`TrustStore` for role `server`, scope `assign`. Decoding rejects non-canonical encodings and
shape errors (bounded counts, `minReplicas ≤ 64`, sorted unique publications, etc.).

Acceptance rules: a new assignment must have `seq` greater than the stored one (lower = `replay`);
equal `seq` with different content is equivocation, resolved deterministically to the lowest
content id (`conflict-replaced` / `conflict-kept`). Expiry gates only _introduction_ of an
assignment; an accepted assignment remains in force after expiry until superseded and is reported
as `policyExpired` so Agents keep preserving content while the Publisher is offline.

### Allocations and membership

- Each creator has `{ storageBytes, liveBytes }`. A creator's chunks can only consume that
  creator's pool; unused allocation of another creator is never used.
- `pause()` and schedules stop acquisition (`isParticipating` false) but do not delete data.
- `removeCreator(c, now, "graceful")` (default): state `reclaiming`, stop fetching, announce
  releases; drop each publication once fresh verified replicas elsewhere meet `minReplicas`, or
  unconditionally at the grace deadline (volunteer's right to their disk).
- `removeCreator(c, now, "immediate")`: membership removed; data purged on the next round.
- `setCreator` with a lower limit than current use sets a `shrinkDeadline`; over-allocation is
  shed safely first and forcibly at the deadline.

### Scheduler (`planRound`)

Per creator, in order:

1. **Releases** — non-members drop (`not-member`); tombstoned publications (assignment or catalog)
   drop (`tombstone`); reclaiming creators drop only after an announced release is confirmed
   (`reclaim-confirmed`) or at the deadline (`reclaim-deadline`).
2. **Health** — per chunk, count _fresh, verified_ holders (unverified claims never count unless
   `trustUnverifiedClaims`), plus self. Publications below `minReplicas` are `underReplicated`;
   below `desired` are `belowDesired`. `desired = min + min(maxExtra, demand extras)`, where
   demand extras are `maxExtra` while `now < recentUntil`, else `floor(demand /
   demandPerExtraReplica)`.
3. **Excess** (two-phase) — if verified others + self exceed `desired` by more than
   `hysteresis`, holders are ranked by a rendezvous hash; the lowest-ranked ones _announce_ a
   release. Only on a later round, once announced (peers then exclude them from counts), does an
   agent drop, and only if the non-releasing verified copies still meet `desired`.
4. **Over-allocation** — when a pool is above its limit, release announced publications with
   ≥ `minReplicas` verified others first; force at `shrinkDeadline`.
5. **Fetch** — missing chunks with count < desired. Tier 0 (preservation) if any chunk is below
   `minReplicas`, else demand. A rendezvous gate (width `min(deficit, maxAcquirersPerRound) +
   rendezvousSlack`) among capable, accepting, fresh peers decides who acquires, so peers with the
   same view do not all fetch the same content. Partial holders always continue (`repair`).
   Ordering: tier, rarity, geography (no existing replica in my region first), marginal predicted
   availability gain, assignment priority, stable key.
6. **Budget** — whole copies if they fit; for tier 0 a partial copy of the rarest under-min chunks
   plus `insufficientCapacity`/`shortBytes` status; demand copies that do not fit are skipped.
   `maxFetchBytesPerRound` defers work without signalling a shortage.
7. **Scan interval** — `minScanSeconds` when busy, under-replicated, short of capacity, releasing
   or when ≥ `staleFractionForFastScan` of reports are stale/rejected; `maxScanSeconds` when healthy
   at desired or not participating; else `baseScanSeconds`; ± `jitter` from the injected RNG.

### Parameters (defaults)

| Parameter                                   | Default          |
| ------------------------------------------- | ---------------- |
| `reportFreshSeconds`                        | 900              |
| `verifyFreshSeconds`                        | 3600             |
| `maxClockSkewSeconds`                       | 60               |
| `trustUnverifiedClaims`                     | false            |
| `hysteresis`                                | 1                |
| `maxFetchBytesPerRound`                     | 1 GiB            |
| `demandPerExtraReplica`                     | 100              |
| `maxAcquirersPerRound` / `rendezvousSlack`  | 1 / 0            |
| `fallbackMinReplicas` (no policy)           | 3                |
| `min/base/maxScanSeconds`                   | 60 / 600 / 3600  |
| `jitter` / `staleFractionForFastScan`       | 0.1 / 0.25       |

## Safety invariants and evidence

| Invariant                                                                                           | Mechanism                                                                                     | Tests                                                                                   |
| --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| No cross-creator borrowing                                                                          | `Holdings.add` enforces per-creator pool limit; scheduler budgets per creator                 | `allocation.test.ts`; simulation "insufficient capacity … no cross-creator borrowing"   |
| Stale reports count as zero                                                                         | `ReplicaIndex` freshness and verification windows                                             | `scheduler.test.ts`; simulation "never deletes below target on stale claims"            |
| Claims capped per agent                                                                             | each agent counts once per chunk; reports claiming more than their allocation are rejected    | `scheduler.test.ts` "counts each agent once and rejects implausible or future claims"   |
| Safe deletion needs fresh verified confirmation of target excluding self (and excluding releasers)  | two-phase announce-then-drop for excess, over-allocation and reclaim                           | `scheduler.test.ts`; every simulation checks ground-truth copies after each safe drop   |
| Tombstoned/withdrawn content released                                                               | assignment and catalog tombstones                                                             | simulation "tombstones"; `scheduler.test.ts`                                            |
| Disk failure triggers re-fetch                                                                      | holdings wiped → missing chunks → preservation tier                                           | simulation "disk failure"                                                               |
| Offline Publisher                                                                                   | expired assignments remain in force; peers relay signed assignments                           | simulation "converges … offline Publisher, expired policy and a lying agent"            |
| Convergence when capacity allows; clear `insufficientCapacity` otherwise                            | preservation tier, rendezvous gate, partial copies                                            | simulation convergence and capacity tests; 12-seed sweep                                |
| Assignment authenticity                                                                             | signature, trust scope, canonical encoding, seq, expiry                                       | `assignment.test.ts`                                                                    |

The simulation harness (`test/harness.ts`) runs synchronous rounds with seeded churn, Publisher
availability, assignment relay, honest and lying agents, muted agents, disk failure and
membership changes, executing each Agent's plan against ground truth and recording violations.
A 12-seed sweep mixes all of these at once. A wider 30-seed sweep during development initially
found a race (an agent dropping excess then going offline left a fresh, verified, false claim);
this led to the two-phase excess release.

## Spec resolutions

- **Expiry**: limits introduction only; accepted assignments persist until superseded
  (`policyExpired` status) so preservation continues while the Publisher is offline.
- **Equivocation** (same `seq`, different content): lowest content id wins deterministically.
- **Priority**: preservation vs demand is expressed by `minReplicas` (preservation) and
  `maxExtraReplicas`/`recentUntil`/observed demand (extras). `priority` is a numeric ordering hint
  within a tier; preservation always outranks demand.
- **Volunteer removal**: graceful by default (confirmed release or grace deadline); `immediate`
  purges at once. Deadline/immediate drops are the volunteer's right and exempt from the target
  invariant; the network repairs afterwards.
- **Unassigned but not tombstoned** publications are kept but never fetched.
- **Revocation** of an already-accepted assignment's signer requires a newer `seq` to supersede it.
- **Peer reports** are assumed to arrive over authenticated transport; `verifiedAt` is set by the
  observer after a storage challenge (challenges themselves are Phase 7 and simulated here).

## Limitations

- Simulation only: synchronous rounds, consistent views per round, instant transfers, no real
  network, no persistence, no daemon integration.
- A verified holder that silently loses data still counts until its verification or report ages
  out (bounded by `verifyFreshSeconds`/`reportFreshSeconds`).
- Peer reports are not individually signed in this package; Sybil resistance and challenge
  protocols are Phase 7.
- Geography uses self-reported regions; uptime prediction is a simple hourly EWMA.
- Measured performance and capacity figures are not claimed.

## Commands

```powershell
npx --yes pnpm@12.29.0 exec vitest run packages/replication
npx --yes pnpm@12.29.0 exec tsc -b packages/replication
npx --yes pnpm@12.29.0 exec eslint packages/replication
```
