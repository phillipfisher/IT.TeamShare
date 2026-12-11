# Phase 0 report

Status: **awaiting your approval. No Phase 1 work has started and nothing has been scaffolded.**

## 1. Repository inventory
- **IT.TeamShare** (this repo): one commit; contains `LICENSE` (GPL-style text, placeholder per your instruction), `.github/copilot-instructions.md`, `docs/TEAMSHARE-SPEC.md`. No code, no CI.
- **Sibling repos in `C:\projects\it`:** `IT.WebServices` (C#/.NET CMS back end; gRPC/proto contracts), `IT.WebHost` (hosts: Admin, App, CMS, Components, Core), `IT.Infrastructure` (nginx + docker compose), `IT.MainWebsite`, `IT.Tools`, `IT.Web.Simple`, `IT.Mechanic`, `it.admin-web` (Next.js, pnpm), plus unrelated repos. Only the first three were relevant.
- **Toolchain present:** Node v24.21.0, Docker, FFmpeg, .NET SDK, git. **Missing:** pnpm (corepack available).

## 2. CMS integration findings
See `CMS-FINDINGS.md`. Headline: the CMS uses ES256 JWTs in an HttpOnly `token` cookie with role claims, which TeamShare can verify. But there is **no revocation, no `iss`/`aud`, no explicit SameSite/Secure, no OAuth/PKCE endpoint, a disabled service-to-service mint, and no key-release contract.** Items 3-7 need CMS-side extensions.

## 3. Proposed ADRs
ADR-001 to ADR-011 in `ADRs.md` (DHT isolation, native transport, chunk storage vs Hypercore, crypto/catalog, CMS integration, announcements, scheduling, live manifests, browser support, server copy, workspace).

## 4. Spec §10 conflicts and decisions requested
| # | Item | Proposed resolution | Needs |
|---|---|---|---|
| 1 | Holepunch isolation, dual-network migration, native WebRTC, TURN | Test in Phase 1 with real connections; stop with alternatives if they fail | Approval to start Phase 1 |
| 2 | CMS JWT/cookie/desktop flow | Findings above; ADR-005 extension proposal | **D-3 and approval to propose CMS changes later** |
| 3 | Server copy vs desktop-first | Decided: complete encoded publication, source untouched | Done |
| 4 | Metrics, defaults, DB, versions, license | Engineering proposals in ADRs; license undecided | Approval of ADRs |
| 5 | Live archive gaps | Disclosed gaps; no separate recording | Nothing |
| 6 | Spec says CMS JWT "issuer and audience", but none exist | Add optional `aud` in CMS, or rely on roles and document | **Decision** |
| 7 | Spec §1 "Bare optional" vs Electron/Node | Node first; Bare deferred | Nothing |

## 5. Blockers and risks
1. CMS has no revocation (7-day tokens); needs your decision (D-3) before Phase 5, not before Phase 1.
2. Native WebRTC binary availability (arm64/macOS) unknown until Phase 1.
3. Local-only infra means NAT/TURN across real networks stays unverified in Phase 1; I'll report localhost results as such.
4. FFmpeg license build choice (LGPL vs GPL encoders) needs a decision before Phase 3.
5. Possible committed private key files in sibling repos (see CMS-FINDINGS #9); please confirm.
6. No Safari/macOS hardware, so Safari is recorded unsupported until tested.

## 6. Dependency verification plan and initial test plan
`DEPENDENCIES.md` (versions/licenses recorded, binaries unverified) and `TRACEABILITY.md` (spec-to-phase-to-test map, test matrix, protocol versioning).

## 7. Commands and results
Read-only inspection (`Get-ChildItem`, `Select-String`, `npm view`) and tool presence checks. No builds, tests, installs or CI exist yet. Nothing was committed.

## 8. Security implications
Threat model in `THREAT-MODEL.md` (T1-T18). Main new finding: CMS token model weakens dashboard security unless mitigated by CSRF/Origin checks and a revocation decision.

## 9. Next plan (Phase 1, on approval)
Create a minimal throwaway spike workspace (`spike/` only, not the full scaffold): (1) HyperDHT isolation and migration with real nodes; (2) authenticated exchange over Holepunch; (3) browser to native agent via local WSS signaling and WebRTC with the three candidate stacks; (4) browser-side hash verification; (5) byte counters proving the Publisher serves no viewer bytes; (6) a runnable demo with measured results. It will need pnpm (corepack) and installing npm packages locally.

## Questions that block Phase 1
None. The decisions D-3, aud handling and FFmpeg licensing can wait until later phases.
