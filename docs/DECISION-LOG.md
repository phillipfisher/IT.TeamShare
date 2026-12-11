# Decision log

| ID | Date | Decision | Source |
|---|---|---|---|
| D-1 | 2026-12-11 | CMS inspected read-only: `IT.WebServices`, `IT.WebHost`, proxy in `IT.Infrastructure` | User |
| D-2 | 2026-12-11 | `LICENSE` stays placeholder; dependencies must be permissive or GPL-compatible; project license decided later | User |
| D-3 | pending | CMS token revocation/`aud` gap handling | Open |
| D-4 | 2026-12-11 | Server keeps complete encoded publication; source never touched; desktop cleanup only after verified replicas and durable server copy (Option A + C) | User |
| D-5 | 2026-12-11 | Phase 1 infrastructure: local only; ask before anything external | User |
| D-6 | 2026-12-11 | Platforms: Windows now, Linux via Docker/WSL, macOS later | User |
| D-7 | 2026-12-11 | User approved proceeding past Phase 0 ("continue for as long as you can"), with CI and GitHub releases | User |
| D-8 | 2026-12-11 | Native WebRTC: `node-datachannel` (MPL-2.0) chosen after passing Chrome/Edge interop; `werift`/`@roamhq/wrtc` not needed | Engineering (ADR-002 validation) |
| D-9 | 2026-12-11 | `node-turn` used only as a dev/test TURN fixture; production TURN chosen in Phase 7 | Engineering |
| D-10 | 2026-12-11 | Payload index uses `node:sqlite`, not `better-sqlite3` (no native build) | Engineering |
| D-11 | 2026-12-11 | User approved all remaining phases ("you have approval for all phases. make it so"); work proceeds without per-phase stops, with per-phase reports kept | User |
| D-12 | 2026-12-11 | Production TURN is an external coturn using the relay's shared-secret REST credentials; `node-turn` stays dev/test only (it crashes on malformed 3-byte datagrams) | Engineering (Phase 7) |
| D-13 | 2026-12-11 | Container images (agent, relay, publisher-server): non-root; amd64 built and smoke-tested in CI on every push, x64 + ARM64 built on tags; pushed to GHCR (free for public repos) only for `v*` tags | Engineering (Phase 8) |
| D-14 | 2026-12-11 | Replication uses two-step holding release so a stale replica claim can never delete below target | Engineering (Phase 4) |
| D-15 | 2026-12-11 | Interim D-3 handling: Publisher Server enforces `maxTokenAge` plus an optional fail-closed revalidation hook until the CMS offers revocation/`aud`; keys withheld from everyone (including admins) before release | Engineering (Phase 5) |
