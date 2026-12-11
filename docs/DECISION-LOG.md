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
