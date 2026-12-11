# CMS integration findings (read-only inspection)

Sources: `IT.WebServices` (CMS services), `IT.WebHost` (hosts), `IT.Infrastructure` (reverse proxy). Nothing in those repos was modified. Partial inspection: items marked **UNVERIFIED** need a deeper look in Phase 5 before coding.

## Verified contract

| Topic | Fact | Source |
|---|---|---|
| JWT algorithm | ECDSA P-256 / ES256 (`SecurityAlgorithms.EcdsaSha256`) | `Authentication/Services/Helpers/TokenHelper.cs:29-32` |
| Keys | Private/public JWK from env `JWT_PRIV_KEY` / `JWT_PUB_KEY` | `Authentication/Shared/JwtExtensions.cs:14-15` |
| Validation | Signature only. `ValidateIssuer=false`, `ValidateAudience=false`, lifetime validated by default | `JwtExtensions.cs:32-38` |
| Issuer/audience | Tokens carry **no `iss` or `aud`** (`CreateJwtSecurityToken(null, null, ...)`) | `TokenHelper.cs:70-78` |
| Token lifetime | 7 days (`AddDays(7)`) | `TokenHelper.cs:68` |
| Cookie | Name `token`, `HttpOnly`, `IsEssential`, 21-day expiry, `Domain` = main domain. **No `Secure`, no `SameSite` set** | `JwtExtensions.cs:16`, `Microsoft/Controllers/HomeController.cs:52-58` |
| Cookie to bearer | Middleware copies cookie `token` to `Authorization: Bearer` if no header present | `Shared/JwtCookieToBearerMiddleware.cs:16-24` |
| Claims | `Id` (guid), `sub` (username), `Display`, `Idents` (`;`-joined), `role` (`ClaimTypes.Role`, repeated), `SubscriptionLevel`, `SubscriptionProvider`, plus extra claims `<name>` and `<name>Exp` | `Shared/ONUser.cs` |
| Roles | `owner`, `admin`, `con_publisher`, `con_writer`, `service`, `ops`, `backup`, others | `Shared/RoleAbilities.cs` |
| Publish permission | `ROLE_CAN_PUBLISH` = owner, admin, con_publisher; `ROLE_CAN_CREATE_CONTENT` adds con_writer | `RoleAbilities.cs`, `Content/CMS/Services/ContentService.cs:36,107` |
| Internal API | gRPC services with `[Authorize(Roles=...)]`; contracts are `.proto` under `Fragments/Protos` | `Fragments/Protos/...` |
| Live flag | Content video record has `IsLive` | `ContentService.cs:278` |
| Reverse proxy | `IT.Infrastructure` runs nginx 1.27 terminating TLS on 443 with a bridge network. Compose currently routes only mainwebsite and tools, so CMS is not in it | `IT.Infrastructure/docker-compose.yml` |

## Gaps and implications for TeamShare

1. **No revocation.** Tokens are stateless for 7 days and cookies last 21 days. Disabling a user or removing a role does not take effect until expiry. Publisher Server must either accept this (documented), or call the CMS to re-check the user, or the CMS adds a short-lived token or denylist. **Needs your decision (D-3).**
2. **No `iss`/`aud`.** Spec says reuse issuer and audience claims, but none exist. A TeamShare server would accept any token signed by the same key, including tokens minted for other CMS services. Proposed: CMS adds an optional `aud` claim (extension), or TeamShare relies on role claims only and documents the risk.
3. **Cookie lacks `SameSite`/`Secure`.** Browsers default to `Lax`, but explicit settings are not guaranteed. Cookie-authenticated mutations on the TeamShare dashboard therefore need CSRF tokens and an Origin check (as the spec already requires). Same-origin proxying under the CMS domain is the recommended deployment.
4. **No CSRF/CORS code found** in the searched services (**UNVERIFIED**, search was limited to the auth and content services).
5. **No OAuth/OIDC or PKCE endpoint.** The CMS issues tokens through its own login and Microsoft auth controllers. A desktop authorization-code + PKCE loopback flow is **not supported today** and needs a CMS extension (proposed in ADR-005).
6. **Service-to-service auth is disabled.** `ServiceService.cs` is fully commented out; role `service` exists, but there is no active token mint. The spec says stop and propose a secure extension if the contract is absent: see ADR-005.
7. **No entitlement/key-release contract for TeamShare.** Content has `SubscriptionLevel` and extra claims, but nothing releases per-publication keys. Needs a new CMS endpoint (ADR-005).
8. **Roles are coarse.** No dedicated `teamshare` role. Proposed mapping: `con_publisher` and above manage publications; `owner`/`admin` manage policy. A new role would be a CMS change and needs approval.
9. **Repo hygiene flags (not changed).** `IT.WebServices/Authentication/dev.priv.jwk` (a private JWK, presumably dev only) and `IT.Infrastructure/certs/invertedtech.org.key` (a TLS private key) are present in the working trees. I did not read them. Please confirm they are untracked or dev-only and never used in production. TeamShare must never reuse them.

## Not yet inspected (deferred to Phase 5 start)
`IT.WebHost` hosting and routing, CMS upload paths, nginx `default.conf` routing and forwarded-header handling, CMS media storage, cookie behaviour behind the proxy.
