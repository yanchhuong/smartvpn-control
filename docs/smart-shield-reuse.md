# Smart Shield Reuse Assessment

Status: Drafted, 2026-12-23. Sections 9 and 10 added 2026-12-24 after the first reuses (Phase 1 Slice 3: the Cloud API, then its console).

**What was reviewed:** `~/Projects/Smart-Shield-Security` at commit `4e879cc`, branch `main`, clean working tree. Read-only: nothing was built, run or changed.

**How:** two code surveys (Go agent; cloud API, dashboard and deployment), then spot checks of the most important claims against the source. Gaps marked ✓ in section 6 were confirmed directly in the code. The others come from the surveys.

## 1. Summary

Smart Shield has solid foundations that fit Smart VPN:

- the Windows service and installer setup;
- a device identity with a locally generated key and proof of possession;
- per-request device tokens with replay checks;
- a strict signed-command verifier;
- session security with MFA;
- Flyway migrations with tenant-integrity constraints and a restricted runtime database role;
- careful enrollment-code handling;
- a dashboard UI kit;
- a locked-down Caddy and Docker Compose deployment with backup scripts.

Everything specific to endpoint security stays behind: scanning, findings, quarantine, the vulnerability feed, the security engine and its relay.

Some things must be **changed, not copied**. The most important:

- Smart Shield has no administrator approval after enrollment.
- Its first command-signing key is trusted on first use.
- Its audit log can be edited by the API's own database role.

The full list is in section 6.

## 2. Smart Shield baseline

| Module | Technology | Build and test | Tests |
|---|---|---|---|
| `agent-go` | Go 1.27.4; `golang.org/x/sys` (Windows service, DPAPI), `coder/websocket`, `modernc.org/sqlite` (no C compiler), `lumberjack`, `go-winio` (named pipe) | `build.ps1 [-Version] [-Arch] [-Release -RootKeyId]` (CGO off, trimpath); `go test ./...`; service tests need `SMARTSHIELD_SERVICE_TESTS=1` in an elevated prompt; MSI via `installer/msi/build-msi.ps1` (WiX 5) | 139 of 314 Go files are tests, plus end-to-end tests and a fake cloud (`internal/cloudtest`) |
| `agent-ui` | Wails desktop app (React, TypeScript, Tailwind) | `build.ps1` | Not surveyed in depth |
| `cloud-api` | Spring Boot 4.2.0, Java 21, nimbus-jose-jwt 10.11, Jackson 3, JPA (`ddl-auto: validate`) plus `JdbcClient`, Flyway (35 migrations, V1–V37) | `./mvnw -B test`, `./mvnw -B package`; `LocalDevServer` runs on port 8085 with embedded PostgreSQL | 104 test files; tests use embedded PostgreSQL 17 |
| `web-dashboard` | React 19.3.1, react-router 8.5.3, Vite 8.4.1, TypeScript 7.0.2, Tailwind 4.3.5 | `npm run dev`, `build`, `typecheck`, `test` (Vitest 5.1.2) | 36 test files |
| `deployment` | Docker Compose: Caddy, cloud-api, `postgres:17-alpine`, security-engine. Only Caddy publishes ports. | Scripts for secrets, backup, encrypted off-site backup, restore | Shell tests in `deployment/tests/` |
| `security-engine` | Python threat analysis | — | Not relevant: never reused |

## 3. Go agent: what to reuse

| Area | Smart Shield location | Verdict | Notes for Smart VPN |
|---|---|---|---|
| Windows service lifecycle | `agent-go/service/` | **Copy and adapt** | Auto-start, LocalSystem, restart after 5 s / 30 s / 60 s, clean stop and shutdown. Small and self-contained. |
| MSI installer | `agent-go/installer/msi/` (WiX 5) | **Copy the pattern** | Replace product names and IDs. Do not pass the enrollment code on the command line (gap 8). |
| Device identity and DPAPI key storage | `internal/identity/`, `internal/security/` | **Copy and adapt** | Random UUID plus P-256 key, never derived from hardware. Checks the key pair at every start. Fits the Smart VPN control-plane identity. |
| Per-request device tokens | `internal/communication/devicetoken.go` | **Copy** | ES256, 2-minute life, unique ID, bound to method and path. No stored bearer secret. |
| HTTPS/WebSocket client, reconnect with backoff | `internal/communication/` (core files only: `client.go`, `websocket.go`, `reconnect.go`) | **Copy the core** | The package also contains threat-specific endpoints; leave those out. |
| Offline event queue with de-duplication | `internal/events/` | **Pattern** | Useful for Local Server sync and audit buffering. |
| Signed-command verifier and key sets | `internal/command/envelope.go`, `keyset/` | **Copy the verifier and key sets; write new command types** | Strict JWS, ES256 only, unique ID, device binding, expiry, nonce never reused, allowlist, parameter schema, approval. The existing command types are threat actions. |
| Local named-pipe API | `localapi/`, `internal/localserver/` | **Pattern only** | Reuse the access list, caller identification, SYSTEM-owner check and size limits. The methods are scans and quarantine. |
| Local SQLite storage | `internal/storage/` | **Pattern only** | Embedded migrations and WAL mode are good. The tables are threat-specific. |
| Logging with redaction | `internal/logging/` | **Copy and strengthen** | Redaction works by key name only (gap 7). |
| Protected data folder | `internal/windows/` | **Copy** | SYSTEM and Administrators only. |

## 4. Cloud API, dashboard and deployment: what to reuse

| Area | Smart Shield location | Verdict | Notes for Smart VPN |
|---|---|---|---|
| Security filter chain, sessions, CSRF | `cloud-api/.../config/SecurityConfig.java`, `SessionGuardFilter.java`, `auth/SessionLogin.java` | **Copy and adapt** | Server-side sessions, HttpOnly/Secure/SameSite=Strict cookie, session ID renewed at login, account re-checked on every request. Make endpoint access deny-by-default (gap 6). |
| Password hashing, TOTP MFA, sign-in lock, rate limits | `config/SecurityConfig.java`, `auth/MfaSecrets.java`, `ratelimit/` | **Copy and adapt** | MFA secrets encrypted with AES-256-GCM. Rate limits are in memory, so they only work with one API instance (gap 14). |
| Role mechanism | `auth/UserRole.java`, `ViewerGuard`, dashboard `src/permissions/can.ts` | **Mechanism only** | Smart VPN defines its own roles. Do not merge Smart Shield's permission model (D-SVPN-010). |
| Tenant integrity in the database | Flyway `V12`, `V13__tenant_integrity.sql`, `config/RuntimeDatabaseRole.java` | **Copy the pattern** | Composite `(id, tenant)` keys, guard triggers, non-superuser runtime role. Add what is missing (gaps 3–5). |
| Tenant isolation tests | `TenantIsolationTest`, `RoleAccessTest` | **Copy the approach** | Tests that fail the build when an endpoint is not checked. |
| Enrollment codes | `enrollment/EnrollmentCodes.java`, `EnrollmentCodeService.java` | **Copy and adapt** | 12 characters without look-alikes (about 59 bits), hash only, 15-minute life, single use by atomic update, revocable, failures audited. Add a pending-approval state (gap 1). |
| Device enrollment, proof of possession, device-token verification | `agent/AgentEnrollmentService.java`, `agent/DeviceTokenVerifier.java` | **Copy and adapt** | The private key is never uploaded. Each token ID is accepted once. Smart VPN also registers the WireGuard public key. |
| Command signing | `command/CommandSigner.java`, `CommandKeyStore.java`, `CommandKeyService.java` | **Pattern** | Key-set rotation signed by an offline root is good. Replace trust-on-first-use with a built-in root (gap 2). Key storage is an open decision. |
| Audit service | `audit_events` table (V1) | **Pattern, made append-only** | Records actor, action, target, outcome and details. Smart VPN's runtime role must not be able to change it (gap 3). |
| Dashboard UI kit, API client, navigation | `web-dashboard/src/components/ui.tsx`, `src/api/client.ts`, `src/navigation/` | **Copy and adapt** | Same stack versions. No i18n in the dashboard today; add it if Khmer is needed. |
| Caddy, Compose, secrets and backup scripts | `deployment/` | **Copy and adapt** | Automatic TLS, security headers, client IPs kept out of logs, `/internal` and `/actuator` blocked, internal network with no Internet route, encrypted off-site backups. For the Local Server, listen on LAN or loopback by default. |

## 5. Do not reuse

- `security-engine/` and every link to it (`event/EngineRelay.java`, `finding/EngineKeyFilter.java`, `/internal/v1/analysis-results`).
- Threat-specific Go packages: `scanner`, `scan`, `localdetect`, `quarantine`, `cleanup`, `vulnfeed`, `cloudfindings`, `policy`, `collector`, `inventory`, `autostart`, `health`, `appdecisions`, and the `internal/agent` wiring that ties them together.
- Threat-specific Cloud domains: findings, scans, quarantine, cleanup, the inventory tied to them, and their database tables.
- Smart Shield's role definitions, command types and product identifiers (module paths, pipe and service names, `smartshield-command+jws`).

## 6. Gaps Smart VPN must fix instead of copying

| # | Smart Shield today | Smart VPN requirement | Where tracked | ✓ |
|---|---|---|---|---|
| 1 | A valid enrollment code activates the device at once. Devices are only ACTIVE or REVOKED (`cloud-api/.../device/DeviceStatus.java`, `agent-go/internal/storage/enrollment.go`). | Pending state until an administrator approves. | S3-04 | ✓ |
| 2 | Agents trust the first command-signing key they see (development builds; `deployment/scripts/create-signing-key.sh`). | Built-in, pinned root key from the first build. No trust-on-first-use. | T-24 | |
| 3 | The API's database role can UPDATE and DELETE every table, audit included (`RuntimeDatabaseRole.java:141`). | Runtime role cannot update or delete audit records. Tamper-evidence in Phase 5. | S3-07, T-25 | ✓ |
| 4 | The API container holds the database owner password for migrations (`deployment/docker-compose.yml:67-68`). | Migrations run as a separate step. The running API never holds the owner password. | Phase 1 Slice 3 | ✓ |
| 5 | No row-level security (Smart Shield's own open decision D-032). | Decide early whether to add PostgreSQL row-level security as a second tenant barrier. | Phase 1 Slice 3 | |
| 6 | Any new `GET /api/v1/**` endpoint is readable by Viewers by default (`SecurityConfig.java:164`). | Deny by default; each endpoint opts in to the roles that may use it. | T-07 | ✓ |
| 7 | Log redaction matches attribute names only (`internal/logging/logging.go:29-31`). A secret under another name or inside an error message is not caught. | Dedicated secret types that never print, plus tests that scan logs for secret values. | T-19 | ✓ |
| 8 | The MSI passes the enrollment code to `agent.exe enroll -code …` on the command line (`installer/msi/SmartShieldSetup.wxs`), where process auditing can record it. | Hand the code over through a protected channel. | S4-02 | ✓ |
| 9 | TLS 1.2 minimum with the OS trust store, no pinning (`internal/communication/client.go:141`). | Decide whether to pin the Smart Axus CA. Signed configuration protects against a TLS failure either way. | T-03 | ✓ |
| 10 | Device keys cannot be rotated; a new key means re-enrollment. | Key rotation is a Smart VPN requirement. | T-02 | |
| 11 | No auto-update code exists. | Signed update metadata and packages, verified before install. | T-18 | |
| 12 | MSI code signing has never been tested with a real certificate. | Code-signed installer before the first external release. | T-18 | |
| 13 | Any interactive user, including Remote Desktop users, can connect to the local pipe. The caller's executable is not verified. | Decide who may connect and disconnect. Only status, connect and disconnect are open to unprivileged users. | T-17 | |
| 14 | Rate limits live in API memory. | Shared limits before Cloud runs more than one instance. | Phase 5 | |
| 15 | Sign-up answers `409 email_taken`, which reveals registered emails. | Generic responses for sign-up and password reset. | Phase 1 Slice 3 | |

Gaps 2, 3, 8 and 13 are also worth raising with the Smart Shield team, since they affect Smart Shield itself.

## 7. Keys: what Smart Shield shows for Smart VPN

- Smart Shield's device identity is a P-256 key used for proof of possession and per-request tokens. That is a good fit for Smart VPN's **control-plane identity**.
- WireGuard uses X25519 keys, which can only agree on keys and cannot sign. So the WireGuard key cannot replace the identity key. This supports keeping the two keys separate (open decision in [decisions.md](decisions.md)).
- Smart Shield stores its key encrypted with DPAPI as SYSTEM. That stops ordinary users from reading it. But any administrator or SYSTEM process can decrypt it, and so can someone with an unencrypted copy of the disk; BitLocker covers the disk case. This is acceptable for the WireGuard key, which must be loaded into the driver anyway. The identity key could go further with a non-exportable TPM key.

## 8. How to reuse code

1. Copy into this repository; never import Smart Shield as a dependency or call its services (D-SVPN-014, approved 2026-12-23).
2. Record where each copied file came from: Smart Shield path and commit.
3. Rename every Smart Shield identifier: module paths, service and pipe names, product strings, token and JWS types.
4. Remove threat-specific code paths and types.
5. Fix the relevant gaps from section 6 as part of the copy, not later.
6. Bring the tests along and make them pass here.
7. Review the result against the threat model before marking the slice done.

## 9. What Slice 3 copied

Source: Smart Shield `cloud-api` at commit `4e879cc`, read only. Each file was copied into `cloud-api/src/…/com/smartaxus/vpn/cloud/`, renamed, stripped of threat-specific parts and changed as noted. Nothing in Smart Shield was changed, and Smart VPN does not depend on it.

| Smart VPN file | From (Smart Shield `cloud-api`) | Main changes |
|---|---|---|
| `config/SecurityConfig` | `config/SecurityConfig` | Three separate rule sets (device, console, everything else closed); no viewer-by-default rule (gap 6); no sign-up |
| `config/SpaCsrfTokenRequestHandler`, `config/JsonErrorWriter` | same names | Product names only |
| `auth/SessionGuardFilter`, `auth/SessionLogin` | same names | Sessions also end when the password changes |
| `auth/Totp`, `auth/Base32`, `auth/MfaSecrets` | same names | Each code step accepted once; key file created owner-only |
| `common/ApiException`, `common/ApiExceptionHandler`, `common/RequestInfo` | same names | Never copies request data or library messages into answers or logs |
| `device/DeviceTokenVerifier`, `device/DeviceTokenAuthenticationFilter` | `agent/DeviceTokenVerifier`, `agent/DeviceTokenAuthenticationFilter` | Ed25519 instead of P-256 (D-SVPN-016); own token type and audience; pending, rejected and revoked states |
| `db/DatabaseStartupCheck`, parts of `db/DatabaseMigrator` | `config/RuntimeDatabaseRole` | The API no longer migrates or holds the owner password (gap 4); column-level rights; audit append-only (gap 3) |
| `enrollment/EnrollmentCodes`, `EnrollmentCodeService` | `enrollment/…` (pattern) | Redeemed in the same transaction as the device; device starts pending (gap 1) |
| Test support: `TestDatabase`, `IntegrationTest`, `MutableClock`, `TestClockConfig`, `ConsoleSession`, `TestDevice`; the endpoint-coverage part of `TenantIsolationTest` | `TestDatabase`, `IntegrationTest`, `MutableClock`, `TestClockConfig`, `DashboardSession`, `TestAgent`, `TenantIsolationTest` | Renamed and cut down to what Smart VPN has |
| `pom.xml`, `mvnw`, `mvnw.cmd`, `.mvn/wrapper/maven-wrapper.properties` | same | Library list reduced (no JPA, no Boot Flyway starter). The wrapper files are the standard Apache Maven Wrapper and contain nothing from Smart Shield |

Gaps from section 6 fixed in this copy: 1, 3, 4, 6, 7 (server side), 14 and 15. Still open: 5 (row-level security). The rest belong to the Windows Client and later slices.

## 10. What the Slice 3 console copied

Source: Smart Shield `web-dashboard` at commit `4e879cc`, read only, on 2026-12-24. Copied into `web-dashboard/src/` and changed as noted. Nothing in Smart Shield was changed, and Smart VPN does not depend on it. Smart Shield's pages, menus, roles, permission rules and product names were not copied.

| Smart VPN file | From (Smart Shield `web-dashboard`) | Main changes |
|---|---|---|
| `components/ui.tsx` | `src/components/ui.tsx` | Smart VPN's status colours; `StatusBadge` takes plain-word labels; the confirm dialog's button is red only for an action that takes access away; an unused filter style removed. **Rewritten on 2026-12-25** for the restyle to the UI sample (D-SVPN-017); little of the copy is left besides the confirm dialog's rule |
| `components/QrCode.tsx` | same | Comment only |
| `api/client.ts` | `src/api/client.ts` (the request core: CSRF, errors, network errors) | Only Smart VPN's endpoints; `GET` and `POST` only; IDs encoded into paths; the wait of a `429` read from `Retry-After`; own event name and wording |
| `auth/AuthContext.tsx` | same | No sign-up or invitations; tells a session the API ended from a sign-out; asks the API again after a password change |
| `lib/useApi.ts` | same | Function sources only |
| `lib/format.ts` | `src/lib/format.ts` (`timeAgo`, `dateTime`, `countdown`, `humanize`, `groupSecret`) | Those five only, plus Smart VPN helpers |
| `components/CodeField.tsx` | `src/components/TwoStep.tsx` (`CodeField`) | Product names. `CopyValue.tsx` and `icons.tsx` were copied too, and removed on 2026-12-25: the restyle uses `CopyButton` in `ui.tsx` and the `lucide-react` icons |
| `components/Layout.tsx` (`AuthShell`, the menu pattern) | `src/components/Layout.tsx` | Rewritten small: one menu, no experiences, bell or banners. **Removed on 2026-12-25:** replaced by `Frame.tsx`, built from the UI sample |
| `vite.config.ts`, `tsconfig.json`, `index.html`; `index.css` until 2026-12-25 | same | No Khmer fonts yet (see section 4); a Content Security Policy in the built page; preview forwards `/api` too. `index.css` now holds the UI sample's colours and the Geist fonts |
| Test support: `test/setup.ts`, `test/fakeApi.ts` (core), `test/confirm.ts`; `api/client.test.ts` (most cases) | same | Smart VPN's response shapes; Smart Shield's fixtures left out |

Gaps from section 6: none is in the dashboard code. Sign-up (gap 15) does not exist in the Smart VPN console, as there is none in its API.
