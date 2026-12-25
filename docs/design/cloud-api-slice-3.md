# Smart Axus Cloud Registration API (Phase 1 Slice 3)

Status: API built and tested, 2026-12-24. Admin web console (S3-09) built and tested the same day, section 10, and restyled to the UI sample on 2026-12-25 (D-SVPN-017). Signed configuration and tunnel addresses (D-SVPN-018, D-SVPN-019) built and tested on 2026-12-25, section 11. Code: [cloud-api/](../../cloud-api) and [web-dashboard/](../../web-dashboard). How to build and run them: [cloud-api/README.md](../../cloud-api/README.md), [web-dashboard/README.md](../../web-dashboard/README.md).

This document explains what the API does, the rules it enforces, its request and response contract, what was verified, what is deliberately not built yet, and the admin web console built on that contract.

## 1. What it does

1. An operator creates a **tenant** (a customer organization) and its first **administrator**. There is no public sign-up.
2. The administrator signs in to the console API with a password and an authenticator-app code.
3. The administrator creates a short-lived, single-use **enrollment code** and gives it to the person setting up a device.
4. The **device** generates its own two key pairs (D-SVPN-016), keeps the private keys, and sends the code, its two public keys and a signature that proves it holds the identity private key.
5. The device is now **pending**. It can ask for its status, and nothing else.
6. The administrator **approves** or **rejects** it. An approved device can later be **revoked**. None of these can be undone; a revoked device must enroll again.
7. The administrator creates **connections** between approved devices of the same tenant. Nothing may connect by default.
8. An approved device fetches its **configuration**, signed by Cloud: its own tunnel address, and the public keys, tunnel addresses and endpoints of the devices it is connected to (section 11).
9. Every one of these steps is written to an **audit log** that the API itself cannot change.

## 2. The rules, and where each is enforced

| Rule | Enforced by |
|---|---|
| One tenant never sees or changes another tenant's data | Every query filters by the tenant of the signed-in administrator or the authenticated device. The database also refuses rows that mix tenants (each table's references include the tenant). Another tenant's ID answers exactly like an ID that does not exist: `404 not_found`. |
| A new endpoint is closed until someone opens it | Every console handler must declare a permission. A handler without one is refused at run time, and a test fails the build. |
| Enrollment codes cannot be read from the database | Only a SHA-256 hash is stored. The code is returned once, when created. |
| A code works once | Redeeming is one database statement that only succeeds for an unused, unexpired, unrevoked code of an active tenant, in the same transaction as creating the device. If creating the device fails, the code stays unused. |
| Private keys never reach Cloud | The enrollment request has no field for one, and a request with any unknown field is refused. |
| A device cannot skip approval | The device's state can only move pending → approved or rejected, and approved → revoked. A database trigger refuses any other change, even from a faulty API. |
| A revoked or rejected device is refused at once | Its status is read from the database on every request, after its signature is checked. |
| The audit log cannot be edited | The API's database role may only add and read audit records. Triggers refuse changes and deletions even by the schema owner. |
| The API cannot change its own schema or create tenants | Migrations and tenant creation run as separate operator commands with the owner's credentials, which the running API never has. The API refuses to start with a privileged role. |
| Guessing is slowed down | Failed sign-ins and failed enrollments are counted in the database and refused with `429` past a limit. Counting and checking is one statement, so a burst of parallel guesses cannot slip past. |

## 3. Data model

One migration, [V1__baseline.sql](../../cloud-api/src/main/resources/db/migration/V1__baseline.sql), creates everything and lists, at its end, exactly what the API's role may do. Later migrations add to it: [V2__tunnel_addresses.sql](../../cloud-api/src/main/resources/db/migration/V2__tunnel_addresses.sql) (tunnel addresses and endpoints, section 11) and V3 (console roles, D-SVPN-020).

| Table | Holds | The API's role may |
|---|---|---|
| `tenants` | Name, status (active or suspended); since V2 its IPv4 block and IPv6 prefix | Read |
| `admin_users` | Email, password hash, role, two-step sign-in secret (encrypted), sign-in state | Read; update only the sign-in columns. Since D-SVPN-020 also add users who must finish the setup, and update role and enabled ([details](cloud-console-roles.md#5-database-changes)) |
| `enrollment_codes` | Hash of the code, label, expiry, used and revoked times | Read, add; update only the used and revoked columns |
| `devices` | Name, status, identity public key and its ID, WireGuard public key, who decided and when; since V2 its tunnel address and endpoint | Read, add; update only the status, decision, address and endpoint columns |
| `connections` | Two devices of one tenant, active or removed | Read, add; update only the removal columns |
| `device_request_nonces` | IDs of device requests already seen, until they expire | Read, add, delete |
| `rate_limits` | Hashed counter keys and counts | Read, add, update, delete |
| `audit_events` | Who did what to what, when, with what outcome | Read, add |
| Sequence `device_config_version` (V2) | The number of the next signed configuration | Take the next number; never set it |

IDs are random UUIDs: `TENANT_ID`, `DEVICE_ID` and `CONNECTION_ID` from the architecture's identity model. No hardware serial, MAC or IP address is used as an identity.

## 4. Administrator sign-in (D-SVPN-015)

- **Password:** bcrypt hash, 12 characters minimum, 72 bytes maximum (bcrypt ignores anything longer, so longer passwords are refused instead of silently cut).
- **Two-step sign-in:** a standard authenticator-app code (TOTP, RFC 6238: 6 digits, 30 seconds). A code is accepted for the current step and one step either side, and each step only once. The shared secret is stored encrypted (AES-256-GCM) with a key kept in a file outside the database.
- **First sign-in:** the temporary password only opens the setup. The administrator must set a new password, then set up the authenticator app. Until then every other endpoint answers `403 setup_required`.
- **Session:** a cookie named `SMARTVPN_SESSION` that scripts cannot read (`HttpOnly`), sent only over HTTPS (`Secure`) and never from other sites (`SameSite=Strict`). It ends after 30 minutes idle or 12 hours. On every request the API re-reads the account, so disabling a user, changing their role, suspending the tenant or changing the password ends their sessions at once.
- **CSRF:** every changing request must carry the `X-XSRF-TOKEN` header with the value of the `XSRF-TOKEN` cookie.
- **Roles:** `ADMIN` may do everything in its tenant. `VIEWER` may read devices, enrollment-code records and connections, and nothing else: no changes, no audit log.
- **Since 2026-12-25 (D-SVPN-020):** four roles, Owner, Administrator, Auditor and Viewer, and owners manage console users in the console. Existing `ADMIN` accounts became `OWNER`. See [cloud-console-roles.md](cloud-console-roles.md).

## 5. Device identity and requests (D-SVPN-016)

A device has an Ed25519 **identity key** and a **WireGuard key**. Cloud stores the two public keys.

**Enrollment proof.** The device signs, with its identity key, these lines joined by line feeds:

```
smartvpn-device-enroll-v1
<the code, upper case without dashes>
<identityPublicKey as sent>
<wireguardPublicKey as sent>
<deviceName>
<timestamp>
```

The signature binds the code, both keys and the name together, so none of them can be swapped by someone who intercepts the request. The timestamp must be within 10 minutes of the server's clock.

**Later requests.** There is no stored token to steal. For each request the device signs a small token (a JWT, algorithm `EdDSA`, type `svpn-device+jwt`) that says: who I am (`sub` and `kid`: the SHA-256 of the identity public key), who it is for (`aud`: `smartvpn-device-api`), when (`iat`, `exp`, at most 5 minutes apart), a unique ID (`jti`), and the exact method and path it is for (`htm`, `htu`). The API accepts each `jti` once, so a captured token cannot be replayed, and a token for one path does not work for another.

## 6. API contract

All bodies are JSON. Errors look like `{"error": "code", "message": "…"}`; the `error` code is stable, the message is for people. Requests over 16 KiB are refused (`413`), and so are unknown fields (`400`).

### Console API (`/api/v1`, session cookie)

| Method and path | Permission | Purpose |
|---|---|---|
| `GET /auth/csrf` | none | Sets the CSRF cookie. `204` |
| `POST /auth/login` | none | `{email, password, code?}`. Without `code`, a correct password answers `401 mfa_required`; send again with the code. `200` with the account |
| `POST /auth/logout` | signed in | `204` |
| `GET /auth/me` | signed in | `{id, tenantId, email, role, mfaEnabled, mustChangePassword, setupRequired}` |
| `POST /auth/password` | signed in | `{currentPassword, newPassword}`. `204`. Ends every other session of this user |
| `POST /auth/mfa/setup` | signed in | `{secret, otpauthUri}` for the authenticator app, shown once |
| `POST /auth/mfa/confirm` | signed in | `{code}`. Turns two-step sign-in on |
| `POST /enrollment-codes` | manage codes | `{label?}` → `201 {id, code, label, createdAt, expiresAt}`. The only time `code` is returned |
| `GET /enrollment-codes` | read codes | List: `{id, label, status, createdAt, expiresAt, usedAt, revokedAt}` |
| `POST /enrollment-codes/{id}/revoke` | manage codes | `204` |
| `GET /devices`, `GET /devices/{id}` | read devices | `{id, name, status, identityKeyId, wireguardPublicKey, enrolledAt, decidedAt, decidedBy, revokedAt, revokedBy, lastSeenAt, tunnelAddress, endpoint}`. `tunnelAddress` is null until approval; `endpoint` is null unless the device reported one |
| `POST /devices/{id}/approve` · `/reject` · `/revoke` | manage devices | `200` with the device. `409` if the device is not in a state that allows it. Approval gives the tunnel address, or answers `409 tunnel_addresses_exhausted` when the tenant's block is full |
| `POST /connections` | manage connections | `{deviceAId, deviceBId}` → `201`. Both must be approved devices of this tenant |
| `GET /connections` | read connections | List |
| `POST /connections/{id}/remove` | manage connections | Ends the connection |
| `GET /audit-events?limit=&before=` | read audit | Newest first, 1 to 200 per page |

Console users (`/console-users`, added with D-SVPN-020): [cloud-console-roles.md §4](cloud-console-roles.md#4-api-contract).

### Device API (`/api/device/v1`)

| Method and path | Who | Purpose |
|---|---|---|
| `POST /enroll` | Anyone with a valid code | `{code, deviceName, identityPublicKey, wireguardPublicKey, timestamp, proof}` → `201 {deviceId, tenantId, status: "PENDING", identityKeyId, keySet}`. `keySet` is the signed key set that every configuration also carries (D-SVPN-019 point 4, section 11). Keys are standard Base64 of the raw 32 bytes. Every unusable code (unknown, used, expired, revoked) gets the same `403 invalid_enrollment_code`, so the answer reveals nothing |
| `GET /status` | Any enrolled device, signed request | `{deviceId, tenantId, status}` |
| `GET /config` | Approved devices only, signed request | `{keySet, config}`: the key set and the signed configuration, both JWS (section 11). Pending answers `403 device_not_approved`. `503 config_signing_unavailable` when Cloud has no signing key valid now |
| `PUT /endpoint` | Approved devices only, for themselves, signed request | `{endpoint: "IP:port" \| "[IPv6]:port" \| null}` → `200 {endpoint}` in its usual form. `400 invalid_endpoint` for anything else (section 11). Pending answers `403 device_not_approved` |

Signed requests that fail answer `401` with a reason a device can act on: `device_revoked`, `device_rejected`, `tenant_suspended`, `token_expired`, `token_replayed`, or `invalid_token`.

## 7. What was changed from the Smart Shield reference

The sign-in, session, CSRF, TOTP, device-token and test-support code was copied from Smart Shield commit `4e879cc` and adapted (D-SVPN-014). The files and their sources are listed in [smart-shield-reuse.md §9](../smart-shield-reuse.md#9-what-slice-3-copied). These known gaps were fixed as part of the copy:

| Gap in [smart-shield-reuse.md §6](../smart-shield-reuse.md#6-gaps-smart-vpn-must-fix-instead-of-copying) | Here |
|---|---|
| 1: a valid code activated the device at once | Pending until approved; rejection supported |
| 3: the API's role could edit the audit log | Append-only, by grants and by triggers |
| 4: the API held the schema owner's password | Separate `migrate` command; the API refuses a privileged role |
| 6: new read endpoints were open to viewers by default | Closed until a permission is declared |
| 7: log redaction by field name only (server side) | Request types that never print their secrets, and a test that searches all logs for real secret values |
| 14: rate limits in API memory | Counted in the database, atomically |
| 15: sign-up revealed registered emails | No sign-up exists |

Also different: device identity keys are Ed25519 instead of P-256, as D-SVPN-016 says.

## 8. Verification

Run on 2026-12-24 on this Mac (macOS arm64, Java 21.0.13, PostgreSQL 17.12 started by the tests): `./mvnw -B -o test` → **87 tests, 0 failures, 0 errors, 0 skipped**, in 15 test classes.

| What | Tests | Count |
|---|---|---|
| Database rules: grants, state trigger, tenant references, append-only audit, startup check | `DatabaseRulesTest` | 16 |
| Sign-in, first-sign-in setup, sessions, rate limits including a parallel burst | `AuthTest`, `TotpTest` | 16 |
| Permissions and the deny-by-default rule | `PermissionTest` | 4 |
| Enrollment codes | `EnrollmentCodeTest` | 7 |
| Device enrollment, proof, lifecycle, signed requests, replay, revocation | `DeviceEnrollmentTest`, `DeviceLifecycleTest`, `DeviceKeysTest` | 20 |
| Tenant isolation, including a check that every console endpoint is covered | `TenantIsolationTest` | 6 |
| Audit records | `AuditTest` | 3 |
| No secrets in logs | `LogSecretsTest` | 1 |
| Operator commands | `OperatorTest` | 3 |
| Rate limiter | `RateLimiterTest` | 3 |
| The real web server over HTTP: cookie flags, headers, size limit, device flow | `RealServerTest` | 4 |
| The program as a separate process: exit codes, exact output, refusal to run as the schema owner | `EntryPointTest` | 4 |

**Do the tests notice faults?** Thirteen faults were planted one at a time, the tests run, and the code restored: a code printed to the log; a sign-in request printing its password; a device read without the tenant filter; the audit list without the tenant filter; an endpoint without a permission; a code usable twice; a revoked device not refused; replay not checked; the enrollment proof not checked; the pending check removed; the failed-attempt counter made non-atomic; operator commands not quieting library logging; and the startup role check removed. Every one made at least one test fail. One of them (the pending check) needed a second, independent check removed as well before a device got through, which is the intended double barrier.

**One manual run as real processes** (throwaway PostgreSQL, then `migrate`, `create-tenant`, and the API over HTTP): 20 of 20 HTTP checks passed, the API exited with an error when started as the schema owner, the MFA key file was created readable by its owner only, and none of the generated passwords or the key appeared in any log. That run also found three rough edges in the operator commands, now fixed and covered by `EntryPointTest`.

**Not verified:**

- The runnable jar (`./mvnw package`) was not built: one build plugin was not in this Mac's offline library cache, and nothing was downloaded. The program was run from its compiled classes instead.
- Password checking by PostgreSQL for the limited role (the test database trusts local connections).
- Anything behind a real reverse proxy or over real HTTPS.
- Behavior with more than one API instance.
- Load, and long-running behavior.

## 9. Not built yet

These are known and deliberate. None should be decided silently; the ones marked **decision** need the user's approval first.

| Missing | Why it matters | When |
|---|---|---|
| The offline tool that signs key sets with the root key | Cloud reads and checks key sets, and `create-signing-key` makes online keys (section 11). The root-side tool belongs to the Go Engine work ([client-slice-4.md](client-slice-4.md)) and is not built yet, so today only test code and `LocalDevServer` sign key sets. | Before any Cloud that is not for development |
| Endpoints found automatically, NAT traversal, Relay | Phase 1 uses the endpoint a device reports (D-SVPN-018). Devices behind NAT on both sides cannot reach each other yet. | Phase 3 |
| IPv6 tunnel addresses | Each tenant has a prefix; devices get no IPv6 address until dual-stack has been tested (D-SVPN-018). | Later |
| Configuration pushed to devices | Devices ask for it; a change (such as a revocation) reaches a peer at its next request, and a configuration ends at most 72 hours after it was signed (D-SVPN-026). | Later |
| **Row-level security** in PostgreSQL as a second tenant barrier (**decision**) | Today tenant separation rests on every query being right, checked by tests. A database-level barrier would hold even if one query were wrong. | To be proposed |
| Shared sessions for more than one instance | Sessions live in API memory. | Before Cloud runs two instances |
| Recovery for an administrator who loses their authenticator | Today it needs a manual database change by an operator. | Before any external use |
| Key rotation for devices | D-SVPN-016 requires it; only enrollment is built. | Slice 4 or later |
| Forwarded-address handling behind a proxy | Rate limits count by client address. | With the deployment setup |
| Server and Connector enrollment, Local Server approval | Slice 3 covers devices approved by a Cloud tenant administrator only. Who approves in the Local-First model is an open decision. | Phase 2 |

Known trade-off: failed sign-ins are counted per email (5 in 15 minutes), so someone who knows an administrator's email can keep that administrator locked out by guessing. The per-address limit slows this but does not stop it. A better design (for example a delay instead of a lock) belongs with the Phase 5 hardening.

## 10. Admin web console (S3-09)

Built 2026-12-24 in [web-dashboard/](../../web-dashboard), after the contract in section 6 was written down and tested. It uses that contract as it is: no endpoint was added or changed for it.

**What it does.** Sign-in with password and authenticator code; the first-sign-in setup (new password, then the authenticator app by QR code or key); devices with approve, reject and revoke; enrollment codes (create, shown once with a countdown, revoke); connections (allow two approved devices, remove); the audit log, a page at a time; and the user's own account. The pages and what a viewer sees are listed in the console's README.

**Rules it keeps, and where they are tested:**

| Rule | How | Test |
|---|---|---|
| The browser keeps no secret | Session in an `HttpOnly` cookie. Nothing in `sessionStorage`. `localStorage` holds only the theme, and only once the user picks one. A new code and the authenticator key exist only in the panel showing them | `NoSecretsStored.test.tsx`; end-to-end checks 30–32 of 2026-12-25 |
| Every change carries the CSRF token | The client sends `X-XSRF-TOKEN` on every non-GET request and fetches a new token once if refused | `client.test.ts` |
| Nothing is approved, rejected, revoked or removed by one click | Each opens a confirmation. Approval shows the device's identity key ID, and its button stays off until the administrator ticks that they compared it with the ID the device shows | `DevicesPage.test.tsx`, `ConnectionsPage.test.tsx`, `OverviewPage.test.tsx`; end-to-end check 15 of 2026-12-25 |
| Only approved devices are offered for a connection, never the same one twice | The API refuses both anyway (`device_not_approved`, `same_device`) | `ConnectionsPage.test.tsx` |
| Hiding is not the control | A viewer is shown no change; the API refuses one regardless | `*Page.test.tsx` viewer cases; `PermissionTest` in the API |
| Nothing from the API becomes markup | React escapes all text; the QR code is an SVG path. The built page has a Content Security Policy: own scripts, styles, fonts and requests only, no inline script | End-to-end checks 7 and 33 of 2026-12-25 |
| No status claims more than Cloud knows | "Allowed" and "Last contact with Cloud" each say they do not show whether a tunnel is up (T-22) | `ConnectionsPage.test.tsx` |
| A session the API ended sends the user to sign-in, saying so | A `401` from any non-sign-in endpoint signs the console out | `SignIn.test.tsx` |

**Verification, 2026-12-24.**

- `npm run typecheck`: no errors. `npm test`: **42 tests, 7 files, all passed**. `npm run build`: built.
- Five faults were planted one at a time, the tests run, and the code restored: approve without a confirmation; viewers shown the change buttons; a new code kept in `sessionStorage`; the CSRF header not sent; devices that are not approved offered for a connection. Each made at least one test fail.
- End-to-end in headless Chrome 159 against the real API on a fresh database (`LocalDevServer`): run 2, **29 of 29 checks passed** ([report](../../lab/slice3/results/2026-12-24-console-runs.md)). The run created codes, enrolled two devices that made their own keys, approved, connected and revoked them in the console, and checked each step through the device API too: a pending device got no configuration, the connected devices got each other's WireGuard public keys, and the revoked one was refused and left the other's peers.
- The Cloud API's own tests still pass after `LocalDevServer` was added: `./mvnw -B -o test`, 87 tests, 0 failures.

**Restyle, 2026-12-25 (D-SVPN-017).** The console now follows the Cloud screen of the user's UI sample (`smart-vpn-ui 2/`). It was restyled on the same API contract: no endpoint was added or changed, and no rule above was loosened.

- **Frame:** a top menu (Overview, Devices, Codes, Connections, and Audit log for those allowed to read it), a search over the loaded devices, a bell that leads to the devices waiting for approval, an account menu, a light and dark theme, and a side menu on narrow screens.
- **Overview, a new page,** built only from what the API returns: devices by status, approved devices and how many enrolled in the last 14 days, the share of approved devices in contact with Cloud in the last hour, who may connect to whom, a to-do list of waiting devices, and the active enrollment codes. The sample's other Cloud panels (a world map, traffic charts, Local Servers, and a heat map of activity) were left out because the API has no data for them.
- **Lists:** tables with sorting and paging, filters and tabs kept in the address, so a view can be reloaded or shared. A device's details and every form open in a side panel. Actions sit in a menu on each row.
- **Approval** now needs the administrator to tick that they compared the key ID; the button stays off until then.

Verification of the restyle:

- `npm run typecheck`: no errors. `npm test`: **51 tests, 8 files, all passed**. `npm run build`: built; the built page still carries the Content Security Policy, and the fonts are served from the console's own files.
- Nine faults were planted one at a time, the tests run, and the code restored. Each made at least one test fail:
  - approval without the key ID comparison;
  - a viewer offered decisions;
  - a new code kept in `sessionStorage`;
  - a pending device offered for a connection;
  - an already-allowed pair offered again;
  - the contact window widened;
  - a viewer offered approval on the overview;
  - page text stored next to the theme;
  - a page size that hid rows.
- End-to-end in headless Chrome 159 against `LocalDevServer` on a fresh database: run 4, **34 of 34 checks passed** ([report](../../lab/slice3/results/2026-12-25-console-restyle-runs.md)). The run included the dark theme and a phone-sized window, and the browser console held only the two expected `401` lines.

**Not verified:** HTTPS and a reverse proxy in front of both (the deployment rules are in the console's README); browsers other than Chrome; real phones (only Chrome's phone-sized window); screen readers; a real viewer account (no operator command makes one yet).

**Known limits:**

- Lists show at most what the API returns (500 devices, 200 codes, 500 connections). Paging, sorting, filtering and search happen in the browser, over what was loaded. Enough for Phase 1.
- The audit log shows an administrator's ID, not their email, when it is not the signed-in user: the API does not list a tenant's console users yet.
- A lost authenticator still needs an operator (section 9). The account page says so.
- `npm audit` was not run separately. `npm install` reported 0 vulnerabilities when the three restyle packages were added. The other packages are the same versions as Smart Shield's dashboard.

## 11. Signed configuration and tunnel addresses (D-SVPN-018, D-SVPN-019)

Built on 2026-12-25. The decisions are in [decisions.md](../decisions.md#details-of-approved-decisions). This section says what Cloud does and the exact form a device receives. The Go Engine's side, including every check a device makes, is in [client-slice-4.md](client-slice-4.md).

**Why.** Until now a device trusted its configuration only because it came over HTTPS. Now Cloud signs it, and the device checks the signature against a key built into the Go Engine. A broken TLS connection, a compromised proxy or a fake server therefore cannot add peers or send an old configuration (T-03, T-04, T-24). The configuration also carries the addresses a tunnel needs.

### Tunnel addresses

| Rule | Enforced by |
|---|---|
| Each tenant gets a random /16 inside `100.64.0.0/10` when it is created, and a random IPv6 /48 inside `fd00::/8`, which is not used yet | Column defaults and checks in V2 |
| An approved device has exactly one address in its tenant's block. Addresses start after the block's first /24, which is kept for Smart VPN's own services, and the block's last address is never used. Waiting and rejected devices have none | The API gives the address in the same statement as the approval; database checks and a trigger refuse anything else |
| An address never changes. A revoked device keeps it on record | Database trigger |
| No two approved devices of a tenant share an address | Unique index |
| A revoked device's address is given to another device only after 30 days, and only when no never-used address is left | The API (it depends on the API's clock). One address is given at a time per tenant (a database lock) |
| A tenant's block cannot move once any of its devices has an address | Database trigger |
| A full block (65,279 devices) refuses further approvals with `409 tunnel_addresses_exhausted` | The API |

Devices approved before V2 got addresses during the migration, in the order they were approved. Nothing was removed.

### Signing keys

| Piece | Where it lives | Setting |
|---|---|---|
| Root key (Ed25519) | Offline, never on a server. Its public key is built into the Go Engine | `SMARTVPN_SIGNING_ROOT_PUBLIC_KEY`: the public key only (Base64url, 43 characters), so Cloud can check the key set |
| Online key (Ed25519, valid at most 90 days) | A PKCS#8 PEM file on the Cloud server, readable by its owner only (`chmod 600`). Never in the database, the environment or a log | `SMARTVPN_SIGNING_KEY_FILE` |
| Key set | A file holding a JWS that the root signed. It lists the online keys (1 to 16), each with a purpose and validity dates | `SMARTVPN_SIGNING_KEY_SET_FILE` |

A configuration lasts `smartvpn.signing.config-lifetime`: 72 hours by default (D-SVPN-026; 24 hours until 2026-12-25), at most 7 days.

Cloud refuses to start unless all three settings are given, the key set verifies against that root, the key set lists the online key for device configurations, that key is valid now, and the key file is readable by its owner only. Each refusal says what to fix. At startup Cloud logs the key's ID (never the key), and a warning when the key ends within 14 days.

**Making a key.** On the Cloud server, the operator command `create-signing-key --out FILE` writes a new online key, readable by its owner only, and never replaces an existing file. It prints only the public key and its ID. The root must then sign a key set that lists the new public key. That root-side tool is not built yet (section 9). For development, `LocalDevServer` makes a throwaway root, online key and key set in `cloud-api/target/dev-signing/`, and prints the root's public key for building the Go Engine.

### What a device receives

`GET /api/device/v1/config` answers `{"keySet": "<JWS>", "config": "<JWS>"}`. The enrollment answer carries the same `keySet` (D-SVPN-019 point 4), so a device can check and keep the key set before its first configuration.

Both are compact JWS (RFC 7515) with EdDSA over Ed25519 (RFC 8037): three Base64url parts without padding, a 64-byte signature, and a header of exactly `{"alg":"EdDSA","typ":…,"kid":…}`. Anything else in the header is refused, and so is a JSON field given twice. A key's ID (`kid`) is the Base64url SHA-256 of its raw 32-byte public key.

The key set has type `svpn-keyset+jws` and the root's key ID:

```json
{"version": 1, "issuedAt": "2027-01-01T00:00:00Z",
 "keys": [{"kid": "…", "purpose": "device-config", "publicKey": "<Base64url, 32 bytes>",
           "notBefore": "2027-01-01T00:00:00Z", "notAfter": "2027-03-31T00:00:00Z"}]}
```

Exactly these fields. A key with a purpose this version does not know is kept but never used, so a later purpose does not break older readers.

The configuration has type `svpn-config+jws` and the online key's ID:

```json
{"configId": "<UUID>", "version": 1234, "deviceId": "…", "tenantId": "…", "name": "SALES-LAPTOP",
 "roles": ["client"], "issuedAt": "2026-12-25T07:40:00Z", "expiresAt": "2026-12-28T07:40:00Z",
 "address": "100.97.1.0/32",
 "peers": [{"deviceId": "…", "name": "OFFICE-PC", "wireguardPublicKey": "<standard Base64, 44 characters>",
            "allowedIps": ["100.97.1.1/32"], "endpoint": "198.51.100.20:51820"}]}
```

- `version` comes from one database sequence, so it rises with every configuration Cloud signs, for any device. A device refuses a lower number than the last one it used (T-04). `configId` is new every time.
- `issuedAt` and `expiresAt` are RFC 3339 times in whole seconds. `expiresAt` is `issuedAt` plus the lifetime, but never after the signing key's end. If that leaves no time at all, Cloud answers `503 config_signing_unavailable` instead of signing.
- `allowedIps` is only the peer's own address (/32) in Phase 1. Routes to networks behind a device come with the Connector (Phase 3).
- `endpoint` is always present, and `null` when the peer only connects out.

### Endpoints

A device tells Cloud where other devices can reach it with `PUT /api/device/v1/endpoint` and the body `{"endpoint": "IP:port"}`, `{"endpoint": "[IPv6]:port"}` or `{"endpoint": null}`. The answer is `200` with the endpoint in its usual form, for example `[2001:db8::20]:51820` for `[2001:DB8:0:0:0:0:0:20]:51820`.

- Only an approved device, for itself, with a request signed for exactly this method and path.
- Refused with `400 invalid_endpoint`: host names (Cloud never looks one up), a missing or wrong port, leading zeros, and addresses other devices cannot use: unspecified, loopback, multicast, link-local, broadcast, an IPv4 address written as IPv6, and any address inside the tenant's own block.
- Recorded only when it changes, with an audit record each time: `DEVICE_ENDPOINT_SET` (with the endpoint) or `DEVICE_ENDPOINT_CLEARED`.

### Console

The Devices table has a **Tunnel address** column, sorted as addresses, and the filter also finds a device by its address. A device's details show its tunnel address, with a copy button, and **Reachable at**: the endpoint, or that the device only connects out. On the Connections page, an allowed pair where neither device has an endpoint is marked "No way to reach each other", as D-SVPN-018 asks. The audit log names the two endpoint actions, and an approval's record shows the address it gave.

### Verification, 2026-12-25

- `./mvnw -B -o test`: **123 tests, 0 failures, 0 errors, 0 skipped**, in 20 test classes. The total includes the console-roles tests (D-SVPN-020) built at the same time.
- New tests:

  | Tests | Count | What |
  |---|---|---|
  | `SigningTest` | 7 | The narrow JWS form (25 refused forms), the key set (36 refused forms), key encodings, the key file's permissions |
  | `ConfigSignerTest` | 5 | Startup refusals, the lifetime setting, never past the key's end, `503` |
  | `TunnelAddressTest` | 3 | Address order, the 30-day hold and reuse in a full block of 65,279 devices, the database rules |
  | `DeviceConfigTest` | 4 | The exact form a device receives, its signature and version, the endpoint rules and who may set one |
  | `OperatorTest` | 1 more | `create-signing-key` |

- Changed tests: `DeviceLifecycleTest`, `TenantIsolationTest` and `RealServerTest` now check each configuration the way a device does (key set against the root, then the configuration against the key set). `TenantIsolationTest` also checks that one tenant's endpoint never reaches another tenant's devices. `DatabaseRulesTest` checks the new column and sequence rights.
- **Do the tests notice faults?** Fourteen faults were planted one at a time, the tests run, and the code restored. Each made at least one test fail:
  - a used address given before a never-used one;
  - no 30-day hold;
  - peers allowed a /24 instead of a /32;
  - an endpoint inside the tenant's block accepted;
  - an audit record when nothing changed;
  - a configuration that outlives its key;
  - extra JWS header fields accepted;
  - a key set entry whose `kid` does not match its key;
  - a link-local endpoint accepted;
  - the unique-address index removed;
  - any key in the key set accepted as Cloud's own;
  - the same version number every time;
  - a JSON field given twice accepted;
  - the reserved first /24 allowed by the database.
- **The Go Engine against this Cloud**, on macOS with `LocalDevServer` and two fresh databases: two runs, **34 of 34 checks each** ([report](../../lab/slice4/results/2026-12-25-part2-interop-runs.md)). The engine verified the key set against its built-in development root and each configuration against the key set. Each device got a /32 in its tenant's random /16, each peer was allowed exactly the other's address, a reported endpoint reached the peer and clearing it removed it, an endpoint inside the block was refused, an engine built without a root refused the configuration, and a revoked device left its peer's configuration. The Go Engine work wrote and ran the script; both sides were built separately from the form written down above. No tunnel was built in these runs.
- **A real tunnel from this Cloud's configuration**, on the Linux lab machines vm-a and vm-b, with `LocalDevServer` on a fresh database each run: runs 2 and 3, **26 of 26 checks each** ([report](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). The two devices pinged each other's tunnel addresses both ways after a WireGuard handshake, and the engine said connected only after that handshake. vm-a reported an endpoint and vm-b reached it. When the administrator revoked vm-b, its running engine removed the tunnel 56 seconds later (checking every minute), and vm-a's next `connect` dropped it as a peer. Run 1 passed 19 of 24: vm-a's firewall blocked the new UDP port, and the script expected the wrong answer code from one console call. Neither was in Cloud.
- Console: `npm run typecheck`, no errors; `npm test`, **63 tests in 9 files, all passed** (this includes the console-roles tests). Four faults were planted: addresses sorted as text; the "Reachable at" row hidden; the "no way to reach" mark never shown; and that mark shown even when one device has an endpoint. Each made a test fail.

**Not verified:**

- Windows. The tunnel from this Cloud's configuration was tested on Linux only.
- Two devices that are both behind NAT (Phase 3), and IPv6 endpoints on a real network.
- The Go Engine checking the key set at enrollment. Cloud sends it since later on 2026-12-25 (below); whether the engine checks and keeps it then is the Go Engine's part.
- Changing to a new online key on a running Cloud. It needs a restart with the new key file and key set. Rotation and withdrawal by restart, with key sets from the real offline tool, were rehearsed against this Cloud by the Go Engine work ([report](../../lab/slice4/results/2026-12-25-keyset-rotation-runs.md)).
- Windows servers: the key file check uses POSIX permissions, and on a file system without them relies on the folder's access list.
- Two Cloud instances at once. The database lock and the sequence are designed for that, but it was not tested.

**Known limits:**

- Devices ask for their configuration; Cloud does not push it (section 9).
- An endpoint is what the device reports. Cloud does not check that it can be reached, or that its port is open in the device's firewall. In the first Linux run it was not, and the tunnel waited for a handshake that never came.
- Every request for a configuration gets a new ID and a higher version, even when nothing changed, so a version number counts configurations signed, not changes.
- The first device of a tenant gets the address `x.y.1.0`. It is a valid address inside a /16, and the engine accepts it, but some Windows software has treated addresses ending in `.0` as invalid. To be checked on the Windows test machine. If it causes trouble, Cloud can skip addresses ending in `.0` and `.255` for new devices; devices that already have one keep it.
- A device's endpoint is shown to its tenant's administrators and to the devices it is connected to. It is a network address, not a secret, but it can show roughly where a device is. A device reports one only when it is set up to accept incoming connections.

### The key set at enrollment, later on 2026-12-25

D-SVPN-019 point 4 says Cloud sends the key set with each configuration "and at enrollment". The second half was left for a later round and is now built on Cloud's side. The `201` answer of `POST /api/device/v1/enroll` carries `keySet`: the same signed key set, as the same compact JWS string, that `GET /config` sends. Nothing else in that answer changed, and `GET /status` does not carry it, as agreed with the Go Engine work. A device that reads Cloud's answers without refusing unknown fields, as today's engine does, ignores it until it checks it.

- `./mvnw -B -o test`: **134 tests, 0 failures, 0 errors, 0 skipped**. The total includes the Local Server registration tests (Phase 2 slice 2.1) built the same day.
- `DeviceEnrollmentTest` checks that the answer has exactly the five fields, that `keySet` is the key set Cloud signs configurations with, and that it verifies against the root and lists a `device-config` key.
- Planted fault: the answer without its key set. `DeviceEnrollmentTest` failed. The code was restored and compiled again.
