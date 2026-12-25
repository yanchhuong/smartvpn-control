# Phase 2 Acceptance Criteria

Status: slice 2.1 written on 2026-12-25, when the slice started. Slices 2.2 to 2.5 are written when each one starts. The plan and the decisions are in [design/local-server-phase-2.md](../design/local-server-phase-2.md); the threats named here are in [threat-model.md](../threat-model.md).

An item counts as passed only when the check was actually run and its evidence is recorded: the test that checks it and the run's result, or the commands and output for a manual check.

## Slice 2.1: Foundation and registration

What it delivers: the Local Server API with its own database and local sign-in (D-SVPN-023), its identity key, and registration with Smart Axus Cloud using a server code, approved by a Cloud administrator (D-SVPN-022, D-SVPN-024). The contract is in [section 4.1 of the plan](../design/local-server-phase-2.md#41-slice-21-contract).

### Cloud

| ID | Criterion | How to check |
|---|---|---|
| P2.1-01 | An Owner or Administrator makes a **server code**. Like a device code, it works once, lasts 15 minutes, belongs to one tenant, is shown once and is stored only as a hash (T-01). | Cloud tests: the code's answer and list carry `kind`; only a hash is stored (as S3-01). |
| P2.1-02 | A server code never enrolls a device, and a device code never registers a server. A wrong-kind attempt gets the same answer as a wrong code, leaves the code unused, and is audited. The database refuses a row that points at a code of the wrong kind. | `ServerRegistrationTest.aCodeOfOneKindNeverWorksForTheOtherAndStaysUnused`, `DatabaseRulesTest.aServerCodeRegistersOnlyAServerAndAServerOnlyMovesForward` |
| P2.1-03 | A Local Server registers by sending the code, its Ed25519 public key and a signed proof. The request has no field for a private key, and any unknown field is refused. The new server is PENDING and can do nothing but ask its status. | `ServerRegistrationTest.aServerCodeRegistersAPendingServerThatAnAdministratorApproves`, `aBadRequestIsRefusedAndLeavesTheCodeUnused` |
| P2.1-04 | A wrong proof, a time more than 10 minutes off, and a wrong, used, expired or revoked code are refused, audited, and counted against the address together with device enrollment (10 failures in 10 minutes). A key already used by a server or a device is refused (T-02). | `ServerRegistrationTest.aBadRequestIsRefusedAndLeavesTheCodeUnused`, `oneKeyIsOneIdentity`; the shared counter is `RATE_LIMIT_KIND` |
| P2.1-05 | Only an Owner or Administrator approves, rejects or revokes a Local Server; an Auditor or Viewer can only read. A server moves only PENDING to APPROVED or REJECTED, and APPROVED to REVOKED. Every decision and refusal is audited. | `ServerRegistrationTest.readOnlyRolesSeeServersButDecideNothing`, `aRevokedOrRejectedServerIsRefusedAtOnce`; `PermissionTest` |
| P2.1-06 | Another tenant's Local Server is "not found" in every console call and is never changed. A server learns only about itself. | `TenantIsolationTest`: probes for every `/api/v1/servers` call, the list check, `aServerRegistersOnlyIntoItsCodesTenant` |
| P2.1-07 | Each later request from a Local Server is signed for that one request, with token type `svpn-server+jwt` and audience `smartvpn-server-api`. Device tokens are refused by the server API and server tokens by the device API. Replayed, expired, forged, too-long-lived and wrong-path tokens are refused. A revoked or rejected server, or one whose tenant is suspended, is refused at once. | `ServerRegistrationTest.serverAndDeviceTokensNeverWorkInEachOthersPlace`, `aRevokedOrRejectedServerIsRefusedAtOnce`, `aSuspendedTenantsServerIsRefused` |
| P2.1-08 | Cloud's logs contain no server code, proof or server token. | `LogSecretsTest` (extended) |
| P2.1-09 | Device configurations last 72 hours (D-SVPN-026), and never past their signing key's end. | `DeviceConfigTest` |

### Local Server

| ID | Criterion | How to check |
|---|---|---|
| P2.1-10 | Local administrators sign in with a password and a required authenticator code, also when Cloud cannot be reached. The first Owner is made by a command on the server, which shows a temporary password once. Roles are Owner, Administrator, Auditor and Viewer, with the meanings of D-SVPN-020 (D-SVPN-023). | Local Server tests: sign-in, setup, roles; a test with no Cloud configured |
| P2.1-11 | Every local endpoint declares the permission it needs, and an endpoint that declares none is refused. Registering and resetting need `SERVER_MANAGE`; reading the registration needs `SERVER_READ`. | Local Server `PermissionTest` |
| P2.1-12 | The Local Server makes its own Ed25519 identity key. The private key file has mode 600, inside a folder with mode 700, both owned by the service's user. The server refuses to start with a key file that is a symbolic link, belongs to another user, or is readable by anyone else. The private key never appears in the database, logs or API answers. | Local Server identity-key tests |
| P2.1-13 | It talks to Cloud only over HTTPS. Plain HTTP is accepted only to a loopback address, for development. Redirects are not followed, and every request has a time limit. The Cloud address is set at installation, not in the dashboard. | Local Server Cloud-client tests |
| P2.1-14 | Registration from the dashboard's API registers with Cloud and stores the server and tenant IDs. A second registration is refused while one exists. After a rejection or revocation, a reset makes a new identity key and clears the registration. | Local Server registration tests, against a stand-in for Cloud |
| P2.1-15 | The Local Server checks its status with Cloud every minute while pending or approved, and shows the last check and, if it failed, why. When Cloud cannot be reached, the last known status stays: only Cloud's answer changes it. | Local Server registration tests |
| P2.1-16 | Every registration step, status change, identity creation and sign-in is in the local audit log. The log is append-only, and no secret is in it. The Local Server's logs contain no code, proof, token, password or private key. | Local Server audit and log-secrets tests |
| P2.1-17 | The local API listens on the loopback address unless configured otherwise. It is never reachable from the Internet by default (T-11). The bundle in slice 2.5 binds it to one chosen LAN address. | Local Server configuration test; checked again in slice 2.5 |
| P2.1-18 | End to end: a Local Server registers with a real Cloud API, appears as pending in the console, is approved there, and shows approved. Revoked in the console, it shows revoked. | Manual run against `LocalDevServer`, recorded with commands and output |

### Slice 2.1 results (2026-12-25)

Test runs, all on 2026-12-25:

- `./mvnw -B -o test` in `cloud-api/`, on a copy of the working tree taken at 13:23 UTC that includes the other sessions' changes up to then: **134 tests, 0 failures**, 0 errors, 0 skipped.
- `./mvnw -B -o test` in `vpn server/api/`: **88 tests, 0 failures**, 0 errors, 0 skipped (run last, after every change listed here).
- `web-dashboard/`: `npx tsc --noEmit` clean, `npx vitest run` **76 passed**.
- End to end (P2.1-18): **39 of 39 checks passed**, described below.

| ID | Result | Evidence |
|---|---|---|
| P2.1-01 | Met | Server codes are stored and limited exactly like device codes, by the same code (`EnrollmentCodeTest`, S3-01: one use, 15 minutes, tenant-bound, shown once, hash only). `ServerRegistrationTest` checks the `kind` in the answer and the list, and that a code made without a kind is a device code. One use was also shown end to end |
| P2.1-02 | Met | `ServerRegistrationTest.aCodeOfOneKindNeverWorksForTheOtherAndStaysUnused`, `DatabaseRulesTest.aServerCodeRegistersOnlyAServerAndAServerOnlyMovesForward`. End to end: a device code is refused for a server |
| P2.1-03 | Met | `ServerRegistrationTest.aServerCodeRegistersAPendingServerThatAnAdministratorApproves`, `aBadRequestIsRefusedAndLeavesTheCodeUnused` |
| P2.1-04 | Met | `ServerRegistrationTest.aBadRequestIsRefusedAndLeavesTheCodeUnused`, `oneKeyIsOneIdentity` |
| P2.1-05 | Met | `ServerRegistrationTest.readOnlyRolesSeeServersButDecideNothing`, `aRevokedOrRejectedServerIsRefusedAtOnce`; `PermissionTest`; `DatabaseRulesTest` (the `servers_guard` trigger) |
| P2.1-06 | Met | `TenantIsolationTest`: probes for every `/api/v1/servers` call, the list check, `aServerRegistersOnlyIntoItsCodesTenant` |
| P2.1-07 | Met | `ServerRegistrationTest.serverAndDeviceTokensNeverWorkInEachOthersPlace`, `aRevokedOrRejectedServerIsRefusedAtOnce`, `aSuspendedTenantsServerIsRefused` |
| P2.1-08 | Met | `LogSecretsTest` (server code, proof and server token added). End to end: neither server's output contains the codes, passwords or authenticator secrets |
| P2.1-09 | Met | `DeviceConfigTest` (72 hours, never past the key's end) |
| P2.1-10 | Met | `AuthTest`, `LocalUserTest`, `EntryPointTest.createOwnerPrintsTheTemporaryPasswordOnceAndNothingElse`; `RegistrationTest.anOutageKeepsTheLastKnownStatus`: an existing user signs in again, and a new user completes first sign-in, while Cloud cannot be reached |
| P2.1-11 | Met | `PermissionTest` (the four registration routes); `RegistrationTest.readOnlyRolesSeeTheRegistrationButChangeNothing` |
| P2.1-12 | Met | `IdentityKeyTest` (7 tests: modes 600 and 700, links, other readers, mismatched or broken files, replacement); `EntryPointTest.theApiDoesNotStartWithoutASafeIdentityKeyOrWithPlainHttpToCloud`; `LogSecretsTest` (the private key is in no log); `DatabaseRulesTest.noTableHasAColumnForAPrivateKeyOrATenant`. The registration answer has no field for it. The check that the folder and files belong to the service's user runs in `IdentityKey`, but no test makes a file owned by another user, which needs a second account on the test machine |
| P2.1-13 | Met | `CloudClientTest` (HTTPS or loopback HTTP only, redirects not followed, a slow Cloud given up on, only a safe error word kept); `EntryPointTest` (plain HTTP to a non-loopback Cloud stops start-up). The address comes only from `SMARTVPN_CLOUD_URL`; no endpoint changes it (`PermissionTest` lists every endpoint) |
| P2.1-14 | Met | `RegistrationTest.aServerRegistersWaitsAndIsApproved`, `aRevokedServerIsResetWithANewKeyAndRegistersAgain`, `onlyARejectedOrRevokedRegistrationCanBeReset`, `aLostAnswerIsRecoveredFromCloud` |
| P2.1-15 | Met | `RegistrationTest.anOutageKeepsTheLastKnownStatus`. End to end, the scheduled check every 60 seconds saw the approval by itself, 55 seconds after it |
| P2.1-16 | Met | `AuditTest`, `RegistrationTest` (each step's audit line), `LogSecretsTest` (registration added: right and wrong codes, the proof, signed status requests, an outage, the private key) |
| P2.1-17 | Met for slice 2.1 | `RealServerTest.theServerListensOnTheLoopbackAddressOnly`, `ListenAddressCheckTest`, `EntryPointTest.theApiDoesNotListenOnEveryAddressByMistake`. Binding to one LAN address is checked again with the bundle in slice 2.5 |
| P2.1-18 | Met through the console's API | The run below. The console's Local Servers page was tested with a stand-in API (`ServersPage.test.tsx`), not yet in a browser against the real API |

**End-to-end run (P2.1-18).** Both programs ran on one Mac from copies of the working tree, on their own ports so as not to disturb the other sessions' development servers:

1. Cloud: `SMARTVPN_DEV_ADMIN_EMAIL=… ./mvnw -B -o spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.cloud.LocalDevServer -Dspring-boot.run.jvmArguments=-Dserver.port=8185`, with its database moved to port 54429.
2. Local Server: `SMARTVPN_DEV_OWNER_EMAIL=… SMARTVPN_CLOUD_URL=http://127.0.0.1:8185 ./mvnw -B -o spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.local.LocalDevServer -Dspring-boot.run.jvmArguments=-Dserver.port=8190`, with its database moved to port 54439. It made its identity key at start-up and logged only the key's ID.
3. A Node.js script then called both APIs as a browser would (session cookie, CSRF token), with no stand-ins:
   - Cloud owner's first sign-in (temporary password, new password, authenticator); a server code and a device code made.
   - Local owner's first sign-in the same way. The registration showed `NOT_REGISTERED` with Cloud's address. The device code was refused (`400 invalid_server_code`). The server code registered the server: `201`, `PENDING`, with server and tenant IDs.
   - In the console API, the server was listed as `PENDING`, with the same identity key ID the Local Server shows and the console owner's tenant. The owner approved it.
   - Without anyone pressing "check", the Local Server showed `APPROVED` 55 seconds later. Cloud recorded the server's last contact.
   - The owner revoked it in the console. After a check, the Local Server showed `REVOKED`.
   - A second registration was refused (`409 already_registered`). The reset made a new identity key. The used server code was then refused by Cloud.
   - Local audit: `IDENTITY_CREATED`, `REGISTRATION_REQUESTED` (success and failure), two `REGISTRATION_STATUS_CHANGED`, `REGISTRATION_RESET`. Cloud audit: `SERVER_REGISTRATION_REQUESTED` with the server as actor, `SERVER_APPROVED`, `SERVER_REVOKED`.
   - Neither server's output contained any of the 7 secrets used: both codes, the code without dashes, both new passwords and both authenticator secrets.

Not verified in slice 2.1: the console's Local Servers page in a browser against the real API; a key file owned by another user; anything about the installation bundle (slice 2.5).
