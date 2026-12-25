# Phase 1 Acceptance Criteria (initial)

Status: Phase 0 draft, 2026-12-23. Slice 1 is detailed enough to run. Slices 2–4 are initial and must be refined when each slice starts. Time limits marked *(proposed)* are starting targets; record the measured value either way.

An item counts as passed only when the check was actually run and its evidence (commands, output, versions, timings) is saved under `lab/results/` or linked from the roadmap.

## Phase 1 scope note

NAT traversal and relay fallback arrive in Phase 3. Phase 1 tests therefore assume at least one peer has a reachable UDP endpoint (public IP, port forward, or a shared lab network). Record the test topology with the results. Do not present Phase 1 results as connectivity for peers that are both behind NAT.

## Slice 1: WireGuard between two Linux lab machines

**Setup.** Two Linux VMs, `vm-a` and `vm-b`, on an isolated virtual network that is not bridged to any office or production network. WireGuard listens on UDP 51820 on `vm-a`. The lab overlay range is `10.200.0.0/24`: `vm-a` is `10.200.0.1`, `vm-b` is `10.200.0.2`. This range is for the lab only, not the product's addressing plan (still an open decision). Check it doesn't overlap any network the host machine uses.

| ID | Criterion | How to check |
|---|---|---|
| S1-01 | Each VM generates its own key pair. Private keys are mode `600`, owned by root, and never leave their VM. Only public keys are exchanged. | `umask 077; wg genkey \| tee privatekey \| wg pubkey > publickey`, then `ls -l`. Confirm no private key appears in shell history, notes or results. |
| S1-02 | The tunnel comes up and both directions work. | `ping 10.200.0.2` from `vm-a` and `ping 10.200.0.1` from `vm-b`. After traffic, `wg show` reports a latest handshake under 2 minutes old. |
| S1-03 | AllowedIPs are narrow: each peer allows only the other's `/32`. | `wg show wg0 allowed-ips`. `ip route get 8.8.8.8` does not use `wg0`. |
| S1-04 | A peer cannot send traffic from an address it was not assigned. | On `vm-b`, add `10.200.0.99/32` to `wg0` and ping `vm-a` from that source (`ping -I 10.200.0.99 10.200.0.1`). It must fail. Then remove the address. |
| S1-05 | An unknown key cannot connect. | Give `vm-b` a new private key without updating `vm-a`. The handshake must fail and no traffic pass. Restore afterwards. |
| S1-06 | Removing a peer stops its access at once (the WireGuard-level basis of revocation). | On `vm-a`: `wg set wg0 peer <vm-b public key> remove`. Ping from `vm-b` must fail. Re-add and confirm recovery. |
| S1-07 | The tunnel survives a reboot without manual steps. | Enable `wg-quick@wg0`, reboot `vm-a`. Ping works again within 60 seconds *(proposed)*. Record the time. |
| S1-08 | Disconnect and reconnect behave predictably. | `wg-quick down wg0` on one side stops traffic. `wg-quick up wg0` restores it. Record the time to recover. |
| S1-09 | MTU is known and working. | Record the `wg0` MTU (default 1420). `ping -M do -s 1392 10.200.0.2` succeeds (1392 + 28 bytes of headers = 1420). A larger size fails cleanly. |
| S1-10 | The firewall opens only what WireGuard needs. | On `vm-a`, the only new inbound rule is UDP 51820. Record the rules on both VMs. Do not disable any firewall. |
| S1-11 | Results are reproducible. | `lab/README.md` lists VM OS and kernel, WireGuard version, every command, outputs and timings, so someone else can repeat the test. |

## Slice 2: Go proof of concept that manages WireGuard (Linux)

Refined at slice start (2026-12-23). The checks are `lab/slice2/checks.sh`; the design is [design/go-engine-slice-2.md](../design/go-engine-slice-2.md). Choices made while refining:

- S2-01: the "service user" is root until the installer adds a dedicated service account (Slice 4); the engine needs the network admin capability.
- S2-03: stricter than written. `0.0.0.0/0` and `::/0` are refused even with the `full_tunnel` flag, because full tunnel is not supported until DNS and leak protection are designed (Slice 4). Ranges that overlap existing routes on other interfaces are refused too.
- S2-05: the specific states are listed in the design, section 6. "Recent" means under 180 s, WireGuard's limit for a session key.
- Three extra checks: the engine refuses interfaces it did not create (X1), Slice 1's `wg0` keeps working beside it (X2), and its UDP port is open on `vm-a` only (X3).

| ID | Criterion |
|---|---|
| S2-01 | The program generates the key pair locally and stores the private key readable only by its service user. The key never appears in logs, errors or output (an automated test checks log output for the key value). |
| S2-02 | It applies peer configuration and then reads the device's real state back (peers, AllowedIPs, latest handshake). It reports success only when that state matches. A successful API call alone is not success. |
| S2-03 | It rejects invalid configuration before changing anything: malformed keys, `0.0.0.0/0` or `::/0` without an explicit full-tunnel flag, AllowedIPs that overlap between peers. A rejected configuration leaves the current tunnel unchanged. |
| S2-04 | Applying the same configuration twice changes nothing and does not drop the tunnel. |
| S2-05 | Status is "connected" only with a recent handshake and the expected route present. Otherwise it reports a specific reason. |
| S2-06 | Unit tests cover validation. An integration test runs against the Slice 1 lab VMs. |
| S2-07 | The code is one Go Engine with role modules (D-SVPN-011). A role runs only when configuration explicitly assigns it; by default only the Client role runs. No separate per-role installers or programs are created. |

## Slice 3: Smart Axus Cloud registration API

Refined at slice start (2026-12-23) with three approved decisions: reuse by copying (D-SVPN-014), administrator sign-in with password and authenticator code (D-SVPN-015), and a separate device identity key (D-SVPN-016). Results follow the table.

| ID | Criterion |
|---|---|
| S3-01 | A tenant administrator creates an enrollment code that is single-use, short-lived, bound to the tenant, shown once, and stored only as a hash. |
| S3-02 | A device enrolls by submitting the code, its public key(s) and a proof that it holds the matching private key. The request format has no field for a private key, and unknown fields are rejected. |
| S3-03 | Used, expired or revoked codes are rejected, and the attempt is audited. The enrollment endpoint is rate-limited. |
| S3-04 | A newly enrolled device is **pending**. Only after an administrator approves it can it receive credentials or configuration. Rejection is also supported. |
| S3-05 | A revoked device's requests are rejected, and it is removed from every peer configuration Cloud produces. |
| S3-06 | Tenant isolation tests: an administrator of Tenant A who tries to read, approve or revoke a Tenant B device by ID gets "not found", and nothing about Tenant B is revealed. These tests fail the build if a new endpoint lacks them. |
| S3-07 | Audit records exist for code creation, enrollment request, approval, rejection and revocation, with actor, tenant, target, time and outcome, and without secret values. The application's database role cannot update or delete audit records. |
| S3-08 | An automated test confirms logs contain no enrollment codes, tokens or passwords. |
| S3-09 | The minimal React admin interface is built only after this API contract is stable. |

### Slice 3 results (2026-12-24)

`./mvnw -B -o test` in `cloud-api/`: 87 tests, 0 failures, 0 errors, 0 skipped. Details, planted-fault checks and what was not verified: [design/cloud-api-slice-3.md §8](../design/cloud-api-slice-3.md#8-verification). The admin console (S3-09), same day: `npm test` in `web-dashboard/`, 42 tests passed; end-to-end run 29 of 29.

| ID | Result | Evidence (test class in `cloud-api/src/test`) |
|---|---|---|
| S3-01 | Met | `EnrollmentCodeTest`: single use, 15-minute life, tenant-bound, returned once, only a SHA-256 hash stored |
| S3-02 | Met | `DeviceEnrollmentTest`, `DeviceKeysTest`: signed proof checked; unknown fields refused; no private-key field exists |
| S3-03 | Met | `DeviceEnrollmentTest`, `EnrollmentCodeTest`, `RateLimiterTest`: used, expired, revoked and unknown codes refused with one generic answer and audited; 10 failures per address in 10 minutes, then refused |
| S3-04 | Met | `DeviceLifecycleTest`, `DatabaseRulesTest`: pending devices get status only; approval and rejection work; the database refuses any other state change |
| S3-05 | Met for what Cloud produces today | `DeviceLifecycleTest`: a revoked device's requests are refused, its connections end, and it disappears from other devices' peer lists. Removing it from a running tunnel is the Go Engine's part (Slice 4) |
| S3-06 | Met | `TenantIsolationTest`: every console endpoint is probed with another tenant's IDs and answers `404` like a missing ID; the test fails if an endpoint has no probe |
| S3-07 | Met | `AuditTest`, `DatabaseRulesTest`: records for each action with actor, tenant, target, time and outcome; the API's role cannot update or delete them, and triggers stop the owner too |
| S3-08 | Met | `LogSecretsTest`: after a full run of sign-in, code creation, enrollment and signed requests, no code, password, token, proof or MFA secret appears in the logs at their most detailed level |
| S3-09 | Met | Built after the contract was written down and tested, on that contract unchanged: [web-dashboard/](../../web-dashboard). `npm test`: 42 passed. End-to-end in Chrome against the real API: 29 of 29 ([report](../../lab/slice3/results/2026-12-24-console-runs.md)). After the restyle to the UI sample (2026-12-25, D-SVPN-017): `npm test` 51 passed; end-to-end 34 of 34 ([report](../../lab/slice3/results/2026-12-25-console-restyle-runs.md)). Details: [design/cloud-api-slice-3.md §10](../design/cloud-api-slice-3.md#10-admin-web-console-s3-09) |

Not covered by these criteria: Cloud-signed configuration and tunnel addresses. They were decided on 2026-12-25 (D-SVPN-018, D-SVPN-019), and Cloud's side was built and tested the same day: `./mvnw -B -o test`, 123 tests, 0 failures, and 14 planted faults were each caught. The console shows each device's tunnel address and endpoint (`npm test`, 63 passed). Details and what was not verified: [design/cloud-api-slice-3.md §11](../design/cloud-api-slice-3.md#11-signed-configuration-and-tunnel-addresses-d-svpn-018-d-svpn-019). The device's side belongs to Slice 4.

### Slice 3 follow-up: console roles and console users (D-SVPN-020, 2026-12-25)

Added after Slice 3 at the user's request. Design, contract and limits: [design/cloud-console-roles.md](../design/cloud-console-roles.md).

| ID | Criterion |
|---|---|
| S3-R1 | Four roles, Owner, Administrator, Auditor and Viewer, each allowed exactly what the matrix in the design says, enforced by the API on every request. |
| S3-R2 | Only an Owner adds console users, changes their role, disables and enables them, and resets their sign-in, and only within their own tenant. Another tenant's user answers like one that does not exist. |
| S3-R3 | A new or reset user gets a temporary password shown once; it opens only the first-sign-in setup. The API's database role cannot add a user who skips it, and the password appears in no log and no browser storage. |
| S3-R4 | A tenant always keeps an enabled owner, also when two owners act at the same moment, and nobody changes their own account through these endpoints. |
| S3-R5 | A role change, disabling or a reset ends that user's sessions at their next request. Every change and refusal is audited. |
| S3-R6 | Existing administrators become owners on upgrade, with no data removed. |

Results (2026-12-25): `./mvnw -B -o test` in `cloud-api/`, 115 tests, 0 failures; `npm test` in `web-dashboard/`, 60 passed; 8 of 8 API and 6 of 6 console planted faults caught ([details](../design/cloud-console-roles.md#8a-results-2026-12-25)). End-to-end in Chrome against the real API: 52 of 52, including signing in as an auditor and a viewer ([report](../../lab/slice3/results/2026-12-25-console-users-runs.md)).

| ID | Result | Evidence |
|---|---|---|
| S3-R1 | Met | `PermissionTest` (full role-by-permission matrix), `ConsoleUserTest.eachRoleCanDoExactlyWhatItShould` (every role on every console-user endpoint), `UsersPage.test.tsx` |
| S3-R2 | Met | `ConsoleUserTest`, `TenantIsolationTest` (each new endpoint probed with another tenant's IDs), `DatabaseRulesTest` (the API's role cannot create tenants or move or delete users) |
| S3-R3 | Met | `ConsoleUserTest`, `DatabaseRulesTest.apiRoleCanOnlyAddConsoleUsersWhoMustFinishSetup`, `LogSecretsTest`, `NoSecretsStored.test.tsx` |
| S3-R4 | Met | `DatabaseRulesTest` (only owner cannot be removed, even by the schema owner; two concurrent demotions), `ConsoleUserTest` (`own_account`, `last_owner`, owners demoting each other at once) |
| S3-R5 | Met | `ConsoleUserTest` (role change, disable and reset end sessions; audit records for each, including refusals), `OperatorTest` (operator reset audited as the operator) |
| S3-R6 | Met | `DatabaseRulesTest.upgradingMakesEveryExistingAdministratorAnOwner` (a V1 database with two ADMIN and one VIEWER becomes two OWNER and one VIEWER) |

## Slice 4: Unified Windows Client installer and Go Engine service

Initial criteria. Refine at slice start, after the device key design decision.

| ID | Criterion |
|---|---|
| S4-01 | The unified installer installs the Go Engine as a Windows service that starts at boot and restarts after a failure. |
| S4-02 | Enrolls with a code, shows "waiting for approval", and becomes usable only after approval. The enrollment code is never placed on a process command line or in a log. |
| S4-03 | Private keys are protected at rest by the OS (for example DPAPI) in a folder only SYSTEM and Administrators can read. They are never sent to Cloud and never logged. |
| S4-04 | A signed-in user can connect, disconnect and see status. An unprivileged user cannot change routes, keys or policy through the service. |
| S4-05 | Status shows Connected only after a recent handshake and verified routes. Otherwise it gives a specific state: Cloud unreachable, not approved, revoked, peer unreachable or tunnel down. |
| S4-06 | Reconnects by itself after a reboot, sleep or network change (for example switching Wi-Fi), within 60 seconds *(proposed)*. |
| S4-07 | Diagnostic logs help support staff and contain no secrets. |
| S4-08 | Installer lifecycle works: install; upgrade (keeps the device's identity and approval); repair; uninstall (removes the service, tunnel and routes, and leaves no routes behind). |
| S4-09 | Tested on Windows 10 and Windows 11 (x64). Exact builds are recorded. |
| S4-10 | In a normal Client installation the Connector and Relay roles are off: no IP forwarding, no relay listener, and any attempt to switch them on without authorized configuration is refused and logged. |

### Slice 4 part 1 progress (2026-12-24)

Part 1 is the engine's enrollment with Smart Axus Cloud, built as portable code and tested on macOS: [design/client-slice-4.md](../design/client-slice-4.md). No criterion above is met yet: each is about the Windows Client, which has not been built or tested. What part 1 already shows:

| ID | Status | Evidence so far |
|---|---|---|
| S4-02 | Partly shown, not on Windows | The engine enrolls with a code read from standard input, reports waiting-for-approval, and gets a configuration only after approval. The code was on no command line and in no engine output or Cloud log: [lab run 2](../../lab/slice4/results/2026-12-24-enroll-runs.md), checks 2, 5, 6, 10, 23–25. "Usable" (a tunnel from Cloud's configuration) waits for the addressing and signing decisions |
| S4-03 | Not started | Private keys never sent to Cloud and never in output: checks 7, 24, 25 and unit tests. The OS protection at rest on Windows is the open key-storage decision |
| S4-05 | Partly shown | Specific Cloud states: approved, waiting-for-approval, rejected, revoked, tenant-suspended, not-recognized, clock-wrong, cloud-unreachable ([design §5](../design/client-slice-4.md#5-states-and-exit-codes)); checks 5, 14, 15, 21. Tunnel states were shown in Slice 2 (S2-05) |
| S4-07 | Partly shown | No secret in the engine's output, checked for every command in the lab run (check 24) and by the unit tests. There are no diagnostic logs yet |
| S4-10 | Partly shown | A Cloud configuration that asks for `connector` or `relay` is refused whole, by the same check as a local file (unit tests, and a planted fault was caught) |

### Slice 4 part 2 progress (2026-12-25)

Part 2 is the engine's side of D-SVPN-018 and D-SVPN-019:
- it checks Cloud's signed configuration against a root key built into the engine;
- `connect`, `disconnect` and `run` build, update and remove the tunnel from that configuration;
- `cloud-endpoint` reports this device's endpoint.

Design and verification: [design/client-slice-4.md §10](../design/client-slice-4.md#10-part-2-the-signed-configuration-and-the-tunnel-engine-side). Lab runs against the real Cloud API: on macOS ([report](../../lab/slice4/results/2026-12-25-part2-interop-runs.md)), and with a real tunnel between the two Linux lab VMs ([report](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). Still no criterion is met: each is about the Windows Client. What part 2 adds:

| ID | Status | Evidence so far |
|---|---|---|
| S4-02 | Partly shown, not on Windows | "Usable" now has an engine side. An approved device gets a signed configuration with its tunnel address and its peers, and the engine checks it (lab checks 12, 13, 15, 17). `connect` builds the tunnel from it: on Linux, traffic passed between two approved devices through a tunnel built from Cloud's configuration ([Linux runs](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md), checks 10–16). Not on Windows |
| S4-04 | Partly shown, not on Windows | `connect`, `disconnect` and `status` exist as engine commands (unit tests). The signed-in user versus unprivileged user part needs the Windows service |
| S4-05 | Partly shown | "Peer unreachable" is reported when neither device has an endpoint (lab check 19, unit tests). A revoked, rejected or unrecognized device has its tunnel removed and its stored configuration deleted (unit tests, planted faults 17 and 19). On Linux: `status` said waiting-for-handshake, not connected, while a firewall blocked the peer, and connected only after a handshake; a revoked device's `run` removed its tunnel within one round ([Linux runs](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md), checks 14, 17, 19) |
| S4-06 | Not started | `run` asks Cloud every 5 minutes and wakes when the configuration expires. Reconnecting after a reboot, sleep or network change needs the Windows service |
| S4-07 | Partly shown | No secret in any engine output in the lab runs (check 33). Still no diagnostic logs |

**The offline root-key tool (2026-12-25).** It is D-SVPN-019's "offline tool", not an S4 criterion. `smartvpn-root` makes the root key and signs key sets. It passed its unit tests and 23 planted faults. In a rehearsal against the real Cloud API, it rotated Cloud's online key and withdrew one, and the device then refused the withdrawn key even with the older key set that listed it: runs 3 and 4, 23 of 23 ([report](../../lab/slice4/results/2026-12-25-keyset-rotation-runs.md), [design](../design/offline-root-tool.md)). Its procedure is a draft for review.

**The enrollment code is not shown when typed (2026-12-25), towards S4-02.** S4-02 asks that the code is never on a command line or in a log. In addition, `enroll` now reads a typed code with echo off, so it is not left on screen or in the terminal's scrollback. A pseudo-terminal check passed 5 of 5 twice on macOS, and failed against the build from `main`, which showed the code ([report](../../lab/slice4/results/2026-12-25-hidden-code-runs.md)). S4-02 stays partly shown: nothing here ran on Windows.

## Phase 1 exit criteria

From the roadmap:

- Two approved test peers connect through WireGuard.
- Private keys remain local.
- Revocation prevents new authorized access.
- Reconnect behavior is tested.
- Client installer lifecycle (install, upgrade, repair, uninstall) is tested.
- Build and test instructions are documented.
