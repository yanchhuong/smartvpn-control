# Smart VPN Roadmap and Status

Build verified vertical slices. Do not implement all phases in one giant change. Preserve the approved simple packaging model: one Cloud platform, one Local Server package, one unified Windows Client installer, and an optional Relay infrastructure capability. Connector and Relay are modules/roles of the Go Engine, not separate ordinary customer applications.

This is the only copy of the roadmap (the `smart-vpn-builder` skill points here), with status tracking.

**Status values:** Not started · In progress · Drafted (written, awaiting the user's review) · Waiting on user · Done (verified, with evidence linked).

**MVP scope (the user, 2026-12-25):** Phases 1 to 3. That is the Windows Client and Smart Axus Cloud (Phase 1), the Local Server package (Phase 2), and the gateway program with the Connector for remote access and site-to-site (Phase 3, D-SVPN-021). The MVP is reached when the exit criteria of all three phases are met. Phases 4 and 5 come after it. The server side (Local Server and gateway) is built in `vpn server/`.

**Current position:** Phase 1 Slices 1 and 2 are done (2026-12-23). Slice 3 is done (2026-12-24): the Smart Axus Cloud registration API (S3-01 to S3-08, automated tests) and its admin web console (S3-09, unit tests and an end-to-end run in Chrome against the real API). Slice 4 (the Windows Client) is in progress: part 1, the Go Engine enrolling with Smart Axus Cloud, is built and tested on macOS against the real API (2026-12-24, [design/client-slice-4.md](design/client-slice-4.md)). The Windows parts have not started; they need a Windows x64 test machine. Phase 0 is still open: the Windows test machine and paid-tool questions in [dev-environment.md](dev-environment.md), and review of the Phase 0 documents. The two decisions the engine needed before it can build a tunnel from Cloud's configuration were approved on 2026-12-25: tunnel addresses (D-SVPN-018) and how Cloud signs configuration (D-SVPN-019), in [decisions.md](decisions.md). Cloud's side of both is built and tested ([design/cloud-api-slice-3.md §11](design/cloud-api-slice-3.md#11-signed-configuration-and-tunnel-addresses-d-svpn-018-d-svpn-019)). So is the engine's side ([design/client-slice-4.md §10](design/client-slice-4.md#10-part-2-the-signed-configuration-and-the-tunnel-engine-side)), and the two passed an end-to-end run together on macOS. On 2026-12-25 the engine also built a WireGuard tunnel between the two Linux lab VMs from Cloud's signed configuration, with traffic through it ([report](../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). The offline root-key tool of D-SVPN-019 was built the same day and rehearsed against the real Cloud ([design/offline-root-tool.md](design/offline-root-tool.md)); the root key ceremony waits for the people, places and passphrase custody to be decided.

## Phase 0 — Repository and design baseline: In progress

| Item | Status | Evidence |
|---|---|---|
| Inspect existing repository and project instructions | Done | No Smart VPN code existed before 2026-12-23. Smart-Shield-Security inspected read-only: [smart-shield-reuse.md](smart-shield-reuse.md) |
| Record current branch, build/test commands and modules | Done | This repository: `main`, documents only, nothing to build yet. Smart Shield: [smart-shield-reuse.md §2](smart-shield-reuse.md#2-smart-shield-baseline) |
| Identify existing Smart Shield code that is safe to reuse | Drafted | [smart-shield-reuse.md](smart-shield-reuse.md) |
| Create architecture and decision records | Drafted | [architecture.md](architecture.md), [decisions.md](decisions.md) |
| Confirm development/test environment | Waiting on user | [dev-environment.md](dev-environment.md) |
| Define threat model and initial acceptance criteria | Drafted | [threat-model.md](threat-model.md), [acceptance/phase-1.md](acceptance/phase-1.md) |
| Confirm packaging boundaries: Cloud platform, Local Server package, unified Client installer, optional Relay deployment | Drafted | [architecture.md §1–2](architecture.md#1-packaging-and-service-model), D-SVPN-011 and D-SVPN-012 in [decisions.md](decisions.md) |

Exit criteria:

| Criterion | Status |
|---|---|
| Existing codebase understood | Met at survey level for Smart Shield (the only related code) |
| No duplicate services created unknowingly | Met: nothing has been built |
| Architecture, trust boundaries and packaging documented | Drafted, awaiting review |

## Phase 1 — Connectivity foundation: In progress

Priority: prove the networking technology before building a large dashboard. Acceptance criteria: [acceptance/phase-1.md](acceptance/phase-1.md).

Slice 1 (**Done**, 2026-12-23: all 10 checks passed in [run 2](../lab/slice1/results/2026-12-23-run-2.md); findings in [lab/README.md](../lab/README.md)):
- Two Linux test nodes or VMs.
- Install/configure WireGuard.
- Establish encrypted tunnel.
- Verify peer reachability.
- Test restart, disconnect and reconnect.
- Record allowed IP behavior, firewall rules and MTU.
- Do not expose production networks.

Slice 2 (**Done**, 2026-12-23: all 11 checks passed in [run 2](../lab/slice2/results/2026-12-23-run-2.md); design in [design/go-engine-slice-2.md](design/go-engine-slice-2.md); findings in [lab/README.md](../lab/README.md#phase-1-slice-2-the-go-engine). Code: [vpn client/](<../vpn client>) (the folder was `go/` until 2026-12-25). Linux only; see the design's known limitations):
- Go proof-of-concept to manage WireGuard lifecycle.
- Generate and protect local key material.
- Apply peer configuration safely.
- Verify actual interface/tunnel state.
- Define a modular Go Engine with role/capability activation, without prematurely creating separate customer installers.

Slice 3 (**Done**, 2026-12-24: S3-01 to S3-09 met, see [acceptance/phase-1.md](acceptance/phase-1.md#slice-3-results-2026-12-24). API: 87 automated tests pass; design, contract and results in [design/cloud-api-slice-3.md](design/cloud-api-slice-3.md); code in [cloud-api/](../cloud-api). Admin console: 42 unit tests pass and an end-to-end run in Chrome passed 29 of 29 ([report](../lab/slice3/results/2026-12-24-console-runs.md)); restyled to the UI sample on 2026-12-25 (D-SVPN-017), then 51 unit tests and 34 of 34 end-to-end checks passed ([report](../lab/slice3/results/2026-12-25-console-restyle-runs.md)); code in [web-dashboard/](../web-dashboard)):
- Spring Boot Cloud tenant/device registration API. *Built and tested.*
- Device/server public-key registration. *Devices: built and tested. Servers and Connectors: not in this slice; they come with the Local Server in Phase 2.*
- Approval and revocation. *Built and tested.*
- Minimal React admin interface only after API contract is stable. *Built and tested on the unchanged contract.*
- Needed before Slice 4: Cloud-signed configuration, and tunnel addresses in the configuration, decided on 2026-12-25 as D-SVPN-018 (addresses) and D-SVPN-019 (signing keys). *Cloud side built and tested on 2026-12-25: 123 API tests pass, 14 planted faults were caught, and the console shows each device's address and endpoint (63 unit tests pass). Run against the Go Engine on 2026-12-25: two runs, 34 of 34 checks each ([report](../lab/slice4/results/2026-12-25-part2-interop-runs.md)).* [Design §11](design/cloud-api-slice-3.md#11-signed-configuration-and-tunnel-addresses-d-svpn-018-d-svpn-019).
- Follow-up, 2026-12-25: console roles and console users (D-SVPN-020). Four roles (Owner, Administrator, Auditor, Viewer); owners add console users, change roles, disable them and reset their sign-in in the console; an operator command resets a tenant's only owner. *Built and tested; end-to-end in Chrome against the real API, 52 of 52 ([report](../lab/slice3/results/2026-12-25-console-users-runs.md)).* [Design](design/cloud-console-roles.md), [acceptance](acceptance/phase-1.md#slice-3-follow-up-console-roles-and-console-users-d-svpn-020-2026-12-25).

Slice 4 (**In progress**. Part 1 built and tested on 2026-12-24: the Go Engine enrolls with Smart Axus Cloud, waits for approval and fetches its configuration, without applying it. 53 Go tests pass, and two runs against the real Cloud API passed 25 of 25 ([report](../lab/slice4/results/2026-12-24-enroll-runs.md)). Part 2, the engine side, built on 2026-12-25: the engine checks Cloud's signed configuration and builds the tunnel from it, with `connect`, `disconnect` and `run`. 72 Go tests pass, 23 planted faults were caught, and two runs against the real Cloud API passed 34 of 34 ([report](../lab/slice4/results/2026-12-25-part2-interop-runs.md)). On the Linux lab VMs, a tunnel built from Cloud's configuration carried traffic, and two runs passed 26 of 26 ([report](../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). Design and limits: [design/client-slice-4.md](design/client-slice-4.md). No S4 criterion is met yet: [progress](acceptance/phase-1.md#slice-4-part-1-progress-2026-12-24)):
- Unified Windows Smart VPN Client installer and Go Engine service. *Not started: needs a Windows x64 test machine, and the decisions on Windows key storage and on installer and WireGuard packaging.*
- Enrollment and device approval. *Engine side built and tested on macOS (part 1). Not yet on Windows.*
- Connect/disconnect. *Engine side built (part 2, D-SVPN-018 and D-SVPN-019): `connect`, `disconnect` and `run` build, update and remove the tunnel from Cloud's signed configuration, on Linux. Tested against a fake Cloud and an in-memory WireGuard device, and on the two Linux lab VMs against the real Cloud API. There, the tunnel carried pings both ways, `status` said connected only after a handshake, and a revoked device lost its tunnel within one `run` round ([report](../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). Not yet on Windows.*
- Connection status and diagnostic logs. *Cloud states built (part 1); tunnel states exist on Linux from Slice 2. No diagnostic logs yet.*
- Confirm Connector and Relay modules remain disabled in ordinary Client mode. *A Cloud configuration asking for them is refused (part 1). The Windows checks (no forwarding, no relay listener) wait for the Windows build.*
- Offline root-key tool (D-SVPN-019, "offline tool"). *Built on 2026-12-25: `smartvpn-root` makes the root key and signs the key sets that list Cloud's online keys. 8 tests pass, and 23 planted faults were caught. In a rehearsal against the real Cloud API, an operator rotated Cloud's online key and withdrew one, and the device then refused the withdrawn key even with the older key set (runs 3 and 4, 23 of 23, [report](../lab/slice4/results/2026-12-25-keyset-rotation-runs.md)). The procedure is a draft: its people, drive storage and passphrase custody are to be decided before the root key ceremony, and a release build trusts no root until then ([design](design/offline-root-tool.md)).*

Phase 1 exit criteria:
- Two approved test peers connect through WireGuard.
- Private keys remain local.
- Revocation prevents new authorized access.
- Reconnect behavior is tested.
- Client installer lifecycle (install, upgrade, repair, uninstall) is tested.
- Build and test instructions are documented.

Phase 1 scope note: NAT traversal and relay fallback arrive in Phase 3. Phase 1 tests therefore assume at least one peer has a reachable UDP endpoint (public IP or port forward). Record the test topology with the results, and do not present Phase 1 results as connectivity for peers that are both behind NAT.

## Phase 2 — Local-First management package: In progress

Plan and decisions approved on 2026-12-25 (D-SVPN-022 to D-SVPN-029): [design/local-server-phase-2.md](design/local-server-phase-2.md). Code in `vpn server/`. Slices: 2.1 foundation and registration, 2.2 device list from Cloud, 2.3 local dashboard, 2.4 events to Cloud, 2.5 bundle and lifecycle.

- **Slice 2.1: criteria met on 2026-12-25.** The Local Server API in `vpn server/api/` (local sign-in, identity key, registration) and Cloud's server registration and approval. Evidence: [acceptance/phase-2.md](acceptance/phase-2.md#slice-21-results-2026-12-25), including an end-to-end run against the real Cloud API. Still to do: the console's Local Servers page checked in a browser against the real API.
- **Slice 2.2: in progress.** Cloud's half of the contract is drafted and reviewed ([plan §4.2](design/local-server-phase-2.md#42-slice-22-contract)); the Local Server's half is next.

- Build the Local Server package: Local React dashboard, Spring Boot API, PostgreSQL and required Go Engine integration.
- Provide a supported deployment bundle (for example, Docker Compose on supported server OSes) rather than asking customers to install unrelated components manually.
- Server enrollment with tenant-bound one-time code. *Built and tested in slice 2.1.*
- Device enrollment and approval.
- Local inventory and connection status.
- Local policy and allowed peer management.
- Secure command/configuration channel.
- Cloud/local event synchronization.
- Offline local dashboard and local LAN management.
- Recovery and server replacement process.
- Keep Connector capability disabled until an administrator explicitly enables and configures it.

Exit criteria:
- A test tenant can manage enrolled devices locally.
- Core local functions work during a simulated Cloud outage.
- Cloud sync resumes without duplicate or lost events.
- Revocations and policy precedence are correct.
- Local Server package install, upgrade, backup, restore and uninstall are documented and tested.

## Phase 3 — Connector and site-to-site capability: Not started

- First, split the gateway into its own program in `vpn server/gateway/`, over one Go core shared with the Client (D-SVPN-021). Before the split, the user chooses where the shared core lives and the program's name. Then implement the Connector in the gateway program. The Client installer never contains it, and employees never install it.
- Linux gateway support first, then Windows Server if validated.
- Define how a Local Server host can also run Connector without merging management and routing permissions.
- Network discovery only with explicit administrator consent.
- CIDR overlap detection.
- IP forwarding and firewall integration.
- Route advertisement/withdrawal.
- Return route or explicit SNAT strategy.
- DNS and split-DNS design.
- Health monitoring and failover behavior.
- NAT traversal and optional Relay fallback.

Exit criteria:
- Two isolated test LANs can communicate only through approved routes.
- Unapproved subnets remain unreachable.
- Connector failure withdraws routes safely.
- Routing and DNS diagnostics are understandable.
- Connector enable/disable and privilege boundaries are tested.

## Phase 4 — Optional Relay infrastructure and partner/tenant peering: Not started

### Relay capability

- Deploy Relay on Smart Axus Cloud or a dedicated authorized node when required.
- Activate the Go Engine Relay role only on that infrastructure.
- Authenticated session establishment and encrypted packet forwarding.
- Rate, quota, abuse, capacity and health controls.
- No payload decryption.
- Test direct path first and Relay fallback second.
- Do not add Relay to ordinary Client or Local Server installations by default.

### Partner peering

- Partner discovery/invitation.
- Connection request and approval workflow.
- One-way access.
- Two-way access.
- Restricted partner access.
- Selected users/devices/resources.
- Expiration/review dates.
- Both-side policy confirmation.
- Revocation and audit.
- Cross-tenant isolation tests.

Exit criteria:
- Tenant A cannot access Tenant B without B's approval.
- Only specifically allowed resources are reachable.
- Either tenant can revoke its side.
- Audit identifies requester, approver, purpose and changes.
- Relay is used only when policy allows and direct connectivity is unavailable.

## Phase 5 — Enterprise hardening: Not started

- MFA and stronger identity integration.
- Certificate/key lifecycle automation.
- HA and disaster recovery.
- Backup/restore tests.
- Tamper-resistant audit strategy.
- Security monitoring and alerting.
- Rate limits and abuse controls.
- Performance and scale testing.
- Independent security assessment.
- Customer-specific banking/regulatory assessment.
- Enterprise deployment and upgrade runbooks.

Do not market compliance before independent evidence exists.

## Development discipline

For every slice:

1. State acceptance criteria.
2. Identify modules, trust boundaries and data ownership.
3. Implement the smallest vertical slice.
4. Add tests for positive, negative and failure paths.
5. Run builds, tests, lint and static checks.
6. Review security and tenant isolation.
7. Update docs and decision log.
8. Report actual results and remaining gaps.
