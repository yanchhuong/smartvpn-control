# Smart VPN Decision Register

This is the live continuity register for Smart VPN, and the only copy: the `smart-vpn-builder` skill points here. Add a dated entry whenever the user approves a material decision. Preserve earlier decisions unless the user explicitly approves a change.

## Status values

- **Approved:** settled decision. Change it only through the change procedure below.
- **Approved direction:** the approved default. Follow it unless the repository or a later approved decision says otherwise. Changing it still requires the change procedure.
- **Product direction:** intended product scope. Timing and detailed design follow the roadmap and are not yet committed.
- **Proposed:** recommended, but not yet approved by the user. Do not build on it as if it were settled.

## Approved

| ID | Decision | Status | Date |
|---|---|---|---|
| D-SVPN-001 | Product name is Smart VPN under Smart Axus. | Approved | Not recorded |
| D-SVPN-002 | Use Local-First company management with Smart Axus Cloud as central identity/coordination service. | Approved | Not recorded |
| D-SVPN-003 | Primary customer-facing deployment units are Smart Axus Cloud, Smart VPN Local Server package and unified Smart VPN Client installer. | Approved | Not recorded; reworded 2026-12-23 |
| D-SVPN-004 | Connector is a logical gateway/routing capability in the Go Engine, not a separate ordinary customer application; it is enabled only on an authorized gateway host. From the start of Phase 3 it runs in the separate gateway program, never in the Client (D-SVPN-021). | Approved | Not recorded; reworded 2026-12-23; Phase 3 note 2026-12-25 |
| D-SVPN-005 | Use WireGuard rather than inventing a VPN protocol. | Approved | Not recorded |
| D-SVPN-006 | Default stack: Go Engine for Client/Connector/Relay capabilities; Java Spring Boot Cloud and Local Server APIs; React; PostgreSQL. From the start of Phase 3 the Go side is two programs, Client and gateway, over one shared Go core (D-SVPN-021). | Approved direction | Not recorded; reworded 2026-12-23; Phase 3 note 2026-12-25 |
| D-SVPN-007 | Prefer direct encrypted peer/gateway traffic; Relay is optional fallback infrastructure, not installed on every endpoint. | Approved | Not recorded; reworded 2026-12-23 |
| D-SVPN-008 | Support PC-to-PC, remote access, site-to-site and tenant-to-tenant connectivity. | Product direction | Not recorded |
| D-SVPN-009 | Tenant-to-tenant access requires explicit approval and least privilege. | Approved | Not recorded |
| D-SVPN-010 | Smart Shield and Smart VPN remain separate products; reuse foundations carefully. | Approved | Not recorded |
| D-SVPN-011 | Keep customer installation simple: one Local Server package and one unified Windows Client installer; Connector and Relay are role-activated Go Engine capabilities, not separate customer installers. Relay normally runs in Smart Axus Cloud or on dedicated authorized infrastructure. From the start of Phase 3 the Connector runs in the separate gateway program, which comes in the Local Server package or is installed by an administrator on a dedicated gateway host; the Client installer never contains it (D-SVPN-021). | Approved | 2026-12-23; Phase 3 note 2026-12-25 |
| D-SVPN-012 | One customer-facing package may deploy multiple internal processes/containers when required. Packaging simplicity does not remove privilege isolation or distinct trust boundaries. | Approved | 2026-12-23 |
| D-SVPN-013 | The cloud component is named **Smart Axus Cloud** (not "Smart VPN Cloud"). Numbered D-SVPN-011 in this register until the 2026-12-23 renumbering. | Approved | 2026-12-23 |
| D-SVPN-014 | Smart VPN lives in its own repository (`smart-vpn`), separate from Smart-Shield-Security. Reuse from Smart Shield happens by reviewing code and copying it into this repository, adapted and with the gaps in [smart-shield-reuse.md](smart-shield-reuse.md) fixed, not through shared modules, cross-repository imports or shared services. A shared library can be considered later if the same code really needs to be maintained in both. | Approved | 2026-12-23 |
| D-SVPN-015 | Smart Axus Cloud administrators sign in with Cloud's own accounts: a hashed password plus a required TOTP authenticator code (MFA), with server-side sessions. Single sign-on with a company identity provider (OIDC) may be added later, for example for enterprise customers. Device authentication is separate (D-SVPN-016). | Approved | 2026-12-23 |
| D-SVPN-016 | Each device has two key pairs, both generated and kept on the device: an Ed25519 **identity key** that signs the device's enrollment request and its later requests to Cloud or the Local Server, and its **WireGuard key** for the tunnel. Both public keys are registered; private keys are never uploaded. Either key can be rotated without re-enrolling. How each is stored on Windows (for example a non-exportable TPM/CNG identity key, a DPAPI-protected WireGuard key) is decided in Slice 4. | Approved | 2026-12-23 |
| D-SVPN-017 | The three Smart VPN user interfaces (the Smart Axus Cloud console, the Local Server dashboard and the Client app) take their layout and look from the user's UI sample in `smart-vpn-ui 2/`. Each interface follows its own screen of the sample and is built separately. The sample is a guide, not a specification. A column, panel or action appears only when the requirement documents call for it and the API provides its data. Business rules and security controls are never changed to match the sample. | Approved (the user's instruction) | 2026-12-25 |
| D-SVPN-018 | Tunnel addresses come from `100.64.0.0/10`, one random /16 per tenant. Each device gets one address when it is approved and keeps it for life. In Phase 1, peers are allowed one address (/32) each, and a reachable device's endpoint is set by hand. Each tenant gets an IPv6 prefix, which is not used yet. [Details](#d-svpn-018-tunnel-addresses-the-overlay-addressing-plan). | Approved | 2026-12-25 |
| D-SVPN-019 | Cloud's signing keys: an offline Ed25519 root key whose public half is built into the Go Engine, plus 90-day online keys on the Cloud server listed in a versioned key set signed by the root. Configurations are signed (JWS, EdDSA) and checked by the device before use. No paid or hosted key service for now. [Details](#d-svpn-019-where-smart-axus-clouds-signing-keys-live). | Approved | 2026-12-25 |
| D-SVPN-020 | Smart Axus Cloud console roles inside a tenant: **Owner** (everything, including console users), **Administrator** (devices, codes, connections, audit log; reads the console users but does not manage them), **Auditor** (reads everything including the audit log; changes nothing) and **Viewer** (reads devices, codes and connections; no audit log). Owners add console users, change roles, disable and enable them, and reset another user's sign-in; a new or reset user gets a temporary password shown once and must set a password and two-step sign-in at first sign-in. A tenant always keeps an enabled owner, and nobody changes their own account this way. Existing administrators became owners. [Details](#d-svpn-020-console-roles-and-console-users). | Approved | 2026-12-25 |
| D-SVPN-021 | From the start of Phase 3, the gateway (the always-on host that Clients connect to, and the Connector) is its own Go program in `vpn server/gateway/`. It shares one Go core with the Client program in `vpn client/`, so every security-sensitive part exists once. The Client installer never contains the gateway program. Until Phase 3 the engine stays one program. Where the shared core lives and the program's name are chosen when the split starts. [Details](#d-svpn-021-a-separate-gateway-program-from-phase-3). | Approved | 2026-12-25 |
| D-SVPN-022 | Cloud tenant administrators approve, reject and revoke devices and Local Servers, in the Cloud console. The Local Server shows devices read-only. A tenant without a Local Server is managed fully from Cloud. [Details](design/local-server-phase-2.md#d-svpn-022-who-approves-devices-and-local-servers). | Approved | 2026-12-25 |
| D-SVPN-023 | Local administrators sign in with the Local Server's own accounts: password plus required TOTP, server-side sessions, roles as in D-SVPN-020. The first account is made by a command on the server. Works without the Internet. [Details](design/local-server-phase-2.md#d-svpn-023-how-local-administrators-sign-in). | Approved | 2026-12-25 |
| D-SVPN-024 | A Local Server has its own Ed25519 identity key, made on the server, and registers with a one-time server code from Cloud. It waits for approval on a new Servers page in the Cloud console, then signs each request. `SERVER_ID`; several per tenant allowed; keys never copied to another machine. [Details](design/local-server-phase-2.md#d-svpn-024-the-local-servers-identity-and-registration). | Approved | 2026-12-25 |
| D-SVPN-025 | Each synchronized object has one owner. Cloud sends the tenant's devices and connections as a signed snapshot (new key purpose `server-snapshot`; D-SVPN-019 had foreseen a "Local Server credentials" purpose for Phase 2), paged because about 2,000 devices fill 1 MiB, with a rising version and an expiry. The Local Server sends its audit records as events with stable IDs, which Cloud stores once. [Details](design/local-server-phase-2.md#d-svpn-025-what-is-synchronized-and-who-owns-it). | Approved | 2026-12-25 |
| D-SVPN-026 | Offline limit of 72 hours: device configurations last 72 hours (Cloud's `config-lifetime` setting, today 24), and a Local Server's snapshot counts as current for 72 hours. This triples, to 72 hours, the longest time a revoked device that cannot reach Cloud keeps its tunnel (T-04, T-09). [Details](design/local-server-phase-2.md#d-svpn-026-how-long-things-work-without-cloud). | Approved | 2026-12-25 |
| D-SVPN-027 | The Local Server package is a Docker Compose bundle (`api` with the dashboard, and `db` PostgreSQL 17) on Ubuntu Server LTS 24.04 and 26.04, x86-64 and arm64. HTTPS on one LAN address only. Folders in `vpn server/`: `api/`, `dashboard/`, `deploy/`, later `gateway/`. [Details](design/local-server-phase-2.md#d-svpn-027-the-installation-bundle-supported-systems-and-the-folder-layout). | Approved | 2026-12-25 |
| D-SVPN-028 | No commands to employee PCs in the MVP. Only signed configuration and snapshots travel, plus in Phase 3 the Local Server's settings for its own gateway. [Details](design/local-server-phase-2.md#d-svpn-028-the-command-channel-in-the-mvp). | Approved | 2026-12-25 |
| D-SVPN-029 | The Local Server dashboard is its own React project in `vpn server/dashboard/`, following the sample's server screen. UI parts are copied from `web-dashboard/`, not shared. [Details](design/local-server-phase-2.md#d-svpn-029-the-local-server-dashboards-code). | Approved | 2026-12-25 |

## Details of approved decisions

### D-SVPN-018: tunnel addresses (the overlay addressing plan)

Status: **Approved** by the user on 2026-12-25, the day it was proposed. It answered the open decision on overlay addressing. It is needed before the Go Engine can build a tunnel from Cloud's configuration (Slice 4).

**Proposal.**

1. **Range.** Tunnel addresses come from `100.64.0.0/10`, the shared address space of RFC 6598. Each tenant gets one /16 block inside it, picked at random when the tenant is created (there are 64 such blocks). An operator can move a tenant to another block before its devices have addresses.
2. **One address per device.** Cloud gives a device one IPv4 address from its tenant's block when an administrator approves it. Pending and rejected devices get none. The address stays with the device for its whole life, including when its keys are rotated. The database makes sure no two devices of a tenant share an address.
3. **Reserved addresses.** The first /24 of each block (256 addresses) is kept for Smart VPN's own services, for example a DNS address in Phase 3. Devices get addresses from the rest, about 65,000 per tenant.
4. **After revocation** a device's address is not given to another device for 30 days. This way, logs and rules that name the address do not suddenly point at a new device.
5. **What a device is told.** It gets its own address as a /32. For each peer, it gets that peer's address as a /32, which becomes the peer's WireGuard allowed range. In Phase 1 no allowed range is wider than one address. Cloud checks this before sending, and the engine checks it again (T-05). LAN ranges behind a Connector come in Phase 3, under the overlap rules of T-15.
6. **Endpoints, for Phase 1 only.** Some devices can be reached by the other device, for example a lab VM with a fixed address, or a PC whose router forwards a port. Such a device has its endpoint (`host:port`) set on the device and reports it to Cloud in a signed request. Cloud passes it to that device's peers. A device without an endpoint only makes outgoing connections. When neither device of a connection has an endpoint, the console and the engine say the connection has no way to reach the other device. Neither tries anyway. Finding endpoints automatically behind NAT, and the Relay, stay with the open NAT-traversal decision.
7. **IPv6.** Each tenant also gets a random IPv6 unique local prefix when it is created: a /48 under `fd00::/8` with a 40-bit random ID (RFC 4193). This lets dual-stack be added later without renumbering. Devices get no IPv6 tunnel address until dual-stack has been tested, which is not in Phase 1.

**Why this range.** Company and home networks almost always use the private ranges `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. A tunnel range inside them would clash with the same LANs that Phase 3 has to route to. Company LANs do not use `100.64.0.0/10`. A random block per tenant also lowers the chance that two partner tenants, or a tenant and some other network, use the same block.

| Other option | Why it was not chosen |
|---|---|
| A block of `10.0.0.0/8`, such as the lab's `10.200.0.0/24` | Clashes with many office LANs |
| The same `100.64.0.0/10` block for every tenant | Easier to support, but every pair of partner tenants would clash in Phase 4 |
| A separate, globally unique block for every tenant | IPv4 has too little room. Blocks of /24 would allow about 16,000 tenants of at most 250 devices each |
| IPv6 only | Many company systems and applications still use only IPv4 |
| `198.18.0.0/15` | Half the size, and set aside for network testing (RFC 2544) |

**Risks.**

- `100.64.0.0/10` is meant for internet providers' own networks (carrier-grade NAT). A PC on a mobile connection, or behind such a provider, can get an address in it. If that network overlaps the tenant's block, the engine refuses to set up the tunnel and names the clashing route. It does this today on Linux; the Windows check is still to be built and tested. Moving the tenant to another block fixes the clash, but its devices then have to be renumbered.
- Addresses are unique only within a tenant. So tenant-to-tenant access (Phase 4) must always use an explicit mapping (NAT at a Connector) or renumbering, as the overlap rules already require.
- A device could report someone else's address as its endpoint. Its peers would then send a few small WireGuard handshake packets there. They carry no data, and the device cannot pretend to be anyone else, because WireGuard checks keys. The report is signed by the device and audited.

**Not decided here:** NAT traversal and the Relay; DNS names for devices (Phase 3); scale limits per tenant; when dual-stack arrives.

**What it means for the build:**

- **Cloud:** each device gets an address column, filled in when the device is approved. Adding it changes no existing data. Cloud also accepts the endpoint report and checks allowed ranges before sending them.
- **Configuration:** it gains the device's `address`, and each peer's allowed range and endpoint.
- **Engine:** it applies these in Slice 4, but only after the configuration is signed (D-SVPN-019).

### D-SVPN-019: where Smart Axus Cloud's signing keys live

Status: **Approved** by the user on 2026-12-25, the day it was proposed. It answered the open decision on Cloud's signing keys (T-03, T-04, T-24). It is needed before the Go Engine applies any configuration from Cloud (Slice 4).

**Proposal.** Two levels of Ed25519 keys, and no paid or hosted key service for now.

1. **An offline root key.** It is created on a computer that is not connected to any network and encrypted with a passphrase. Two copies are kept on removable drives, stored in separate locked places. It is never on a server, in the repository, or in a backup that goes online. It signs only one thing: the list of Cloud's current signing keys (the key set). That happens about four times a year, and in an emergency. The procedure is written down, and at least two people at Smart Axus can carry it out, so it does not depend on one person.
2. **The root's public key is built into the Go Engine** at build time, and later into the Local Server. Devices never learn it from the network, so nothing is trusted on first use (gap 2 in [smart-shield-reuse.md](smart-shield-reuse.md)). Development and test builds have their own root. A release build refuses to start with the development root.
3. **Online signing keys.** Cloud signs each device configuration with an online key.
   - A new one is made every 90 days, with a separate key for each purpose: device configuration now, Local Server credentials in Phase 2.
   - The private half is created on the Cloud server and never leaves it. Only the public half is carried to the offline computer, to be signed into the key set.
   - It is kept in a file that only the API's service account can read (a secret mount when Cloud runs in Docker).
   - It is never put in the database or its backups, an environment variable or a log.
4. **The key set** lists each online public key with its purpose, start date and end date, and carries a version number. Cloud sends the latest key set with each configuration, and at enrollment. A device keeps the newest key set it has verified and never accepts an older version.
5. **Before applying a configuration, a device checks** that:
   - it is signed by a key in the device's key set, used for its purpose and within its dates;
   - it is addressed to this device and tenant;
   - its version is not older than the one the device holds;
   - it has not expired (T-04).

   If any check fails, the device applies nothing new and keeps its last valid configuration until that configuration expires. How long a configuration lasts was decided by D-SVPN-026: 72 hours, never past the signing key's end (Phase 1 used 24 hours for testing).
6. **Signature format:** an established one, JWS with EdDSA (RFC 7515, RFC 8037), signed over the exact bytes sent. Nothing is invented.

**In an emergency.**

- **An online key is stolen.** Sign a new key set without it, with a higher version. Devices stop trusting the stolen key on their next fetch. Until a device has fetched the new set, an attacker would also have to get between that device and Cloud despite TLS. The stolen key stops working after at most 90 days anyway.
- **The root key is stolen.** Every engine needs an update with a new root. That is why the root stays offline.

**Why not a managed key service or a hardware security module (HSM) now.**

- **Cost and lock-in.** It would be a paid, hosted dependency that ties Cloud to one provider.
- **It would not add protection here.** Someone who controls the Cloud server can ask a key service to sign, just as they can use a key file. What signing protects against is a broken TLS connection or a hostile proxy between Cloud and the devices (T-03), and a key file does that equally well.
- **It can come later without touching devices.** Devices trust the root, not the online keys. So the online keys can move into a key service or HSM later, for example in Phase 5 or for bank customers, without changing any device. Choosing that provider will be its own decision.

**Risks and costs.**

- **Upkeep.** No money, but it needs a spare computer kept offline, two USB drives, and a written procedure followed every 90 days.
- **Losing the root.** If both root copies are lost, every device needs a new engine with a new root.
- **A server taken over.** An online key file is only as safe as the Cloud server. Someone who takes over the server can sign configurations until the key is replaced. They could also change the database directly, so signing was never the defense against that.

**Not decided here:** signing of software updates and installers (T-18), which gets its own key and decision before the first external release; whether the engine pins Cloud's TLS certificate (T-03); device keys, whose private halves stay on the device (D-SVPN-016).

**What it means for the build:**

- **Cloud:** it gets the key set and the storage and rotation of online keys, and signs `GET /config`.
- **Offline tool:** a small tool makes the root key and signs key sets.
- **Engine:** it gets the built-in root and the checks above. Only then does it apply configurations from Cloud (Slice 4).

### D-SVPN-020: console roles and console users

Status: **Approved** by the user on 2026-12-25. The user picked these four choices from the options offered: tenant roles plus console-user management (not a Smart Axus operator console), the Owner/Administrator/Auditor/Viewer set, a temporary password shown once (no email service), and an owner resetting another user's sign-in. Design, contract and test results: [design/cloud-console-roles.md](design/cloud-console-roles.md).

**What changed from before.** Slice 3 had two roles, ADMIN and VIEWER. Only an operator command could create a console user, and the running API's database role could not add or change users at all. Now:

1. **Four roles, each limited to its own tenant.**

   | | Owner | Administrator | Auditor | Viewer |
   |---|---|---|---|---|
   | Read devices, code records, connections | ✓ | ✓ | ✓ | ✓ |
   | Approve, reject, revoke devices; create and revoke codes; allow and remove connections | ✓ | ✓ | – | – |
   | Read the audit log | ✓ | ✓ | ✓ | – |
   | Read the console users | ✓ | ✓ | ✓ | – |
   | Add console users, change roles, disable, enable, reset sign-in | ✓ | – | – | – |

   Managing who may use the console (Owner) is kept apart from managing the network (Administrator). The Auditor suits a customer's security or compliance reviewer.
2. **The API may add and change console users, but not tenants.** Its database role may insert only the columns of a new user that cannot skip the first-sign-in setup, and update only role and enabled (and the sign-in columns it already had). It still cannot create tenants, delete users or change a user's email or tenant.
3. **First sign-in.** A new user, and a user whose sign-in is reset, gets a random temporary password shown once to the owner. It opens only the setup: a new password, then an authenticator app. No email is sent; that would need an email service, which is its own decision.
4. **Recovery.** An owner resets another user of the tenant: new temporary password, two-step sign-in removed, every session ended, audited. An owner who is the only owner, and loses their authenticator, is reset by a Smart Axus operator with the new `reset-user` command (audited as the operator).
5. **Safety rules.** A tenant always keeps at least one enabled owner, enforced by a database trigger, also when two owners act at the same moment. Nobody changes their own role, disables themselves or resets their own sign-in through these endpoints. A role change, disabling or a reset ends that user's sessions at their next request.
6. **Existing data.** Every existing ADMIN became OWNER: each was made by `create-tenant` as its tenant's first administrator. VIEWER accounts are unchanged. Nothing is deleted.

**Not decided here:** a Smart Axus operator (platform) console across tenants; email invitations; single sign-on; asking for a fresh authenticator code before sensitive actions (T-20, Phase 5); who approves enrollment in the Local-First model (still open); roles on the Local Server dashboard (Phase 2).

### D-SVPN-021: a separate gateway program (from Phase 3)

Status: **Approved** by the user on 2026-12-25, the day it was proposed at their request, with the split at the start of Phase 3 (choice (c)). Choices (a) and (b) are made when the split starts. Until then the engine stays one program, as described under "Before this decision", and nothing is built for the gateway program.

**Before this decision.** Client, Connector and Relay are roles of one Go program, the Go Engine, built from one codebase (D-SVPN-004, D-SVPN-006, D-SVPN-011, [architecture.md §2](architecture.md#2-smart-vpn-go-engine-and-its-roles)). The same program runs on an employee PC and on a gateway host. Configuration decides which roles are on, and the Connector and Relay roles are refused unless signed configuration authorizes them (T-28).

**Why change.** The user asked for the VPN server (the gateway) to be its own program in `vpn server/`, apart from the Client. There is also a security reason (benefit 1 below).

**Decision.**

1. **Two programs.**
   - The **Client program** (`vpn client/`, today's `smartvpn-engine`) runs on employee PCs. It enrolls, checks Cloud's signed configuration, builds the tunnel and reports status. Later it gets the Windows service, the link to the Client app, and DNS.
   - The **gateway program** (`vpn server/gateway/`, proposed name `smartvpn-gateway`) runs only on a host an administrator has made a gateway: a Local Server host or a dedicated Linux host. In Phase 1 it is the always-on peer that Clients connect to. It keeps a fixed WireGuard port, reports its endpoint to Cloud in a signed request (D-SVPN-018 point 6), and runs as a service that refreshes its configuration and removes the tunnel when the configuration expires or the device is revoked. Any reachable device does these things, including a Client PC whose router forwards a port, and the Windows Client service runs the same loop. So they stay in the shared code, and the gateway program uses them from there. Its own code starts in Phase 3 with the Connector: approved LAN routes, IP forwarding, firewall rules and route health.
2. **One shared core.** Everything both programs need exists once, in a shared Go module: WireGuard control, key storage, the Cloud client, signature and key set checks (D-SVPN-019), configuration checks and status. A fix there reaches both programs. Since 2026-12-25 the engine already keeps these packages together, in `vpn client/internal/core/` and `vpn client/internal/client/cloud/`, and a test fails if the core imports a role. Go does not let one module use another module's `internal` packages (checked on 2026-12-25), so that block moves out of `internal` into the shared module. Where the shared module lives is choice (a) below.
3. **Packaging for customers does not change.** Employees still install only the Client installer, and it does not contain the gateway program. The gateway program comes inside the Local Server package, for a Local Server host that is also the gateway, or an administrator installs it on a dedicated gateway host. No employee ever installs it.
4. **Authorization does not change.** Being a separate program authorizes nothing. The gateway program routes into a LAN only with signed, authorized configuration (T-28). The Connector stays off on a newly installed Local Server until an administrator authorizes a route. On a Local Server host, the gateway program runs as its own process with its own privileges, apart from the Local Server API (D-SVPN-012).
5. **Identity in Phase 1.** The gateway enrolls with Cloud as a device, with the same API and the same two key pairs (D-SVPN-016). A separate gateway identity (`CONNECTOR_ID`) comes with Connector enrollment in a later phase.
6. **`vpn server/` layout.** `vpn server/` holds the company-side software: the gateway program from Phase 3, and the Local Server's parts beside it from Phase 2 (for example `api/`, `dashboard/`, `deploy/`). This keeps the change-log entry of 2026-12-25 that `vpn server/` is the Local Server's folder.

**Benefits.**

1. **Employee PCs carry no gateway code at all.** Routing, forwarding and firewall code is not in the Client program, so neither a fault in the Client nor a forged configuration can switch it on there. Today only a configuration check prevents that (T-28).
2. The Linux gateway features (forwarding, firewall, route health) can grow without touching the Windows Client build, and the other way round.
3. The folders match how the product is explained: the client in `vpn client/`, the company side in `vpn server/`.

**Costs and risks.**

- **Two programs to build, test, sign and update.** Both must speak the same Cloud contract. One test run covers the shared core and both programs.
- **A one-time move of the engine's code.** The shared block (`internal/core/` and `internal/client/cloud/`) moves into the shared module, and the lab scripts, documents and build settings that name those paths change, including the linker setting for the development root key. This waits until the current Go Engine work (Slice 4 part 2) is finished, so the two do not collide.
- **Keeping them apart needs a check.** A test fails the build if the Client program ever includes a gateway-only package.
- **No gain in Phase 1.** Everything the gateway does in Phase 1 is shared with the Client (proposal point 1), so until Phase 3 the gateway program would have no code of its own and would do exactly what the Client program does. The benefits begin with the Connector in Phase 3. See choice (c).
- **Folder names with spaces** work with Go (checked on 2026-12-25), but every script and build file must quote them.

**What it changes, from the start of Phase 3.** Each item below carries a note pointing here, added on 2026-12-25. The wording before Phase 3 is unchanged.

- D-SVPN-004: the Connector is a capability of the gateway program, enabled only on an authorized gateway host, and never part of the Client program.
- D-SVPN-006: Go for the Client and gateway programs, over one shared Go core. Java Spring Boot for the Cloud and Local Server APIs is unchanged.
- D-SVPN-011: the customer installers are unchanged. "Connector and Relay are role-activated Go Engine capabilities" becomes "the Connector runs in the gateway program, which comes in the Local Server package or is installed by an administrator on a dedicated gateway host; the Client installer never contains it". The Relay is unchanged until Phase 4 decides whether it is a third program.
- [architecture.md](architecture.md) §2 and §14, and the roadmap's Phase 3 items.
- The `smart-vpn-builder` skill's standing rules 5 and 7 (section 2). The tables in its sections 3 and 6 still hold: both programs are Go, built on the Go Engine's shared core.

**Choices.**

- (a) **Where the shared core lives.** To be chosen by the user when the split starts. The options: a new top-level folder, named by the user, so neither program owns the shared code; or inside `vpn client/`, made public, so there is no new folder but the gateway program builds from the Client's folder.
- (b) **The program's name.** To be chosen when the split starts. `smartvpn-gateway` is proposed. "Server" alone would be confused with the Local Server.
- (c) **When to split.** Decided: at the start of Phase 3, when the first gateway-only code (the Connector) is written. Until then a gateway host runs the one engine, as today. Splitting right after Slice 4 part 2 was not chosen, because the gateway program would then have no code of its own.

**Not decided here:** whether the Relay becomes a third program (Phase 4); a Windows Server gateway; how the gateway program is packaged in the Local Server bundle (Phase 2).

## Proposed (awaiting approval)

None at present.

## Open implementation decisions

Do not silently decide these if they materially affect architecture or security:

- Who approves client/device enrollment (Local Server administrator, Cloud tenant administrator, or either according to tenant policy), and whether tenants without a Local Server (for example individuals and small businesses) are managed from Smart Axus Cloud. Answered for the MVP by D-SVPN-022: Cloud tenant administrators approve, and tenants without a Local Server are managed from Cloud.
- Approved scope of the command/configuration channel: which commands are allowed, who may issue them, and what is explicitly out of scope (for example remote desktop or shell access). Answered for the MVP by D-SVPN-028: no commands to employee PCs.
- Device key storage on Windows (the two-key design itself is D-SVPN-016). WireGuard needs the raw private key loaded into the tunnel driver, so the WireGuard key cannot stay inside a non-exportable hardware key; it has to be protected at rest instead (for example with DPAPI and a SYSTEM-only file permission). The identity key could be non-exportable (TPM or Windows CNG).
- Whether to add PostgreSQL row-level security in Smart Axus Cloud as a second barrier between tenants, behind the per-query tenant filter and its tests (raised in Phase 1 Slice 3; see [design/cloud-api-slice-3.md §9](design/cloud-api-slice-3.md#9-not-built-yet)).
- How a console user who loses their authenticator or password is recovered. Partly answered by D-SVPN-020: an owner resets another user of the tenant, and an operator resets a tenant's only owner with the `reset-user` command. Still open: how the operator checks who is asking before running it.
- Where console sessions are kept once Cloud runs more than one instance.
- Development and test environment (see `dev-environment.md`).
- Exact Cloud deployment topology and availability target.
- Local Server supported OS/version matrix and supported installation bundle. Answered for the MVP by D-SVPN-027: Docker Compose on Ubuntu Server LTS 24.04 and 26.04, x86-64 and arm64.
- Windows Client installer and WireGuard packaging approach.
- Whether the Local Server host runs the Connector module in the same process or in an isolated privileged process/service. From Phase 3 this is answered by D-SVPN-021 (the gateway program runs as its own process). Before Phase 3 no Connector runs.
- Authentication of ordinary users (employees using the Client) and whether single sign-on comes before Phase 5. Administrator sign-in is D-SVPN-015; device authentication is D-SVPN-016.
- Local Server certificate issuance and recovery model. Partly answered by D-SVPN-027 (a certificate made at installation, replaceable by the customer) and D-SVPN-024 (a replaced server registers again with a new code). Still open: certificates issued by Cloud.
- NAT traversal method and Relay protocol/deployment/capacity.
- DNS and split-DNS design.
- Local/cloud ownership for each synchronized object. Answered for the MVP objects by D-SVPN-025. Phase 3 objects (gateway requests, access rules) are designed in its plan.
- Local offline authorization duration and revocation behavior. Answered for the MVP by D-SVPN-026: 72 hours.
- Supported scale limits and licensing metrics.

## Change procedure

For a proposed change:

1. State current approved decision.
2. Explain why change is needed.
3. Describe migration and compatibility impact.
4. Identify security and operational risks.
5. Ask the user to approve before changing direction.
6. Record the approved decision here.

## Change log

- 2026-12-23: Register created in the repository from the skill's decision log (D-SVPN-001 to D-SVPN-011 and its open decisions). D-SVPN-012 proposed. Open decisions added: device key design, Cloud signing key storage, development and test environment.
- 2026-12-23: The skill moved into this repository, and this register became the only copy. Merged the user's updated skill decisions: D-SVPN-003, 004, 006 and 007 reworded for the packaging model; D-SVPN-011 (simple packaging, Go Engine roles) and D-SVPN-012 (internal processes and privilege isolation) added with their skill numbers. The naming decision moved from D-SVPN-011 to D-SVPN-013, and the separate-repository proposal from D-SVPN-012 to D-SVPN-014. Open decisions updated to match: "one installer or separate" removed (decided by D-SVPN-011); Connector process isolation on the Local Server host added; installation bundle and Relay capacity added to existing items.
- 2026-12-23: At the start of Phase 1 Slice 3 the user approved D-SVPN-014 (copy and adapt from Smart Shield), D-SVPN-015 (administrator sign-in with password and TOTP MFA) and D-SVPN-016 (separate device identity key). The open decisions on device key design and on authentication were narrowed to what is still undecided.
- 2026-12-24: Phase 1 Slice 3 API built. No decision changed. Three open decisions added from that work: row-level security, administrator recovery, and the session store. Two existing open decisions now block Slice 4's use of Cloud configuration: the overlay addressing plan, and where Cloud's signing keys live.
- 2026-12-24: Phase 1 Slice 3 admin web console built in `web-dashboard/`, on the API contract unchanged. No decision changed or added. It is the Cloud console only; whether the Local Server's dashboard later shares this codebase is still open ([architecture.md §14](architecture.md#14-repository-layout-proposed)).
- 2026-12-24: Phase 1 Slice 4 part 1 built: the Go Engine enrolls with Smart Axus Cloud ([design/client-slice-4.md](design/client-slice-4.md)). No decision changed or added. It implements D-SVPN-016 on Linux and macOS with files protected like the WireGuard key. The open decision on Windows key storage is untouched: the engine signs through an interface, so a non-exportable Windows identity key stays possible. The engine does not apply Cloud's configuration until the addressing-plan and signing-key decisions are made.
- 2026-12-25: D-SVPN-017 recorded from the user's instruction that the interfaces follow the UI sample `smart-vpn-ui 2/`. The Cloud console (`web-dashboard/`) was restyled to the sample's Cloud screen on the same API contract, with its rules and tests kept. It adds three free packages bundled into the console's own files: `lucide-react` (icons, ISC) and the Geist fonts (`@fontsource-variable/geist`, `geist-mono`, OFL-1.1). None of them is a hosted service. No other decision changed. Whether the Local Server's dashboard later shares this codebase is still open.
- 2026-12-25: D-SVPN-018 (tunnel addresses) and D-SVPN-019 (Cloud's signing keys) proposed at the user's request, then approved by the user the same day as written. The two open decisions they answered were removed from the open list. What is still open around them stays open: NAT traversal and the Relay, the offline-authorization duration (which sets how long a configuration lasts), TLS pinning (T-03) and update signing (T-18).
- 2026-12-25: The user renamed the Go Engine's folder from `go/` to `vpn client/`, and chose `vpn server/` for the Local Server package (Phase 2). These are folder names only: the engine is still one codebase with Client, Connector and Relay roles (D-SVPN-011), and the product names are unchanged. The repository layout in [architecture.md §14](architecture.md#14-repository-layout-proposed), the READMEs and the lab scripts were updated to match.
- 2026-12-25: D-SVPN-020 (console roles and console users) approved by the user from the options offered, and built in `cloud-api/` and `web-dashboard/` ([design](design/cloud-console-roles.md)). It changes one Slice 3 rule: the API's database role may now add console users and change their role and whether they are enabled (never tenants). Existing ADMIN accounts became OWNER. The open decision on administrator recovery was narrowed. No other decision changed, and none of the `smart-vpn-builder` skill's standing rules.
- 2026-12-25: D-SVPN-018 and D-SVPN-019 built on Cloud's side, in `cloud-api/` and `web-dashboard/` ([design §11](design/cloud-api-slice-3.md#11-signed-configuration-and-tunnel-addresses-d-svpn-018-d-svpn-019)). No decision changed. Choices made within them: an endpoint is an IP address and port only, never a host name, so Cloud never looks one up; a revoked device's address is given again only after 30 days and only when no never-used address is left; the key set file and the root's public key are settings, and Cloud refuses to start unless they agree with its key file. Not built yet: the key set in the enrollment answer (D-SVPN-019 point 4, agreed with the Go Engine work to leave for a later round), and the offline tool that signs key sets. None of the `smart-vpn-builder` skill's standing rules changed.
- 2026-12-25: D-SVPN-021 (a separate gateway program, built from `vpn server/gateway/`, sharing one Go core with the Client) proposed at the user's request. Not approved, and nothing is built on it. If approved, it changes D-SVPN-004, D-SVPN-006 and D-SVPN-011, and the `smart-vpn-builder` skill's standing rules on the one Go Engine need updating in the same change.
- 2026-12-25: At the user's request, the Go Engine's code in `vpn client/` was split into `internal/core/` (shared by every role: WireGuard control, keys, signatures, configuration checks, status) and `internal/client/` (the Client role: Smart Axus Cloud). It is still one program with role modules (D-SVPN-011); no decision changed. A test stops shared code from importing a role's code. The linker variable for the development root moved to `smartvpn/engine/internal/core/trust.devRootKey`. This layout does not depend on D-SVPN-021, which stays proposed. If D-SVPN-021 is approved, `internal/core/` and the Cloud client are what would move to the shared module.
- 2026-12-25: D-SVPN-021 approved by the user, with the split at the start of Phase 3: from then on the gateway (and the Connector) is its own Go program in `vpn server/gateway/`, over one Go core shared with the Client. Until Phase 3 the engine stays one program and nothing is built for the gateway program. Where the shared core lives and the program's name are chosen when the split starts. Notes added to D-SVPN-004, D-SVPN-006 and D-SVPN-011, to architecture.md §2 and §14, to the roadmap's Phase 3, and to the `smart-vpn-builder` skill's standing rules 5 and 7.
- 2026-12-25: The user chose Phases 1 to 3 as the MVP (recorded in the roadmap). D-SVPN-022 to D-SVPN-029, the Local Server's Phase 2 decisions, were proposed with [design/local-server-phase-2.md](design/local-server-phase-2.md) and approved by the user the same day as written. Two points were corrected when the approval was recorded, after review by the other sessions: the snapshot is paged (about 2,000 devices fill 1 MiB, not "many thousands"), and `server-snapshot` is a new key purpose next to the "Local Server credentials" purpose D-SVPN-019 foresaw. Six open decisions were answered for the MVP. None of the `smart-vpn-builder` skill's standing rules changed.
- 2026-12-25: At the user's request, the `smart-vpn-builder` skill's standing rule 1 (Local-First management) and section 10 (Local and cloud responsibility boundaries) were reworded to match D-SVPN-022. In the MVP Cloud approves, rejects and revokes devices and Local Servers, and the Local Server shows devices read-only, with local accounts (D-SVPN-023). Its authority covers its own accounts, its audit records and, from Phase 3, its own gateway's access rules (D-SVPN-025). Section 10 also notes D-SVPN-028 (no commands to employee PCs in the MVP). This corrects the previous entry: D-SVPN-022 did change a standing rule. No decision changed.
- 2026-12-25: D-SVPN-019 point 4 completed on Cloud's side: the device enrollment answer now carries the signed key set, the same one each configuration carries ([design §11](design/cloud-api-slice-3.md#the-key-set-at-enrollment-later-on-2026-12-25)). The Go Engine's check of it at enrollment is still to be built. No decision changed, and none of the `smart-vpn-builder` skill's standing rules.
- 2026-12-25: D-SVPN-019 point 4 completed on the Go Engine's side. `enroll` checks the key set in Cloud's answer against the built-in root and stores it as the device's first key set. If it fails, the enrollment record is kept and `enroll` exits refused. Two runs against the real Cloud API passed 37 of 37 ([client-slice-4.md §10.2](design/client-slice-4.md#102-the-key-set)). No decision changed, and none of the skill's standing rules.
