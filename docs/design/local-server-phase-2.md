# Smart VPN Local Server, Phase 2: plan and decisions needed

Status: **Approved** by the user on 2026-12-25: the decisions in section 3 (D-SVPN-022 to D-SVPN-029) as written, with the two corrections noted in D-SVPN-025. Slice 2.1 met its criteria on 2026-12-25 ([results](../acceptance/phase-2.md#slice-21-results-2026-12-25)); its contract is in section 4.1. Slice 2.2 is in progress: section 4.2. It is part of the MVP the user chose on 2026-12-25: Phases 1 to 3 ([roadmap](../roadmap.md)). The code goes in `vpn server/` (D-SVPN-021). Phase 3, the gateway program and the Connector, gets its own plan when Phase 2 is done (section 8).

## 1. What the Local Server does in the MVP

The Local Server is the package a company installs on its own server or always-on PC. In the MVP its administrator can:

1. **Register the server** with a one-time code from Smart Axus Cloud, then wait while a Cloud administrator approves it (the sample's Setup screen).
2. **Sign in locally**, also when the Internet is down.
3. **See the company's devices**: name, status, tunnel address, how each one is reached and its last contact. The list comes from Cloud and stays readable during an outage, marked as a saved copy with its age.
4. **See Cloud sync**: when the server last spoke to Cloud, what it is waiting to send, and that a removal always wins.
5. **Read a local audit log** of everything done on the server.
6. **See an overview**: Cloud reachable or not, the server's own health (CPU, memory, disk, database), and what needs attention.
7. **Install, upgrade, back up, restore and uninstall** the package with documented commands (a Phase 2 exit criterion).

The LAN gateway and Access pages of the sample come in Phase 3. In Phase 2 the gateway stays off (D-SVPN-011), and the dashboard says so.

What the Local Server does **not** do in the MVP: approve devices (section 3, D-SVPN-022), send commands to employee PCs (D-SVPN-028), or take over any PC.

## 2. How it fits together

```mermaid
flowchart LR
  subgraph Company["Company network"]
    Admin["Local administrator (browser, LAN)"]
    subgraph LS["Local Server package (Docker Compose)"]
      API["api: Spring Boot, serves the dashboard"]
      DB[("db: PostgreSQL")]
    end
  end
  Cloud["Smart Axus Cloud"]
  Admin -->|"HTTPS, LAN only"| API
  API --- DB
  API -->|"TLS: signed requests, signed snapshot, events"| Cloud
```

- The Local Server talks to Cloud **only outward**, over HTTPS. Cloud never connects in, so no port opens on the company's firewall for this.
- Its requests to Cloud are signed with its own identity key, like a device's (D-SVPN-024).
- What it receives from Cloud is signed by Cloud and checked against the root key built into the Local Server, as the Go Engine does (D-SVPN-019 point 2).

## 3. Decisions needed before building

Each one answers an open decision in [decisions.md](../decisions.md#open-implementation-decisions), fully or for the MVP only. Each has a recommendation and the alternatives considered.

### D-SVPN-022: who approves devices and Local Servers

**Recommendation.** Smart Axus Cloud's tenant administrators (Owner and Administrator, D-SVPN-020) approve, reject and revoke both devices and Local Servers, in the Cloud console, as they approve devices today. The Local Server shows devices read-only, with a link to Cloud. A tenant without a Local Server is managed fully from Cloud.

In Phase 2 an approved Local Server can only read its tenant's device list and send its own audit records. Which role may later authorize a gateway into an office network, possibly Owner only or with a fresh authenticator code (T-20), is a Phase 3 decision.

**Why.** A device's configuration is signed by Cloud (D-SVPN-019), so an approval only takes effect through Cloud anyway. One place that approves means no conflicts between two copies, and nothing to merge after an outage. It is also what Slice 3 built and what the UI sample shows.

| Alternative | Why not now |
|---|---|
| Local administrators approve devices on the Local Server | Two places that approve, with conflicts to resolve after outages. An approval made offline still cannot reach the device until Cloud signs its configuration |
| Tenant policy chooses Cloud or Local | Both paths have to be built and tested. Can come after the MVP |

### D-SVPN-023: how local administrators sign in

**Recommendation.** The Local Server has its own administrator accounts in its own database: a password (hashed with bcrypt, as Cloud does) plus a required authenticator code (TOTP), with server-side sessions. It is the same design as Cloud's (D-SVPN-015), so sign-in works without the Internet. The first account is made by a command run on the server, which prints a temporary password once. The roles are those of D-SVPN-020: Owner, Administrator, Auditor and Viewer, held separately from Cloud's. Each name means on the Local Server what it means in Cloud's matrix ([cloud-console-roles.md §2](cloud-console-roles.md)), applied to the Local Server's pages, so people are not confused.

| Alternative | Why not now |
|---|---|
| Sign in with Cloud accounts | Fails during an Internet outage, which breaks the Local-First promise |
| Cloud accounts, checked against a saved copy when offline | Keeps copies of Cloud's sign-in secrets on every Local Server, and is more complex to build and secure |

### D-SVPN-024: the Local Server's identity and registration

**Recommendation.**

1. The Local Server makes an Ed25519 identity key at installation. The private key stays in a file only the service can read; only the public key is sent (D-SVPN-016's rule, applied to servers).
2. A Cloud Owner or Administrator makes a one-time **server code** in the console, a new kind next to device codes. It is short-lived, works once and is stored only as a hash, like device codes (T-01).
3. The Local Server registers with the code and a signed proof. It then waits until a Cloud administrator approves it on a new **Servers** page in the console (the sample's Cloud screen has one). Its later requests are signed per request, like a device's, with its own token type, so a server token can never be used as a device token.
4. It gets a `SERVER_ID`. A tenant may have several Local Servers, for example one per office.
5. A replaced or lost server is revoked in Cloud, and the new one registers with a new code. A server's keys are never copied to another machine, because that would make two servers with one identity (T-02).

### D-SVPN-025: what is synchronized, and who owns it

**Recommendation.** Each object has exactly one owner, and only the owner changes it.

| Object | Owner | How it travels |
|---|---|---|
| Devices: name, status, tunnel address, endpoint, last contact, public keys | Cloud | In a **snapshot**: the tenant's whole device list, signed by Cloud, with a version that only rises and an expiry. The Local Server asks for it every minute and keeps the newest one it has verified |
| Connections between devices | Cloud | In the same snapshot |
| Local audit records | Local Server | As **events**, each with a stable ID, sent in order and retried with growing waits until Cloud confirms them. Cloud stores each event ID once, so a retry never makes a duplicate |
| Gateway requests and access rules | Local Server (Phase 3) | As events, designed in the Phase 3 plan |

**Why a snapshot for Cloud's data.** A full signed list is simple to check and needs no merging. A missed update cannot leave a hole, because the next snapshot replaces the whole list. Revocation wins automatically: an older snapshot is refused, so a stale copy can never bring back a revoked device (T-04, T-09).

Corrections made when the approval was recorded, after review by the other sessions:

- **Size.** One device entry is about 470 bytes once signed, so about 2,000 devices fill 1 MiB, while a tenant may have up to 65,279. The snapshot is therefore paged from the start: each page is signed and carries the snapshot's version, and the Local Server switches to a new version only when it holds every page of it.
- **Version.** Cloud's configuration version rises with every request, even when nothing changed. The snapshot's version instead rises only when the tenant's devices or connections change. When nothing changed, Cloud answers with a small signed "still current" statement for that version, so a quiet tenant does not resend its whole list every minute. The exact form is designed in slice 2.2.
- **Key purpose.** `server-snapshot` is a new online-key purpose in the key set. D-SVPN-019 point 3 had foreseen a purpose named "Local Server credentials" for Phase 2; that purpose stays reserved for credentials. Readers that do not know a purpose keep the key but never use it, so this breaks neither the Go Engine nor Cloud.

### D-SVPN-026: how long things work without Cloud

**Recommendation.** **72 hours** for both of these:

- **Device configurations.** Cloud's existing setting `config-lifetime` goes from 24 to 72 hours. The Go Engine already accepts up to 7 days, so no engine change is needed.
- **The Local Server's snapshot.** For 72 hours after it was signed it counts as current. After that, the Local Server still shows the saved list, but marks every device as "status unknown: Cloud not reached for more than 3 days".

What this means in practice:

- A weekend Internet outage does not break tunnels that were already working, where the network allows.
- A device revoked in Cloud loses access at its next refresh, within minutes, when it can reach Cloud. A device that cannot reach Cloud, or blocks it, keeps its last configuration for at most 72 hours, three times today's 24 (T-04, T-09). Its peers drop it as soon as they get new configurations from Cloud.
- A configuration never outlasts the key that signed it, so near a signing key's end it lasts less than 72 hours.
- The change itself is one setting in Cloud's `application.yml`. The Go Engine needs no change (checked by the Client session); two texts that say "24 hours" get a one-line update.
- In Phase 3, a local administrator can also remove a device's access at the gateway immediately, even offline.

| Alternative | Trade-off |
|---|---|
| 24 hours (today) | Stricter for revoked devices, but every tunnel stops after a one-day outage |
| 7 days | Survives longer outages, but a lost laptop that is kept away from Cloud keeps access for a week |

### D-SVPN-027: the installation bundle, supported systems and the folder layout

**Recommendation.**

1. **Docker Compose** (Docker Engine, free) on **Ubuntu Server LTS** (24.04 and 26.04), on x86-64 and arm64. Other systems, such as Windows Server, after the MVP.
2. **Two containers.** `api` is the Spring Boot API, which also serves the dashboard's built files, so there is one address and one certificate. `db` is PostgreSQL 17. The data and the keys live in separate named volumes, so a backup can include the database without the keys (D-SVPN-024 point 5).
3. **The dashboard uses HTTPS on the company network only.** Installation makes a certificate and shows its fingerprint, so the first visit can be checked; the customer may replace it with their own. Installation binds the dashboard to one LAN address chosen by the administrator, never to every address. Making it reachable from the Internet needs a deliberate change with a warning (T-11).
4. **The gateway program runs on the host, not in a container** (Phase 3). It needs the host's network and kernel WireGuard.
5. **Commands:** `install`, `upgrade`, `backup`, `restore`, `uninstall` and `status` in one script, each documented and tested (a Phase 2 exit criterion).
6. **Folders inside `vpn server/`:** `api/` (Spring Boot), `dashboard/` (React), `deploy/` (the bundle and its script), and later `gateway/` (Phase 3, D-SVPN-021). D-SVPN-021 already named these as examples.
7. **Testing on this Mac:** inside a Multipass Ubuntu VM with Docker installed in the VM. Nothing is installed on the Mac itself.

| Alternative | Why not now |
|---|---|
| Native packages (`.deb` with systemd, no Docker) | Fewer moving parts at runtime, but installing and upgrading PostgreSQL on customer machines becomes our problem |
| Kubernetes | Far too heavy for a single company server |

### D-SVPN-028: the command channel in the MVP

**Recommendation.** No commands to employee PCs at all in the MVP: no remote control, no shell, no file transfer and no settings changes. Only configuration travels: Cloud to devices (signed configurations), Cloud to Local Server (signed snapshots), and in Phase 3 Local Server to its gateway, on the same machine. This settles the open decision on the command channel's scope for the MVP. A command channel after the MVP would need its own decision (T-21).

### D-SVPN-029: the Local Server dashboard's code

**Recommendation.** Its own React project in `vpn server/dashboard/`, following the sample's server screen (D-SVPN-017). UI building blocks are copied from `web-dashboard/` and adapted, not shared as a package. The Cloud console and the Local Server dashboard are released separately and can change apart. This settles the open question in [architecture.md §14](../architecture.md#14-repository-layout-proposed).

| Alternative | Why not now |
|---|---|
| One codebase with two apps | Shared parts save copying, but every Cloud console change then risks the Local Server, and the two release at different times |

## 4. Slices

Each slice is built, tested and recorded before the next starts. Acceptance criteria will be written in `docs/acceptance/phase-2.md`, in the style of Phase 1.

| Slice | What it delivers | Parts touched |
|---|---|---|
| 2.1 Foundation and registration | The Local Server API with its database, local sign-in (D-SVPN-023), its identity key, and registration with a server code (D-SVPN-024). In Cloud: server codes, the servers table, server requests and approval, and the console's Servers page | `vpn server/api/`, `cloud-api/`, `web-dashboard/` |
| 2.2 Device list from Cloud | The signed snapshot (D-SVPN-025) with the new key purpose, checked against the built-in root, kept and shown with its age. Outage behavior for the list (D-SVPN-026) | `vpn server/api/`, `cloud-api/` |
| 2.3 Local dashboard | Setup, Overview, Devices, Cloud sync and Local audit pages, following the sample's server screen | `vpn server/dashboard/` |
| 2.4 Events to Cloud | Local audit records sent to Cloud as events: in order, retried, and never duplicated after an outage | `vpn server/api/`, `cloud-api/` |
| 2.5 Bundle and lifecycle | Docker Compose bundle and the install, upgrade, backup, restore and uninstall commands, tested in a VM. The simulated Cloud outage and the Phase 2 exit criteria | `vpn server/deploy/`, lab |

### 4.1 Slice 2.1 contract

The acceptance criteria are in [acceptance/phase-2.md](../acceptance/phase-2.md#slice-21-foundation-and-registration).

**Server codes (Cloud console).** `POST /api/v1/enrollment-codes` takes an optional `kind`: `DEVICE` (the default, so existing callers are unchanged) or `SERVER`. The answer and the code list carry `kind`. A server code has a device code's rules: single use, 15 minutes, bound to the tenant, shown once, stored as a SHA-256 hash (T-01). The database refuses a device row that points at a server code and a server row that points at a device code (V4). A code of the wrong kind is refused with the same answer as a wrong code, stays unused, and is audited as `code_wrong_kind`.

**Registration (Local Server to Cloud).** `POST /api/server/v1/register`, open like device enrollment:

| Field | Value |
|---|---|
| `code` | The server code, as shown or without dashes |
| `serverName` | 1 to 63 letters, digits, spaces, `.`, `_` or `-`, starting with a letter or digit |
| `identityPublicKey` | The Ed25519 public key: standard Base64 of the raw 32 bytes |
| `timestamp` | The Local Server's time, ISO 8601; at most 10 minutes from Cloud's |
| `proof` | Ed25519 signature, Base64url without padding, over these lines joined by line feeds: `smartvpn-server-register-v1`, the code normalized (upper case, no dashes), `identityPublicKey`, `serverName`, `timestamp` |

Any other field is refused, so there is no field for a private key. The answer is `201 {serverId, tenantId, status: "PENDING", identityKeyId}`; `identityKeyId` is the Base64url SHA-256 of the raw public key. Refusals: `400 bad_request`, `400 invalid_proof`, `400 timestamp_out_of_range`, `403 invalid_enrollment_code` (one answer for a wrong, used, expired, revoked or device code, or a suspended tenant), `409 identity_key_in_use` (the key belongs to a server or a device already), `429` after 10 failures from one address in 10 minutes. That counter is shared with device enrollment, because both guess at the same codes.

**Signed requests (Local Server to Cloud).** Every later request carries `Authorization: Bearer <token>`, a compact JWS the Local Server signs with its identity key for that one request:

- header exactly `alg` EdDSA, `typ` `svpn-server+jwt`, `kid` the identity key ID;
- claims `sub` (equal to `kid`), `aud` `smartvpn-server-api`, `iat`, `exp` (at most 5 minutes after `iat`; 2 minutes of clock difference allowed), `htm` and `htu` (this request's method and path), `jti` (unique, at most 64 characters).

The device API refuses server tokens and the server API refuses device tokens: the types and audiences differ, and each looks keys up only in its own table. Refusals are `401` with `invalid_token`, `token_expired`, `token_replayed`, `server_revoked`, `server_rejected` or `tenant_suspended`.

`GET /api/server/v1/status` answers `{serverId, tenantId, name, status}`, also while the server is pending. It is the only signed endpoint in slice 2.1; slice 2.2 adds the snapshot.

**Approval (Cloud console).** `GET /api/v1/servers` (optional `?status=`), `GET /api/v1/servers/{id}`, and `POST /api/v1/servers/{id}/approve`, `/reject` and `/revoke`. Reading needs `SERVERS_READ` (all four roles); deciding needs `SERVERS_MANAGE` (Owner and Administrator, D-SVPN-022). A server moves only PENDING to APPROVED or REJECTED, and APPROVED to REVOKED. There is no way back: the database refuses it. A server of another tenant is "not found". Every decision and every refusal is audited, with the server as actor for its own registration.

**The Local Server's side.**

- *Identity key.* Made at first start if there is none: Ed25519, PKCS#8 PEM, in a file with mode 600 inside a folder with mode 700, both owned by the service's user. At every start the server refuses a key file that is a symbolic link, belongs to another user, or can be read by anyone else, and stops rather than use it. The private key never leaves that file: not in the database, logs, API answers or backups of the database volume.
- *Cloud address.* Set at installation (`SMARTVPN_CLOUD_URL`), not typed in the dashboard. HTTPS only. Plain HTTP is accepted only to a loopback address, for development. Redirects are not followed, and every request has a time limit.
- *Local API.* `GET /api/v1/registration` (`SERVER_READ`) shows the state: not registered, pending, approved, rejected or revoked, with the server and tenant IDs, the key ID, the last check with Cloud and, if that failed, why. `POST /api/v1/registration {code, serverName}` (`SERVER_MANAGE`) registers. It is refused while a registration exists. `POST /api/v1/registration/reset` (`SERVER_MANAGE`) is allowed only after a rejection or revocation. It makes a new identity key and clears the registration, because Cloud never accepts the old key again (D-SVPN-024 point 5).
- *Status.* While pending or approved, the server asks Cloud for its status every minute. A status change is saved and audited. If Cloud cannot be reached, the last known status stays and the failure is shown. That is not a revocation: only Cloud's signed answer changes the status.
- *Never stored or logged:* the code, the proof, tokens, passwords and the private key.

Local audit actions: `IDENTITY_CREATED`, `REGISTRATION_REQUESTED`, `REGISTRATION_STATUS_CHANGED`, `REGISTRATION_RESET`, plus the sign-in actions of D-SVPN-023.

### 4.2 Slice 2.2 contract

*Cloud's half, written by the Cloud work on 2026-12-25 and agreed the same day with the Local Server work, which asked for five changes (the answer-size limit, one version per tenant at a time, the database guard, the refetch cost, and the order of the version checks). The Local Server's half (fetching, checking, keeping and showing the list) is added by the Local Server work.*

**What Cloud sends.** The tenant's whole device and connection list, the *snapshot*, cut into pages. Each page is signed on its own.

- **Devices:** every device of the tenant in every status (PENDING, APPROVED, REJECTED, REVOKED), so a revoked device shows as revoked. Fields: `id`, `name`, `status`, `tunnelAddress` (null until approval), `endpoint` (null when the device gave none), `lastSeenAt` (null if never; rounded down to the quarter hour, see *Version*), `identityKeyId` and `wireguardPublicKey`. Public keys only, and nothing else about the device.
- **Connections:** the tenant's ACTIVE connections, with `id`, `deviceA` and `deviceB` (device IDs, `deviceA` lower, as Cloud stores them) and `createdAt`. Removed connections are left out: a connection missing from the newest snapshot is not allowed.
- **Order:** devices by ID and connections by ID, so the same content always gives the same pages.

**Version.** Each tenant's snapshot has a version that rises only when the content above changes. Cloud works it out when a Local Server asks. It builds the content and, if that differs from the newest content it stored, stores it as a new version. So a version always means the same content, whoever asks and whenever.

- A new version's number is Cloud's clock in whole seconds since 1970, or one more than the newest version if that is not higher. Numbers therefore keep rising even after Cloud's database is restored from a backup, as long as Cloud's clock is right.
- If a Local Server holds a version Cloud no longer has (after such a restore), Cloud stores the current content as a new version numbered above it.
- The order of the checks in `since/{version}`: a version not higher than Cloud's newest is never refused, whatever the clock says, because "newest plus one" can briefly run ahead of the clock. Only a version higher than Cloud's newest is checked against the clock. If it is more than one minute ahead, Cloud refuses it with `409 snapshot_version_unknown`. Otherwise Cloud overtakes it as above.
- `lastSeenAt` is rounded down to the quarter hour. Cloud writes a device's last contact up to once a minute, so exact times would make a new version almost every minute and a quiet tenant would never be quiet.
- Cloud keeps the two newest versions of each tenant. A Local Server that is fetching one version's pages when the next version appears can still finish.
- Building the content, comparing it and storing a new version is one transaction, serialized per tenant: it takes a lock for that tenant first (a PostgreSQL advisory lock, as address allocation does, because the API may not lock rows of the tenants table). So when several Local Servers of one tenant, or two requests from one, arrive together after a change, they make exactly one new version, and all of them get it.

**Pages.** Each page holds at most 1,000 devices and 1,000 connections. Page 1 has devices 1 to 1,000 and connections 1 to 1,000, and so on. `pageCount` is the larger of the two counts divided by 1,000, rounded up, and at least 1, so a tenant with nothing has one page with empty lists. A worst-case answer body, the whole `{"keySet": …, "snapshot": …}` with a full page of 63-character names and the longest endpoints, is under 1 MiB (1,048,576 bytes), and a test checks this. Base64url makes the signed page about a third larger than its JSON. The Local Server refuses a snapshot answer larger than 1 MiB. If 1,000 devices and 1,000 connections ever do not fit, the page size goes down; the Local Server's limit stays. 65,279 devices, the most a tenant's block holds, make 66 pages.

**Calls.** All three need a server token (section 4.1) from an APPROVED server. The tenant and the server come only from the token. A PENDING server gets `403 server_not_approved`, and a rejected, revoked or suspended one is refused by the token check, as in 4.1. Every parameter is in the path, so the token's `htu` covers it; query strings are not signed.

| Call | Answer |
|---|---|
| `GET /api/server/v1/snapshot` | Page 1 of the current version |
| `GET /api/server/v1/snapshot/since/{version}` | If `{version}` is the current version: a *still current* statement for it. If it is older: page 1 of the current version. If it is newer than any version Cloud has: see *Version* |
| `GET /api/server/v1/snapshot/{version}/pages/{page}` | That page, if Cloud still keeps that version (otherwise `409 snapshot_version_gone`: start again with the first call) and the page exists (otherwise `404 page_not_found`) |

Every answer is `200 {"keySet": "<JWS>", "snapshot": "<JWS>"}` with `Cache-Control: no-store`. `keySet` is the same signed key set a device gets. A version or page that is not a positive whole number gets `400 bad_request`.

**A page** is a JWS of type `svpn-snapshot+jws`:

```json
{"snapshotVersion": 1798184400, "page": 1, "pageCount": 2, "tenantId": "…", "serverId": "…",
 "issuedAt": "2026-12-25T07:40:00Z", "expiresAt": "2026-12-28T07:40:00Z",
 "devices": [{"id": "…", "name": "SALES-LAPTOP", "status": "APPROVED", "tunnelAddress": "100.97.1.0",
              "endpoint": null, "lastSeenAt": "2026-12-25T07:30:00Z",
              "identityKeyId": "…", "wireguardPublicKey": "<standard Base64, 44 characters>"}],
 "connections": [{"id": "…", "deviceA": "…", "deviceB": "…", "createdAt": "2026-12-25T06:00:00Z"}]}
```

**A still current statement** is a JWS of type `svpn-snapshot-current+jws` with exactly `snapshotVersion`, `pageCount`, `tenantId`, `serverId`, `issuedAt` and `expiresAt`. It says that this version was still Cloud's newest at `issuedAt`.

- `serverId` binds each page and statement to the server that asked, and a Local Server accepts only its own.
- Exactly the fields shown. Times are RFC 3339 in whole seconds. The header is exactly `alg`, `typ` and `kid`, as for device configurations ([Cloud design §11](cloud-api-slice-3.md#what-a-device-receives)).
- `expiresAt` is `issuedAt` plus `smartvpn.signing.snapshot-lifetime` (72 hours by default, D-SVPN-026; at most 7 days), but never after the signing key's end. If that leaves no time, the answer is `503 snapshot_signing_unavailable`.

**Signing key.** A separate online key with the purpose `server-snapshot`, in its own file (`smartvpn.signing.snapshot-key-file`) and listed in the same key set. The "Local Server credentials" purpose that D-SVPN-019 foresaw stays reserved.

- Cloud never signs a snapshot with the device-configuration key or a configuration with the snapshot key. A device given a snapshot page as its configuration refuses it, both by its type and by its key's purpose.
- The snapshot key is optional at startup, so a Cloud with no Local Servers needs none. Without it, the three calls answer `503 snapshot_signing_unavailable`.
- When it is set, Cloud refuses to start unless the key set lists it for `server-snapshot`, it is valid now, and its file passes the same checks as the configuration key's file (owner-only, not a symbolic link).

**Not audited.** A Local Server asks every minute, so fetches are not audited, just as device configuration fetches are not. The server's last contact is updated as in 4.1. A new version needs no audit record of its own: the device and connection changes behind it are already audited.

**Database (V5).** `server_snapshots`: one row per tenant and version (its primary key, so unique), with the content's SHA-256, the page count, the device and connection counts and when it was made. `server_snapshot_pages`: one row per page with that page's lists as JSON, deleted with its version. A page is read on its own, without loading the rest of a large tenant's list. The API's database role may read, add and delete rows of both, and nothing else. A trigger refuses a version that is not higher than the tenant's newest, as V4 guards servers, and stored versions and pages cannot change.

**Cloud tests.**

- An approved server gets pages that verify against the key set with a `server-snapshot` key, in the exact form above. A device-configuration key never signs one.
- A pending server gets `403`. A device token, and a server token for a different path or method, get `401`.
- Every device status is included and removed connections are left out. A server never sees another tenant's devices or connections (`TenantIsolationTest`, with a `NO_TENANT_INPUT` entry for each call and a real cross-tenant check).
- When nothing changed, the version stays the same and `since` answers *still current*. The version rises after an approval, a revocation, an endpoint change and a connection change. Last contact within the same quarter hour does not change it.
- A version is kept while the next one appears, and is gone after two newer ones. A version far ahead of Cloud's clock is refused, one Cloud no longer has is overtaken, and one Cloud has is never refused, even when it is ahead of the clock.
- Two requests at the same moment after a change make exactly one new version, and both get it.
- A worst-case answer body is under 1 MiB (1,048,576 bytes), and the pages of 65,279 devices number 66.
- The lifetime is 72 hours and never past the key's end. The snapshot key's startup checks work.
- `DatabaseRulesTest` (the new table's rights, and the trigger refusing a version that is not higher) and `LogSecretsTest` (no token in the logs).

**Known limits.**

- One tenant with 65,279 devices means about 66 pages, roughly 35 MiB, at every change. That is enough for the MVP. The scale limits are still an open decision.
- With `lastSeenAt` in the content, a tenant with active devices gets a new version about every quarter hour, and every Local Server then fetches all the pages again. For the largest tenant that is about 35 MiB every 15 minutes. Acceptable for the MVP.
- The quarter-hour rounding means a Local Server's "last seen" can be up to about 16 minutes old. It never says whether a tunnel is up.

#### The Local Server's half

*Written by the Local Server work on 2026-12-25, after Cloud's half above was reviewed.*

**Trust.** What Cloud sends is checked against root keys built into the Local Server, as the Go Engine does (D-SVPN-019 point 2). Nothing is trusted on first use.

- A release build trusts only the root keys listed inside the jar (`trust/release-roots.txt`). The list is empty until the root key ceremony of D-SVPN-019, so until then a release build accepts no device list.
- A development or test build also trusts one development root, from `SMARTVPN_DEV_ROOT_PUBLIC_KEY`: the 43-character Base64url key that Cloud's `LocalDevServer` writes to `target/dev-signing/root.pub`.
- Whether the jar is a release build is fixed when it is built (`./mvnw -Dsmartvpn.release=true package`). A release build refuses to start when `SMARTVPN_DEV_ROOT_PUBLIC_KEY` is set.
- With no root key at all, registration still works, but no device list is accepted (`lastError` `no_root_key`).

**Key set.** The key set in each answer must be signed by a built-in root and have exactly the fields Cloud writes. The Local Server keeps the newest one it has verified, never accepts an older version, and refuses a different key set under the same version. Pages and statements are checked with a key that the newest key set lists for `server-snapshot`. That key must be valid now (allowing 10 minutes of clock difference, as the Go Engine does), and the header must be exactly `alg`, `typ` and `kid`.

**Fetching.** It runs right after the status check every minute (`smartvpn.local.cloud.status-interval`), and only while the registration is APPROVED.

1. With no list, it asks `GET /snapshot`. Holding version *v*, it asks `GET /snapshot/since/{v}`.
2. A *still current* statement must be for *v*, with the same page count, this server and this tenant. The list then counts as current until the later of the time it had and the statement's `expiresAt`.
3. Page 1 of a version *w* must have *w* higher than *v*. The Local Server then fetches pages 2 to `pageCount` of *w*. Every page must have:
   - this server's `serverId` and the registration's `tenantId`;
   - version *w*, the page number asked and the same `pageCount`;
   - an `expiresAt` still ahead;
   - at most 1,000 devices and 1,000 connections, and no device or connection ID seen before in this version;
   - connections between devices of the list.
4. Only when every page has passed is the stored list replaced, in one transaction. It is then current until the earliest `expiresAt` of its pages.
5. If a version is gone (`409 snapshot_version_gone`), it starts again at the next check. Any other failure leaves the stored list exactly as it was and records a short error word, as the status check does. An answer over 1 MiB is refused without being read further.

**Current or not.** The list is current while its time has not passed and the registration is APPROVED. When it is not current, the API still shows the saved list, but every device's `status` reads `UNKNOWN`, with Cloud's last known status beside it, and the list says why:

- `expired`: Cloud not reached for more than 3 days (D-SVPN-026);
- `server_not_approved`: the registration is pending, rejected or revoked.

A reset deletes the saved list, because the next registration may be in another tenant. The key set stays, because it is the same for every tenant.

**Local API.**

| Call | Permission | Answer |
|---|---|---|
| `GET /api/v1/device-list` | `DEVICES_READ` | The list's state: `version`, `pageCount`, `deviceCount`, `connectionCount`, `receivedAt`, `currentUntil`, `current`, `notCurrentReason`, `lastAttemptAt`, `lastContactAt`, `lastError`, `keySetVersion` |
| `GET /api/v1/devices?limit=&after=` | `DEVICES_READ` | Devices in ID order, at most 500 per call, with Cloud's eight fields, `status` (`UNKNOWN` when the list is not current) and `lastKnownStatus` |
| `GET /api/v1/connections?limit=&after=` | `DEVICES_READ` | Active connections in ID order, at most 500 per call |
| `POST /api/v1/device-list/check` | `SERVER_MANAGE` | Fetch now instead of waiting for the next minute |

**Audit.** Routine fetches and new versions are not audited: Cloud audits the changes behind them. Two things are audited, because each means something needs attention:

- a refused key set or list (`DEVICE_LIST_REFUSED`, with the reason, for example a signature that does not verify, an older version, or another server's page);
- the list ceasing to be current (`DEVICE_LIST_NOT_CURRENT`, once each time, with the reason).

**Database (Local Server V3).**

- `key_sets`: version, the JWS, issued and received times. Versions only rise.
- `device_list`: one row with version, page count, counts, received time, current-until time, last attempt, last contact and last error. Its version only rises until a reset deletes it.
- `device_list_devices` and `device_list_connections`: the list's content.
- The API's role may read, add and delete these rows, and may update only the state columns. Triggers enforce the rising versions.

**Tests.** The stand-in Cloud signs with a test root and key set. Checked:

- A list is accepted, and a still-current statement extends it.
- Refused, each leaving the saved list unchanged: a wrong type; a key not listed for `server-snapshot`; a key set not signed by a built-in root; an older key set; an older version; another server's or another tenant's page; a page of another version mixed in; a missing page; an answer over 1 MiB; unknown fields.
- Past its time, or once the server is revoked, every device shows `UNKNOWN`. A reset deletes the list.
- A release build refuses the development root.
- `PermissionTest`, `DatabaseRulesTest` and `LogSecretsTest` cover the new endpoints and tables.
- An end-to-end run against Cloud's `LocalDevServer` closes the slice.

## 5. Cloud work this needs

Slices 2.1, 2.2 and 2.4 change Smart Axus Cloud: new tables and migrations, server requests, the snapshot, event intake and a console page. Other sessions are working in `cloud-api/` and `web-dashboard/`. Before each slice, this session agrees with them who changes which files and which migration numbers are free.

## 6. Test environment

- The API and its tests need nothing new: Java 21 and the embedded PostgreSQL 17 that Cloud's tests already use.
- The dashboard needs nothing new: Node 22.
- The bundle (slice 2.5) needs Docker. The plan is to install Docker Engine inside a Multipass Ubuntu VM, with the user's approval at that point, rather than on the Mac.

## 7. Risks

- **Phase 1 is not finished.** The Windows Client still needs a Windows x64 test machine. Phase 2 does not depend on it, but the MVP cannot be tested end to end without it.
- **Several sessions edit Cloud at once.** Migration numbers and shared files must be agreed before each slice (section 5).
- **72 hours offline** is a deliberate trade-off between resilience and how fast a revocation reaches an unreachable device (D-SVPN-026).
- **Snapshot paging** adds work to slice 2.2, and the MVP's scale limits are still an open decision.

## 8. After Phase 2: Phase 3 in outline

The MVP's last phase, planned in detail when Phase 2 is done:

1. Split the gateway program into `vpn server/gateway/` (D-SVPN-021), after the user chooses where the shared core lives and the program's name.
2. A gateway request on the Local Server (office range and checks), authorized by a Cloud administrator. Who authorizes is a Phase 3 decision.
3. The Connector: approved routes in the devices' signed configurations, IP forwarding, firewall rules that allow only approved destinations (T-14), CIDR overlap checks (T-15), and a return route or address translation.
4. Access rules on the Local Server, enforced at the gateway, removable offline.
5. Route health, and withdrawal when the gateway fails.
6. Decisions still open for Phase 3: DNS and split DNS (T-16), and whether NAT traversal and the Relay are part of the MVP. Without them, remote access needs the gateway to be reachable, for example through a port forward on the office router.
