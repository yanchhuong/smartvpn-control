# Smart VPN Local Server API

The API of the Smart VPN Local Server package: what one company installs on its own server or always-on PC, so its administrators can manage Smart VPN locally, also while the Internet is down (Local-First). The plan is [docs/design/local-server-phase-2.md](../../docs/design/local-server-phase-2.md).

Status: **skeleton** for Phase 2 slice 2.1. It holds local sign-in (D-SVPN-023), the Local Server's own users with four roles, the local audit log, the database with its limited role, and the operator commands. It does not talk to Smart Axus Cloud yet (see "Not built yet").

Java 21, Spring Boot 4.2, PostgreSQL 17. Built from the foundation of the Cloud API in [cloud-api/](../../cloud-api), adapted for one company: there are no tenants.

## Build and test

From this folder:

```sh
./mvnw -B test          # all tests; they start their own PostgreSQL 17, no Docker needed
./mvnw -B package       # the runnable jar: target/local-server-api-0.1.0-SNAPSHOT.jar
```

Add `-o` to work offline once the libraries are in `~/.m2`.

The tests run against a real PostgreSQL that they start themselves, prepared the same way as a deployment: the `migrate` step runs as the schema owner, and the application under test connects as the limited role. That test database trusts local connections, so the tests prove what each role may do, not that its password is checked. Each test starts from an empty user table, as on a newly installed server. The audit log is append-only, even for the schema owner, so it is never emptied: tests look only at their own lines.

## Run locally (development)

```sh
SMARTVPN_DEV_OWNER_EMAIL=you@example.test \
  ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.local.LocalDevServer
```

`LocalDevServer` is test code, never in the jar. It starts its own PostgreSQL (port 54339, data in `target/dev-postgres`, kept until `./mvnw clean`), runs `migrate`, and serves the API on **http://127.0.0.1:8090** as the limited role, on the loopback address only. Cookies go without `Secure` because there is no TLS. With `SMARTVPN_DEV_OWNER_EMAIL` set, and no local users yet, it makes that user the first owner and prints the temporary password once. The two-step sign-in key is `target/dev-mfa.key`: delete it together with `target/dev-postgres`, or not at all. It registers with the Cloud API at `SMARTVPN_CLOUD_URL`, by default Cloud's own development server at `http://127.0.0.1:8085`, and keeps the server's identity key in `target/dev-identity`, which goes with `target/dev-postgres` in the same way.

It uses different ports from Cloud's development server (API 8085, PostgreSQL 54329), so both can run at once. The dashboard that will use this API (`vpn server/dashboard/`, slice 2.3) is not built yet.

## How it runs

There are two kinds of database credentials, and the running API only ever has the second:

| Who | Database role | May |
|---|---|---|
| An operator, running a command on the server | The schema **owner** | Change the schema, create the first owner, reset a local user's sign-in |
| The running API | A **limited** role made by `migrate`, a member of the group `smartvpn_local_api` | Read and write the rows it needs. It may add local users only in a state that must finish the first-sign-in setup, and change only their role, whether they are enabled, and their sign-in. It cannot change the schema, delete local users, change an email, or change or delete audit records |

At startup the API checks its own connection and refuses to run if the role is privileged, owns any table, or if the schema is not the version this build was made for.

The group is not Cloud's `smartvpn_api`: PostgreSQL roles belong to the whole database server, so the two products keep separate names in case they ever share one.

### Where it listens (threat T-11)

The management API must not be reachable from the Internet by default:

- It listens on **127.0.0.1:8090** unless `SERVER_ADDRESS` and `SERVER_PORT` say otherwise. The installer (slice 2.5) will set one LAN address chosen by the administrator (D-SVPN-027).
- It **refuses to start** when the address is empty or a wildcard (`0.0.0.0`, `::`), which an empty or mistyped setting would otherwise cause silently. Listening on every address needs `SMARTVPN_ALLOW_ALL_ADDRESSES=true`, and the API then logs a warning at startup.

### Settings

All settings come from environment variables. No secret goes on a command line or into a file in this repository.

| Variable | Used by | Meaning |
|---|---|---|
| `SMARTVPN_DB_URL` | All | JDBC URL, for example `jdbc:postgresql://localhost:5432/smartvpn_local`. No user or password inside it. |
| `SMARTVPN_DB_OWNER_USER`, `SMARTVPN_DB_OWNER_PASSWORD` | Operator commands only | The schema owner. Never give these to the running API. |
| `SMARTVPN_DB_API_USER`, `SMARTVPN_DB_API_PASSWORD` | `migrate` and the API | The limited role. `migrate` creates it and sets this password (16 characters or more). |
| `SMARTVPN_MFA_KEY_FILE` | The API | Path of the key file that encrypts local users' two-step sign-in secrets (AES-256-GCM). Created on first use, readable by its owner only. |
| `SERVER_ADDRESS`, `SERVER_PORT` | The API | Where it listens. Default `127.0.0.1` and `8090`. |
| `SMARTVPN_ALLOW_ALL_ADDRESSES` | The API | `true` only to listen on every address on purpose. Default `false`. |
| `SMARTVPN_KEY_DIR` | The API | Folder of the server's identity key (D-SVPN-024): `identity.key` (private, mode 600) and `identity.pub`, in a folder of mode 700 owned by the API's user. Made at first start. The API refuses to start without it, or when the files have other owners or modes, are links, or do not match. Back it up with the database: a restored database without its key cannot talk to Cloud, and the registration must then be reset. |
| `SMARTVPN_CLOUD_URL` | The API | Address of Smart Axus Cloud, for example `https://cloud.example`. HTTPS only, except plain HTTP to `localhost` or a loopback address for development; the API refuses to start otherwise. Empty means not set up yet: registration then answers `409 cloud_not_configured`. |

### Operator commands

```sh
java -jar local-server-api.jar migrate
java -jar local-server-api.jar create-owner --email admin@example.com
java -jar local-server-api.jar reset-user --email admin@example.com
java -jar local-server-api.jar help
```

- `migrate` applies the database migrations and creates or checks the limited role. Safe to run again. Run it before starting a new version of the API.
- `create-owner` creates the server's **first** local user, an **Owner**, and prints a temporary password **once**. At first sign-in the owner must replace the password and then set up an authenticator app before anything else is allowed. It is refused once any local user exists: the owner adds the other local users in the dashboard.
- `reset-user` gives a local user a new temporary password (printed **once**), removes their two-step sign-in and ends their sessions. It is for a server whose only owner is locked out; owners reset other users in the dashboard. Check who is asking before running it: it hands over the account. It is audited as the operator.
- Exit codes: `0` done, `1` failed, `2` wrong usage.

### Starting the API

```sh
java -jar local-server-api.jar
```

Health check: `GET /actuator/health` (says only up or down).

## Roles

The names and meanings of D-SVPN-020 ([cloud-console-roles.md §2](../../docs/design/cloud-console-roles.md)), applied to the Local Server. The accounts are the Local Server's own, separate from Cloud's. The single source of the matrix is [AdminRole.java](src/main/java/com/smartaxus/vpn/local/auth/AdminRole.java).

| Permission | Owner | Administrator | Auditor | Viewer |
|---|---|---|---|---|
| `SELF`: own account (sign-in, password, authenticator) | ✓ | ✓ | ✓ | ✓ |
| `SERVER_READ`: this server's registration and status | ✓ | ✓ | ✓ | ✓ |
| `SERVER_MANAGE`: register with Cloud; later the gateway | ✓ | ✓ | – | – |
| `DEVICES_READ`: the device list from Cloud | ✓ | ✓ | ✓ | ✓ |
| `AUDIT_READ`: the local audit log | ✓ | ✓ | ✓ | – |
| `LOCAL_USERS_READ`: the local users | ✓ | ✓ | ✓ | – |
| `LOCAL_USERS_MANAGE`: add users, change roles, disable, enable, reset sign-in | ✓ | – | – | – |

`DEVICES_READ` has no endpoints yet. Every endpoint under `/api/v1` declares its permission with `@Access`; an endpoint without one is refused at run time, and `PermissionTest` fails the build.

## API

Under `/api/v1`, with the session cookie `SMARTVPN_LOCAL_SESSION` and, on every change, the CSRF token: the dashboard reads the `XSRF-TOKEN` cookie and sends it back in the `X-XSRF-TOKEN` header. Unknown fields in a request are refused.

| Method and path | Permission | Purpose |
|---|---|---|
| `GET /auth/csrf` | none | Sets the `XSRF-TOKEN` cookie |
| `POST /auth/login` | none | `{email, password, code}`; answers `401 mfa_required` until the code is sent |
| `POST /auth/logout` | signed in | Ends the session |
| `GET /auth/me` | `SELF` | Who is signed in, and `setupRequired` (`password`, `mfa`) |
| `POST /auth/password` | `SELF` | `{currentPassword, newPassword}`; ends the user's other sessions |
| `POST /auth/mfa/setup`, `POST /auth/mfa/confirm` | `SELF` | Set up the authenticator app (once) |
| `GET /audit-events?limit&before` | `AUDIT_READ` | The audit log, newest first |
| `GET /local-users` | `LOCAL_USERS_READ` | `[{id, email, role, enabled, mfaEnabled, mustChangePassword, createdAt, createdBy}]` |
| `POST /local-users` | `LOCAL_USERS_MANAGE` | `{email, role}` → `201 {user, temporaryPassword}`, the only time that password is returned |
| `POST /local-users/{id}/role` | `LOCAL_USERS_MANAGE` | `{role}` |
| `POST /local-users/{id}/disable`, `/enable` | `LOCAL_USERS_MANAGE` | |
| `POST /local-users/{id}/reset-sign-in` | `LOCAL_USERS_MANAGE` | `{user, temporaryPassword}` |
| `GET /registration` | `SERVER_READ` | The registration with Cloud: `status` (`NOT_REGISTERED`, `PENDING`, `APPROVED`, `REJECTED`, `REVOKED`), server and tenant IDs, identity key ID, last contact and last error |
| `POST /registration` | `SERVER_MANAGE` | `{code, serverName}` → `201`. Sends the server code from the Cloud console, the server's public key and a proof made with its private key. The code is never stored or logged |
| `POST /registration/check` | `SERVER_MANAGE` | Asks Cloud for the status now, instead of waiting for the check every minute |
| `POST /registration/reset` | `SERVER_MANAGE` | Only after Cloud rejected or revoked this server: makes a new identity key, so the server can register again with a new code |

### Registration with Cloud (slice 2.1)

The contract is in [`docs/design/local-server-phase-2.md`](../../docs/design/local-server-phase-2.md) section 4.1. An owner or administrator creates a **server code** in the Cloud console, and enters it here with a name. Cloud records the server as pending until a Cloud owner or administrator approves it (D-SVPN-022). After that, every request to Cloud is signed with the identity key, which never leaves this server. The API checks the status every minute (`smartvpn.local.cloud.status-interval`); a revocation or rejection is applied at once, and a failed check is only recorded (`lastError`), never treated as a change. Audit actions: `IDENTITY_CREATED`, `REGISTRATION_REQUESTED`, `REGISTRATION_STATUS_CHANGED`, `REGISTRATION_RESET`.

The rules on local users are Cloud's (D-SVPN-020): the server always keeps an enabled owner (a database trigger, safe against two owners acting at once: `409 last_owner`); nobody changes their own role, access or sign-in through these endpoints (`409 own_account`); a role change, a disable or a reset ends that user's sessions at their next request.

## Before any real deployment

Most of this is for the bundle of slice 2.5, and none of it is automated yet:

1. **HTTPS in front.** The API speaks plain HTTP. The session and CSRF cookies are marked `Secure`, so a browser does not send them over plain HTTP. D-SVPN-027 plans a certificate made at installation.
2. **Listen on one LAN address**, never on every address, and keep the server off the Internet (T-11, see above).
3. **The client address for rate limits.** Behind a proxy the API sees the proxy's address unless forwarded headers are configured (`server.forward-headers-strategy`), trusted only from that proxy. This is not configured yet.
4. **Back up the MFA key file, separately from the database.** Without it no local user can pass the second sign-in step. With it and a database copy, the sign-in secrets can be read.
5. **Keep database statement logging off.** Setting `org.springframework.jdbc` to `TRACE` prints statement values, which include password hashes.
6. **One instance only.** Sessions are held in the API's memory, so a restart signs everyone out.

## Not built yet

- **The device list from Cloud** (slice 2.2, D-SVPN-025 and D-SVPN-026): the signed, paged snapshot and its outage behavior.
- **The local dashboard** (slice 2.3, `vpn server/dashboard/`).
- **Audit events sent to Cloud** (slice 2.4).
- **The installation bundle** (slice 2.5, `vpn server/deploy/`): Docker Compose, the certificate, and the install, upgrade, backup, restore and uninstall commands.

## Layout

| Package | What it holds |
|---|---|
| `config` | Security rules, request size limit, the listen-address check, settings (`smartvpn.local.*`) |
| `auth` | Local sign-in, sessions, two-step sign-in, roles and permissions, local users |
| `audit` | The append-only audit log |
| `ratelimit` | Counting failed attempts in the database |
| `db` | The migration step and the startup check |
| `operator` | The operator commands |
| `src/main/resources/db/migration` | The schema and the exact rights of the limited role |

## What differs from the Cloud API

| Cloud API | Local Server API | Why |
|---|---|---|
| Tenants; every row and query names one | No tenants | One company per Local Server |
| `create-tenant` | `create-owner`, refused once a local user exists | There is only the first owner to make |
| `/api/v1/console-users`, `CONSOLE_USER_*` audit actions | `/api/v1/local-users`, `LOCAL_USER_*` | The Local Server's own accounts |
| Session cookie `SMARTVPN_SESSION` | `SMARTVPN_LOCAL_SESSION` | Browsers share cookies across ports of one host, so the two would sign each other out |
| Group role `smartvpn_api` | `smartvpn_local_api` | Roles belong to the whole PostgreSQL server |
| Port 8080, all addresses by default | `127.0.0.1:8090`, refuses every address unless allowed | T-11 |
| Device API, enrollment codes, connections, signing | Not here | Cloud's work, not the Local Server's |
