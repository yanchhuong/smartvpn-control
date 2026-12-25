# Smart Axus Cloud API (Smart VPN)

The Cloud side of Smart VPN's registration: tenants and their administrators, enrollment codes, device enrollment with approval and revocation, device-to-device connections, and the audit log.

Status: Phase 1 Slice 3. The API is built and tested, and its admin web console is in [web-dashboard/](../web-dashboard). The API does not yet sign the configuration it gives to devices. See [the design document](../docs/design/cloud-api-slice-3.md) for how it works and what is still missing.

Java 21, Spring Boot 4.2, PostgreSQL 17.

## Build and test

From this folder:

```sh
./mvnw -B test          # all tests; they start their own PostgreSQL 17, no Docker needed
./mvnw -B package       # the runnable jar: target/cloud-api-0.1.0-SNAPSHOT.jar
```

The first run downloads Maven and the libraries. After that, add `-o` to work offline.

The tests run against a real PostgreSQL that they start themselves, prepared the same way as a deployment: the `migrate` step runs as the schema owner, and the application under test connects as the limited role. That test database trusts local connections, so the tests prove what each role may do, not that its password is checked.

## Run locally (development)

```sh
SMARTVPN_DEV_ADMIN_EMAIL=you@example.test \
  ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.cloud.LocalDevServer
```

`LocalDevServer` is test code, never in the jar. It starts its own PostgreSQL (port 54329, data in `target/dev-postgres`, kept until `./mvnw clean`), runs `migrate`, and serves the API on **http://127.0.0.1:8085** as the limited role, on the loopback address only. Cookies go without `Secure` because there is no TLS. With `SMARTVPN_DEV_ADMIN_EMAIL` set it makes a tenant "Development" with that user as its owner, once, and prints the temporary password once. The two-step sign-in key is `target/dev-mfa.key`: delete it together with `target/dev-postgres`, or not at all. It signs device configurations with throwaway development keys in `target/dev-signing` (D-SVPN-019): a development root, whose public key is in `root.pub` and printed at startup for building the Go Engine, an online key and a key set. They are reused while valid. Then start the console ([web-dashboard/README.md](../web-dashboard/README.md)).

The first `spring-boot:test-run` needs Internet access: some of the plugin's libraries were not in this Mac's offline cache on 2026-12-24. Offline, run `LocalDevServer` with `java -cp` and the test class path that `./mvnw -X test` prints. Its log shows warnings and errors only, because it uses the tests' logging settings.

## How it runs

There are two kinds of database credentials, and the running API only ever has the second:

| Who | Database role | May |
|---|---|---|
| An operator, running a command | The schema **owner** | Change the schema, create tenants and their first owner, reset a console user's sign-in |
| The running API | A **limited** role made by `migrate` | Read and write rows it needs. It may add console users only in a state that must finish the first-sign-in setup, and change only their role and whether they are enabled. It cannot change the schema, create tenants, delete console users, or change or delete audit records |

At startup the API checks its own connection and refuses to run if the role is privileged, owns any table, or if the schema is not the version this build was made for.

### Settings

All settings come from environment variables. No secret goes on a command line or into a file in this repository.

| Variable | Used by | Meaning |
|---|---|---|
| `SMARTVPN_DB_URL` | All | JDBC URL, for example `jdbc:postgresql://db.internal:5432/smartvpn`. No user or password inside it. |
| `SMARTVPN_DB_OWNER_USER`, `SMARTVPN_DB_OWNER_PASSWORD` | Operator commands only | The schema owner. Never give these to the running API. |
| `SMARTVPN_DB_API_USER`, `SMARTVPN_DB_API_PASSWORD` | `migrate` and the API | The limited role. `migrate` creates it and sets this password (16 characters or more). |
| `SMARTVPN_MFA_KEY_FILE` | The API | Path of the key file that encrypts administrators' two-step sign-in secrets. Created on first use, readable by the owner only. |
| `SMARTVPN_SIGNING_ROOT_PUBLIC_KEY` | The API | The offline root's **public** key (Base64url, 43 characters), the same one built into the Go Engine. The key set must be signed by it. |
| `SMARTVPN_SIGNING_KEY_FILE` | The API | Path of the online signing key, made by `create-signing-key`. Must be readable by its owner only (`chmod 600`), or the API refuses to start. |
| `SMARTVPN_SIGNING_KEY_SET_FILE` | The API | Path of the key set the offline root signed. It must list the online key for `device-config`, valid now. |
| `SERVER_PORT`, `SERVER_ADDRESS` | The API | Where it listens (default port 8080, all addresses). |

### Operator commands

```sh
java -jar cloud-api.jar migrate
java -jar cloud-api.jar create-tenant --name "Example Ltd" --admin-email admin@example.com
java -jar cloud-api.jar reset-user --email admin@example.com
java -jar cloud-api.jar create-signing-key --out /etc/smartvpn/signing-2027q1.key
java -jar cloud-api.jar help
```

- `migrate` applies the database migrations and creates or checks the limited role. Safe to run again. Run it before starting a new version of the API.
- `create-tenant` creates a tenant and its first **owner** and prints a temporary password **once**. There is no public sign-up. At first sign-in the owner must replace the password and then set up an authenticator app before anything else is allowed. The owner then adds the tenant's other console users in the web console, with one of four roles: Owner, Administrator, Auditor, Viewer ([roles](../docs/design/cloud-console-roles.md)).
- `reset-user` gives a console user a new temporary password (printed **once**), removes their two-step sign-in and ends their sessions. It is for a tenant whose only owner is locked out; owners reset other users in the console. Check that the request is genuine through a channel already known for that customer before running it. It is audited as the operator.
- `create-signing-key` makes a new online signing key on the Cloud server (D-SVPN-019). The private key goes into the file, readable by its owner only, and never leaves the server; an existing file is never replaced. Only the public key and its ID are printed. Carry the public key (never the file) to the offline computer, where the root signs a key set that lists it. That root-side tool is not built yet, so today only development key sets exist.
- Exit codes: `0` done, `1` failed, `2` wrong usage.

### Starting the API

```sh
java -jar cloud-api.jar
```

Health check for a load balancer: `GET /actuator/health` (says only up or down).

The API refuses to start unless the three signing settings are given and agree: the key set verifies against the root, lists the online key for device configurations, and that key is valid now. Each refusal says what to fix. The startup log names the key's ID, never the key, and warns when the key ends within 14 days.

**Replacing the online key** (every 90 days at most): run `create-signing-key` for the next key; have the root sign a key set with a higher version that lists the current and the next key; install that key set and restart. When the next key's start date has passed, point `SMARTVPN_SIGNING_KEY_FILE` at it and restart again. A key set without a stolen key, at a higher version, makes devices stop trusting that key at their next configuration.

## Before any real deployment

These are not optional, and none of them is automated yet:

1. **HTTPS in front.** The API speaks plain HTTP and expects a reverse proxy that terminates TLS. The session and CSRF cookies are marked `Secure`, so a browser will not send them over plain HTTP.
2. **The proxy must pass the real client address, and only the proxy may reach the API.** Rate limits count by client address. Behind a proxy the API sees the proxy's address unless forwarded headers are configured (`server.forward-headers-strategy`), and it must then trust those headers only from the proxy. This is not configured yet.
3. **Back up the MFA key file, separately from the database.** Without it no administrator can pass the second sign-in step. With it and a database copy, the sign-in secrets can be read.
4. **Keep database statement logging off.** Setting `org.springframework.jdbc` to `TRACE` prints statement values, which include password hashes.
5. **One instance only for now.** Sign-in sessions are held in the API's memory, so a restart signs everyone out and a second instance would not know the first one's sessions.
6. **A real root key and key set.** The development keys of `LocalDevServer` must never be used outside development. A real root is made and kept offline as D-SVPN-019 describes, and the tool for that is not built yet. Keep the online key file out of backups that leave the server; if it is lost, make a new one and have a new key set signed.

## Layout

| Package | What it holds |
|---|---|
| `config` | Security rules, request size limit, settings |
| `auth` | Console sign-in, sessions, two-step sign-in, roles and permissions, console users |
| `enrollment` | Enrollment codes |
| `device` | Device enrollment, approval and tunnel addresses, revocation, device request signing, device configuration and endpoints |
| `signing` | Signing device configurations: the key set, the online key file, JWS (D-SVPN-019) |
| `connection` | Which devices may connect to each other |
| `audit` | The append-only audit log |
| `ratelimit` | Counting failed attempts in the database |
| `db` | The migration step and the startup check |
| `operator` | The operator commands |
| `src/main/resources/db/migration` | The schema and the exact rights of the limited role |
