# Smart Axus Cloud console roles and console users (D-SVPN-020)

Status: built and tested in `cloud-api/` and `web-dashboard/`, 2026-12-25. A follow-up to Slice 3 ([cloud-api-slice-3.md](cloud-api-slice-3.md)). Decision: [D-SVPN-020](../decisions.md#d-svpn-020-console-roles-and-console-users).

This document explains which roles a console user can have, what each may do, who manages console users and how, where each rule is enforced, the API contract, the database changes, what was verified, and what is not built.

## 1. What it does

Before this change a tenant had two roles, `ADMIN` and `VIEWER`. Only a Smart Axus operator command could add a console user, and nobody could change one from the console.

Now:

1. A tenant's **Owner** adds console users in the console (Users page) and gives each a role.
2. The new user gets a **temporary password**, shown once to the owner, who passes it on. At first sign-in it only opens the setup: a new password, then an authenticator app. No email is sent.
3. The owner can **change a user's role**, **disable** and **enable** them, and **reset their sign-in** if they lose their password or authenticator. A reset gives a new temporary password, removes two-step sign-in and ends every session of that user.
4. Every one of these actions, allowed or refused, is written to the audit log.
5. A Smart Axus operator still creates tenants with the `create-tenant` command. Its first user is now an **Owner**. If a tenant's only owner loses their authenticator, an operator resets them with the new `reset-user` command.

## 2. Roles

| | Owner | Administrator | Auditor | Viewer |
|---|---|---|---|---|
| Own account (sign-in, password, authenticator) | ✓ | ✓ | ✓ | ✓ |
| Read devices, enrollment-code records, connections | ✓ | ✓ | ✓ | ✓ |
| Approve, reject, revoke devices; create and revoke codes; allow and remove connections | ✓ | ✓ | – | – |
| Read the audit log | ✓ | ✓ | ✓ | – |
| Read the console users | ✓ | ✓ | ✓ | – |
| Add console users, change roles, disable, enable, reset sign-in | ✓ | – | – | – |

Local Servers were added for Phase 2 slice 2.1: `SERVERS_READ` for all four roles, `SERVERS_MANAGE` (approve, reject, revoke) for the Owner and the Administrator; see [local-server-phase-2.md section 4.1](local-server-phase-2.md#41-slice-21-contract).

API values: `OWNER`, `ADMIN`, `AUDITOR`, `VIEWER`. The console shows them as Owner, Administrator, Auditor and Viewer. A role is always limited to the user's own tenant.

Why four: managing who may use the console (Owner) is kept apart from managing the network (Administrator), so a network administrator cannot give themselves or anyone else more access. The Auditor suits a customer's security or compliance reviewer, who needs the audit log but must change nothing.

The single source of the matrix is [AdminRole.java](../../cloud-api/src/main/java/com/smartaxus/vpn/cloud/auth/AdminRole.java). The console mirrors it in [can.ts](../../web-dashboard/src/permissions/can.ts) only to decide what to show; the API decides what is allowed.

## 3. The rules, and where each is enforced

| Rule | Enforced by |
|---|---|
| Every console endpoint needs a permission, and only the roles above have it | `@Access(Permission.X)` on every handler; a handler without one is refused at run time and fails the build (`PermissionTest`). The Spring Security console chain admits exactly the roles in `AdminRole`, read from the enum, so a new role cannot be forgotten there. |
| A console user is only ever seen or changed within their tenant | Every query filters by the signed-in user's tenant. Another tenant's user ID answers `404 not_found`, like an unknown ID. The database's `created_by` reference includes the tenant, so a user cannot be recorded as added by another tenant's user. |
| A new or reset user must finish the setup before doing anything | The API's database role may insert only `tenant_id, email, password_hash, role, created_at, created_by`. The other columns keep their defaults: `must_change_password = true`, `enabled = true`, no two-step secret. Even a faulty API cannot insert a user who skips the setup. |
| The API cannot create tenants, delete users, or move a user to another tenant or email | Its role has no INSERT on `tenants`, no DELETE on `admin_users`, and UPDATE on `admin_users` only for `role`, `enabled` and the sign-in columns it already had. |
| A tenant always keeps an enabled owner | A database trigger refuses any update that leaves the tenant without an enabled owner, even from the schema owner. It first takes a lock per tenant, so two owners who demote or disable each other at the same moment cannot both succeed. The API turns the refusal into `409 last_owner`. |
| Nobody changes their own account through these endpoints | The service refuses with `409 own_account` before touching the database, and audits the attempt. Own password and authenticator are changed on the account page, as before. |
| A change takes effect at once | The session filter re-reads the account on every request. A changed role, a disabled account or a reset (which bumps `session_epoch`) ends that user's sessions at their next request with `401`. |
| Temporary passwords are never kept | Generated with a secure random generator (20 characters), stored only as a bcrypt hash, returned once in the response, never logged (`LogSecretsTest`), and never stored by the console (`NoSecretsStored.test.tsx`). |

## 4. API contract

All under the console API (`/api/v1`, session cookie, CSRF header on changes), as in [Slice 3 §6](cloud-api-slice-3.md#6-api-contract).

| Method and path | Permission | Purpose |
|---|---|---|
| `GET /console-users` | read console users | The tenant's users, oldest first, at most 500: `[{id, email, role, enabled, mfaEnabled, mustChangePassword, createdAt, createdBy}]`. `createdBy` is null for users made by an operator command. Never a password hash or two-step secret |
| `POST /console-users` | manage console users | `{email, role}` → `201 {user, temporaryPassword}`. The only time this password is returned |
| `POST /console-users/{id}/role` | manage console users | `{role}` → `200` with the user |
| `POST /console-users/{id}/disable` | manage console users | `200` with the user |
| `POST /console-users/{id}/enable` | manage console users | `200` with the user |
| `POST /console-users/{id}/reset-sign-in` | manage console users | `200 {user, temporaryPassword}` |

Errors:

| Status and code | When |
|---|---|
| `400 validation_failed` | Not a valid email, or a role that is not one of the four |
| `404 not_found` | No user with this ID in the tenant (including another tenant's user) |
| `409 email_unavailable` | The email is already used by a console user. Emails are unique across all tenants, because sign-in asks only for the email. The answer never says which tenant |
| `409 own_account` | The target is the signed-in user |
| `409 last_owner` | The change would leave the tenant without an enabled owner |
| `409 no_change` | The user already has that role, or is already enabled or disabled |
| `403 forbidden` | The signed-in user's role lacks the permission |

Audit actions (target type `ADMIN_USER`): `CONSOLE_USER_CREATED` (details: role), `CONSOLE_USER_ROLE_CHANGED` (from, to), `CONSOLE_USER_DISABLED`, `CONSOLE_USER_ENABLED`, `CONSOLE_USER_SIGN_IN_RESET`. Refusals for `email_unavailable`, `own_account` and `last_owner` are recorded as failures with that reason. A reset by the operator command is recorded with actor type `OPERATOR`.

## 5. Database changes

One migration, [V3__console_roles.sql](../../cloud-api/src/main/resources/db/migration/V3__console_roles.sql) (V2 is the tunnel-address migration of D-SVPN-018):

- The role check becomes `OWNER, ADMIN, AUDITOR, VIEWER`. Every existing `ADMIN` becomes `OWNER`: each was the first administrator `create-tenant` made for its tenant. `VIEWER` rows are unchanged. Nothing is deleted.
- New column `created_by` (who added the user; null for operator commands), referencing a user of the same tenant.
- Index on `(tenant_id, created_at)` for the list.
- The keep-an-owner trigger and function (section 3).
- Column grants for the API's role: INSERT on the six columns listed in section 3; UPDATE on `role` and `enabled`.

Upgrading an existing database was tested: a database at V1 with two `ADMIN` users and one `VIEWER` migrates to two `OWNER` users and one `VIEWER` (`DatabaseRulesTest.upgradingMakesEveryExistingAdministratorAnOwner`).

## 6. Operator commands

Run with the owner database credentials, which the running API never has ([cloud-api/README.md](../../cloud-api/README.md)).

- `create-tenant` now prints `Owner: <email>` and makes the first user an `OWNER`.
- New: `reset-user --email EMAIL`. Gives the user a new temporary password (printed once), removes two-step sign-in, ends their sessions, and audits it as the operator. Use it when a tenant's only owner is locked out. **How the operator checks that the request is genuine is still an open decision**; until it is decided, check the requester through a channel already known for that customer before running it.

## 7. Console changes

[web-dashboard/](../../web-dashboard), in the Cloud console look of the UI sample (D-SVPN-017):

- **Users** page (sidebar, for Owner, Administrator and Auditor). Table columns: user (with a "You" badge on the own row), role, status (Active, Waiting for first sign-in, Disabled), two-step sign-in, and when and by whom the user was added. A card explains the four roles.
- For an Owner: **Add user** (email and a role, with no role preselected, and a warning when choosing Owner). Each row has a menu to change the role, reset sign-in, or disable or enable. Each action asks for confirmation first; the reset explains that the user must set up again and that their sessions end. The own row shows "Your account" and no actions.
- The temporary password appears once in a dialog that only closes on purpose, with a copy button and the note that it cannot be shown again. It is never written to browser storage, cookies, the URL or the console.
- Administrators and Auditors see the list without any action. Viewers see neither Users nor the audit log in the menu, and the console does not ask the API for them.
- The audit log shows the new actions in words and shows console users by email instead of an ID, with role names in words.
- The account page describes the user's own role, and tells them to ask an owner (or else Smart Axus) if they lose their authenticator.

## 8. Verification

Results are in [section 8a](#8a-results-2026-12-25).

What the tests check, besides the existing Slice 3 tests:

- `ConsoleUserTest` (API, against PostgreSQL): an owner adds a user who must finish the setup; a used email or bad input creates nothing; each role can do exactly what the matrix says on every console-user endpoint; a new role takes effect at once; a disabled user is signed out and cannot sign in until enabled; a reset gives a new temporary password and removes two-step sign-in; nobody changes their own account; two owners demoting each other at the same moment leave one owner; the last-owner refusal is a clear `409`; an unknown user is `404`.
- `PermissionTest`: the full role-by-permission matrix, and every endpoint's permission.
- `TenantIsolationTest`: every new endpoint probed with another tenant's user IDs answers like an unknown ID and changes nothing; the list never shows another tenant's users.
- `DatabaseRulesTest`: the API's role can add only users who must finish the setup; it cannot create tenants or delete or move users; the only owner cannot be demoted or disabled, even by the schema owner; two concurrent demotions on separate connections leave one owner; upgrading turns every administrator into an owner.
- `OperatorTest`: `create-tenant` makes an owner; `reset-user` resets sign-in and is audited as the operator.
- `LogSecretsTest`: temporary passwords from adding and resetting users appear in no log.
- Console (`UsersPage.test.tsx`, `NoSecretsStored.test.tsx`): an owner adds a user with a chosen role and sees the password once; the own row has no actions; role change and reset need confirmation; a `last_owner` refusal is shown; Administrators and Auditors see the list read-only; a Viewer sees no Users or Audit log link and the console never calls the endpoint; temporary passwords are not stored anywhere in the browser.

Planted faults: each fault below was put into a copy of the code, and the named test was run to show it fails. The same tests were first run with no fault and passed.

### 8a. Results (2026-12-25)

- `./mvnw -B -o test` in `cloud-api/` (run on a copy of the working tree, which also held the D-SVPN-018/019 work in progress): **115 tests, 0 failures, 0 errors, 0 skipped**. Of these: `ConsoleUserTest` 10, `PermissionTest` 5, `TenantIsolationTest` 6, `DatabaseRulesTest` 20, `AuthTest` 12, `OperatorTest` 4, `EntryPointTest` 4, `LogSecretsTest` 1, all passing.
- In `web-dashboard/`: `npm run typecheck` no errors; `npm test` **60 tests in 9 files passed** (51 before this change); `npm run build` built.

Planted faults in the API (8 of 8 caught; each named test passed with no fault, then failed with it):

| Fault planted | Caught by |
|---|---|
| The tenant filter removed from the console-user lookup | `TenantIsolationTest.anIdOfAnotherTenantIsNotFoundAndNothingChanges` |
| The own-account check removed | `ConsoleUserTest.nobodyChangesTheirOwnAccountHere` |
| Administrators allowed to manage console users | `ConsoleUserTest.eachRoleCanDoExactlyWhatItShould` |
| A reset that leaves old sessions alive | `ConsoleUserTest.aResetGivesANewTemporaryPasswordAndRemovesTwoStepSignIn` |
| The temporary password written to the log | `LogSecretsTest.noSecretReachesTheLogs` |
| The keep-an-owner trigger without its per-tenant lock | `DatabaseRulesTest.twoOwnersCannotRemoveEachOtherAtTheSameTime` |
| The API's role allowed to insert any column of a user | `DatabaseRulesTest.apiRoleCanOnlyAddConsoleUsersWhoMustFinishSetup` |
| The security chain admitting only the old roles (no Auditor) | `ConsoleUserTest.eachRoleCanDoExactlyWhatItShould` |

Planted faults in the console (6 of 6 caught by `UsersPage.test.tsx` or `NoSecretsStored.test.tsx`): actions offered on the own row; Administrators shown user management; the temporary password kept in session storage; a reset sent without asking first; Viewers shown the Users page; the role picker preselecting a role.

End-to-end in headless Chrome against the real API on a fresh database ([report](../../lab/slice3/results/2026-12-25-console-users-runs.md)): the script ([lab/slice3/console-e2e.mjs](../../lab/slice3/console-e2e.mjs)) gained 18 checks. As the owner it adds an auditor and an administrator, changes the administrator into a viewer, resets, disables and enables them. Then it signs in as the auditor and as the viewer, checks what each sees, and sends the hidden requests straight to the API, which refuses them with `403`. **Run 3: 52 of 52 passed.** Run 2's screenshots led to three fixes: the audit log now shows a role change as "From … · To …" (PostgreSQL's `jsonb` had returned `to` first; the unit test's fake now does the same, and the test fails without the fix), the role picker's focus ring no longer stretches, and the script waits for a redraw before one screenshot. After those fixes `npm test` passed 63 tests (this count includes tests added meanwhile by the D-SVPN-018/019 work).

## 9. Not built, and known limits

- **Asking for a fresh authenticator code before sensitive actions** (adding an owner, resetting someone's sign-in) is not built. It is planned for Phase 5 under T-20.
- **An owner can act as any user they reset**: they hold the temporary password until they pass it on. The reset is audited, and the user notices because they must set up again. Owners already have every permission, so this gains them no access, only another name in the audit log.
- **Owners are equal.** An owner can demote or disable another owner, as long as one enabled owner remains. A tenant that wants two people to agree on such changes needs approval workflows, which are not planned yet.
- **`409 email_unavailable` tells an owner that an email is already a console user somewhere** (not where). The attempt is audited. Making emails unique per tenant would need sign-in to ask for the tenant too, which is a separate decision.
- **A reset does not clear the sign-in failure limit.** After 5 failed sign-ins for one email, that email is refused until the current 15-minute window ends, even with a new temporary password.
- **Users are disabled, never deleted**, so audit records keep pointing at a real user. The API's role cannot delete them.
- **A user's email cannot be changed.** Add a new user and disable the old one.
- **The list shows at most 500 users per tenant.** No paging yet.
- **How an operator verifies a `reset-user` request** is an open decision (section 6).
- **The device pages still show who approved or revoked a device as an ID**, not an email.
- **Not covered by the browser run:** an administrator signing in, a session that is open while its user is disabled, demoted or reset, and the `last_owner` and `own_account` refusals. The API's integration tests and the console's unit tests cover these ([report](../../lab/slice3/results/2026-12-25-console-users-runs.md#not-covered)).
