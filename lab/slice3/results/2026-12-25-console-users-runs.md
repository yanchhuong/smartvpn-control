# Phase 1 Slice 3 follow-up: console roles and the Users page, end-to-end runs

- Date: 2026-12-25, about 12:12 to 12:42 +07
- What changed since the [restyle runs](2026-12-25-console-restyle-runs.md): console roles and console users (D-SVPN-020, [design](../../../docs/design/cloud-console-roles.md)). The first user is now an **Owner**. Owners add console users with one of four roles (Owner, Administrator, Auditor, Viewer), change their role, reset their sign-in, and disable or enable them, on a new Users page. The working tree also held the D-SVPN-018/019 work in progress (tunnel addresses and signed device configuration).
- Host: macOS 26.5.2, arm64
- Browser: Google Chrome 159.0.8154.113, headless, a new empty profile each run
- Console: `web-dashboard/` built with `npm run build`, served by `vite preview` on `http://localhost:4173`, which forwards `/api` to the API
- API: `cloud-api/` `LocalDevServer` (test code), Java 21.0.13, embedded PostgreSQL, `http://127.0.0.1:8085`, on a fresh database for each run, connected as the limited role made by `migrate`. It ran from a copy of `cloud-api/` with its own `target/` folder, so the shared development database of other work in progress was not touched.
- Script: [`lab/slice3/console-e2e.mjs`](../console-e2e.mjs), Node 22.24.0, no dependencies. 18 checks were added (25 to 31 and 35 to 45 below).

## What the new part of the script does

1. As the owner, on the Users page: checks the owner's own row (marked "You", no actions), adds an **auditor** and an **administrator**, reads each temporary password from the panel that shows it once, changes the administrator into a **viewer**, resets the viewer's sign-in, then disables and enables them. Each change is confirmed in its dialog, as a person would. Then it checks that the audit log shows each change, with people named by email and roles in words.
2. Signs out and signs in as the **auditor** with their temporary password. It finishes the setup with its own password and a real authenticator code, then checks what an auditor sees: Users and Audit log in the menu, the user list without actions, and no way to create an enrollment code. It then sends the requests the console hides straight to the API from the page, with the auditor's session and CSRF token: adding an owner and creating a code. Both must be refused with `403`, and no user may appear.
3. Signs out and checks that the viewer's temporary password from **before** the reset is refused. Then it signs in as the **viewer** with the password from the reset and finishes the setup. A viewer must see neither Users nor Audit log in the menu, the Users address must lead back to the overview, and the API must refuse the viewer the user list and the audit log with `403`.
4. The existing final checks then run on everything the browser kept. Every temporary password, chosen password, authenticator key and code of the three users is in the list of secrets that must appear nowhere.

## Run 1: stopped after 16 checks

The fault was in the script, not in the console or the roles. Check 17 read `peers` from the top of the device's configuration. Since D-SVPN-019 the API answers `{keySet, config}`, each a signed JWS, and the peers are inside the signed configuration. The script now decodes that configuration's payload (helper `configOf`). It does not check the signatures. In `cloud-api`, `SigningTest` and `ConfigSignerTest` test them, and `RealServerTest` checks them on a configuration fetched over real HTTP. On a device, checking them is the Go Engine's job.

## Run 2: 52 of 52 passed

Run 2 used the corrected script on a new database. Checking the screenshots by eye showed three things to change:

- **The audit log read a role change backwards:** "To: Viewer · From: Administrator". The API stores audit details as PostgreSQL `jsonb`, which keeps no key order and puts shorter keys first. The unit test's fake had sent `from` first, so the tests never saw it. The audit page now puts `from` before `to`. The unit test's fake now sends the keys in the order PostgreSQL does, and the test checks the whole line. With the fix taken out, that test fails.
- **The role picker's focus ring was a tall oval.** The radio button stretched to the height of its label. It no longer stretches.
- **The change-role screenshot showed the button still greyed out.** It was taken before the page had redrawn after the role was picked; the check itself had passed. The script now waits for the button before the screenshot.

## Run 3: 52 of 52 passed

Run 3 used the final code on a new database. The Mac went to sleep from about 12:23 to 12:41:45, while the script was waiting for the next 30-second authenticator step (check 32), and the run carried on when it woke (the system power log shows the wake at the same second as the next screenshot). The pause changed nothing: the code was computed after the wait, as before.

| # | Check | Result |
|---|---|---|
| 1 | Console opens on the sign-in page, without sign-up | PASS |
| 2 | First sign-in with the temporary password opens only the password step | PASS |
| 3 | After the new password, the two-step sign-in step follows | PASS |
| 4 | The QR code is drawn | PASS |
| 5 | Two-step sign-in turned on with a real TOTP code; the console opens on the overview | PASS |
| 6 | The MFA key file was created owner-only | PASS |
| 7 | The Geist font loads from the console itself (`font-src 'self'`) | PASS |
| 8 | Two codes created; shown once as XXXX-XXXX-XXXX | PASS |
| 9 | The list shows the codes' records but never the codes | PASS |
| 10 | Both devices enroll with the codes and are pending (201, 201) | PASS |
| 11 | A used code is refused (403 `invalid_enrollment_code`) | PASS |
| 12 | A pending device gets no configuration | PASS |
| 13 | The console shows both devices waiting for approval | PASS |
| 14 | The menu counts the waiting devices | PASS |
| 15 | Approve stays disabled until the administrator confirms the key ID comparison | PASS |
| 16 | Both devices approved from the console, each after a confirmation showing its identity key ID | PASS |
| 17 | An approved device without a connection gets a configuration with no peers | PASS |
| 18 | After the connection, each device's configuration lists the other's WireGuard public key | PASS |
| 19 | The revoked device's requests are refused (401 `device_revoked`) | PASS |
| 20 | The revoked device is gone from the other device's peers | PASS |
| 21 | The console shows the connection ended by the revocation | PASS |
| 22 | The audit log page shows every step taken | PASS |
| 23 | The audit log names the revoked device and the connections it ended | PASS |
| 24 | The audit log shows the refused reuse of a code | PASS |
| 25 | The first user is an owner, marked as the signed-in user, with no actions on their own row | PASS |
| 26 | Adding a user shows a 20-character temporary password once | PASS |
| 27 | After closing the panel the password is gone from the page, and the new user waits for first sign-in | PASS |
| 28 | Changing a role asks first, offers only the other roles, and the list shows the new one | PASS |
| 29 | Resetting a user's sign-in warns first and shows a new temporary password once | PASS |
| 30 | Disabling and enabling a user each ask first and show in the list | PASS |
| 31 | The audit log shows every console-user change, people by email and roles in words ("From: Administrator · To: Viewer") | PASS |
| 32 | A later sign-in asks for the authenticator code after the password | PASS |
| 33 | Sign-in with password and a fresh code works, back on the page that was open | PASS |
| 34 | On a phone-sized window the menu opens from the menu button and leads to a page | PASS |
| 35 | The auditor signs in with the temporary password and sets up their own password and authenticator | PASS |
| 36 | The auditor's menu has Users and Audit log | PASS |
| 37 | The auditor sees the user list with no Add user and no row actions | PASS |
| 38 | The auditor reads the audit log, with people shown by email | PASS |
| 39 | The auditor is offered no way to create an enrollment code | PASS |
| 40 | The API itself refuses the auditor adding an owner or creating a code (403, 403), and no user is added | PASS |
| 41 | The temporary password from before the reset is refused (401 `invalid_credentials`) | PASS |
| 42 | The viewer signs in with the temporary password from the reset and sets up | PASS |
| 43 | The viewer's menu has neither Users nor Audit log | PASS |
| 44 | The Users address leads a viewer to the overview | PASS |
| 45 | The API itself refuses the viewer the user list and the audit log (403, 403) | PASS |
| 46 | Session cookie: HttpOnly, SameSite=Strict, unreadable by scripts | PASS |
| 47 | CSRF cookie: SameSite=Strict, readable by the console as designed | PASS |
| 48 | No password, TOTP code, authenticator key or enrollment code in storage, cookies, the address or the browser console | PASS |
| 49 | Until a theme is chosen, localStorage and sessionStorage are empty | PASS |
| 50 | Afterwards localStorage holds only the theme, and sessionStorage nothing | PASS |
| 51 | No Content Security Policy violation | PASS |
| 52 | No script errors in the browser console (expected 401/403 answers aside) | PASS |

The browser console held seven lines. All were answers the run asked for: a `401` when the console opened, a `401` during the owner's second sign-in, the auditor's two refused requests (`403`), the refused old password (`401`), and the viewer's two refused requests (`403`).

Screenshots were taken at each step, including the password panel after adding a user, the change-role dialog, the panel after a reset, the user list, the audit log of user changes, the auditor's user list (dark theme), and the viewer's overview. All of them were checked by eye. They are not kept in the repository: two of them show temporary passwords of the throwaway development database.

## Not covered

- **An administrator signing in.** The administrator in this run became a viewer before signing in. The unit tests show the console gives an administrator the user list without actions, and `ConsoleUserTest` shows the API refuses an administrator every change to console users.
- **A session that is open when its user is disabled, demoted or reset.** That needs two browsers at once. `ConsoleUserTest` covers it against the real API: the next request answers `401`.
- **The refusals for the only owner (`last_owner`) and for the own account (`own_account`).** The console never offers those actions. The API's tests cover the refusals, and a unit test covers how the console shows `last_owner`.
- **Checking the signatures of the device configuration** in this script (see run 1).
- As before: HTTPS and a real reverse proxy, browsers other than Chrome, Windows, screen readers, and real phones.
