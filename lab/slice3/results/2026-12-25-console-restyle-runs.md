# Phase 1 Slice 3: admin web console after the restyle, end-to-end runs

- Date: 2026-12-25, about 06:41 to 06:46 +07
- What changed since the [2026-12-24 runs](2026-12-24-console-runs.md): the console was restyled to follow the Cloud screen of the UI sample (`smart-vpn-ui 2/`). It got a new frame with a top menu and an Overview page, tables with paging, side panels for details and forms, and a light and dark theme. Each page keeps the business rules it had before. The API was not changed.
- Host: macOS 26.5.2, arm64
- Browser: Google Chrome 159.0.8154.113, headless, a new empty profile each run
- Console: `web-dashboard/` built with `npm run build`, served by `vite preview` on `http://localhost:4173`, which forwards `/api` to the API
- API: `cloud-api/` `LocalDevServer` (test code), Java 21.0.13, embedded PostgreSQL 17.12, `http://127.0.0.1:8085`, on a fresh database for each run, connected as the limited role made by `migrate`
- Script: [`lab/slice3/console-e2e.mjs`](../console-e2e.mjs), Node 22.24.0, no dependencies. It was updated for the new layout: the menu, row menus, side panels, the approval checkbox, the theme and a phone-sized window.
- Devices: the script plays two devices the way the Go Engine will. Each device makes its own Ed25519 identity key and X25519 WireGuard key and sends only the public halves. No tunnel is built.

## Run 1: stopped after 14 checks

The fault was in the script, not in the console. One wait returned a page element instead of `true`. Chrome could not send that element back to the script ("Object reference chain is too long"), so the script stopped at check 15. Checks 1 to 14 had passed.

Deleting Chrome's profile afterwards sometimes failed because Chrome was still writing to it. The script now waits for Chrome to exit before it deletes the profile.

## Run 2: 33 of 33 passed

This run used the corrected script on a new database. The screenshots, checked by eye, showed three things to change:

- the copy button stretched across the whole panel;
- a "+2" badge beside the approved-device count read like a change in the number;
- the audit log's columns did not line up from row to row.

All three were fixed, and the script got its phone-size check (check 27 below).

## Run 3: 34 of 34 passed

This run checked the fixes. The browser console still held Chrome's two notes about the password forms: "Password forms should have (optionally hidden) username fields" and "Multiple forms should be contained in their own form elements". Each password form now carries the account's email in a hidden username field, placed first in the form.

## Run 4: 34 of 34 passed

This run used the final code on a new database:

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
| 16 | Both devices approved from the console, each after a confirmation showing its identity key ID. One was approved from the Devices row menu and one from the Overview to-do list | PASS |
| 17 | An approved device without a connection gets a configuration with no peers | PASS |
| 18 | After the connection, each device's configuration lists the other's WireGuard public key | PASS |
| 19 | The revoked device's requests are refused (401 `device_revoked`) | PASS |
| 20 | The revoked device is gone from the other device's peers | PASS |
| 21 | The console shows the connection ended by the revocation | PASS |
| 22 | The audit log page shows every step taken | PASS |
| 23 | The audit log names the revoked device and the connections it ended | PASS |
| 24 | The audit log shows the refused reuse of a code | PASS |
| 25 | A later sign-in asks for the authenticator code after the password | PASS |
| 26 | Sign-in with password and a fresh code works, back on the page that was open | PASS |
| 27 | On a phone-sized window (390 × 844) the menu opens from the menu button and leads to a page | PASS |
| 28 | Session cookie: HttpOnly, SameSite=Strict, unreadable by scripts | PASS |
| 29 | CSRF cookie: SameSite=Strict, readable by the console as designed | PASS |
| 30 | No password, TOTP code, authenticator key or enrollment code in storage, cookies, the address or the browser console | PASS |
| 31 | Until a theme is chosen, localStorage and sessionStorage are empty | PASS |
| 32 | Afterwards localStorage holds only the theme (`{"theme":"dark"}`), and sessionStorage nothing | PASS |
| 33 | No Content Security Policy violation | PASS |
| 34 | No script errors in the browser console (expected 401/403 answers aside) | PASS |

The browser console held only two lines, both expected. Each was a `401` from the sign-in check: one when the console opened (`[after start]`) and one after signing out (`[after 12-audit-log]`). Chrome's notes about the password forms were gone.

Screenshots were taken at each step: sign-in, both setup steps, the empty overview, a code shown once, the code list, pending devices, the approval dialog, the overview's to-do list, a new connection, connections, devices after revocation, the audit log, the overview in the dark theme, and the overview, menu and devices on a phone-sized window. All of them were checked by eye. They are not kept in the repository.

The script read the development server's temporary password from the server's own output and never printed it. The cookies were not marked `Secure` because `LocalDevServer` serves plain HTTP. The deployed API marks them `Secure`; `RealServerTest` checks this.

## Not covered

- A viewer signing in with a real account. No operator command makes a viewer yet. The unit tests show the console hides every change from a viewer, and the API refuses a viewer's changes (`PermissionTest`).
- HTTPS and a real reverse proxy in front of the console and the API.
- Browsers other than Chrome, Windows, and screen readers. The phone-sized window was Chrome's emulation on this Mac, not a real phone.
- A session ending through idle time or age while the console is open. The console's handling of a `401` is covered by a unit test.
