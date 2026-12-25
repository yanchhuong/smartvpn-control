# Phase 1 Slice 3: admin web console, end-to-end runs

- Date: 2026-12-24, about 20:58 to 21:05 +07
- Host: macOS 26.5.2, arm64
- Browser: Google Chrome 159.0.8154.113, headless, a new empty profile each run
- Console: `web-dashboard/` built with `npm run build`, served by `vite preview` on `http://localhost:4173`, which forwards `/api` to the API
- API: `cloud-api/` `LocalDevServer` (test code), Java 21.0.13, embedded PostgreSQL 17.12, `http://127.0.0.1:8085`, on a fresh database, connected as the limited role made by `migrate`
- Script: [`lab/slice3/console-e2e.mjs`](../console-e2e.mjs), Node 22.24.0, no dependencies
- Devices: two played by the script as the Go Engine will be. Each makes its own Ed25519 identity key and X25519 WireGuard key, sends only the public halves, signs its enrollment proof and its later requests. No tunnel is built: this slice is about Cloud registration, not the data plane.

## Run 1: 22 of 23

The fault was in the script, not the console. After signing out on the audit log page and signing in again, the console opened the audit log again: it returns to the page that was open. The script waited for the Devices page instead, and timed out. The sign-in itself had worked: the audit log's newest record was the new sign-in.

The run's screenshots showed two labels worth changing, now changed: an enrollment attempt with a used code was attributed to "Not signed in", now "Unidentified"; "Mfa enabled" now reads "Two-step sign-in turned on".

## Run 2: 29 of 29 passed

After fixing the script's wait and the two labels, on a new empty database:

| # | Check | Result |
|---|---|---|
| 1 | Console opens on the sign-in page, without sign-up | PASS |
| 2 | First sign-in with the temporary password opens only the password step | PASS |
| 3 | After the new password, the two-step sign-in step follows | PASS |
| 4 | The QR code is drawn | PASS |
| 5 | Two-step sign-in turned on with a real TOTP code; the console opens | PASS |
| 6 | The MFA key file was created owner-only | PASS |
| 7 | Two codes created; shown once as XXXX-XXXX-XXXX | PASS |
| 8 | The list shows the codes' records but never the codes | PASS |
| 9 | Both devices enroll with the codes and are pending (201, 201) | PASS |
| 10 | A used code is refused (403 `invalid_enrollment_code`) | PASS |
| 11 | A pending device gets no configuration | PASS |
| 12 | The console shows both devices waiting for approval | PASS |
| 13 | Both devices approved from the console, each after a confirmation showing its identity key ID | PASS |
| 14 | An approved device without a connection gets a configuration with no peers | PASS |
| 15 | After the connection, each device's configuration lists the other's WireGuard public key | PASS |
| 16 | The revoked device's requests are refused (401 `device_revoked`) | PASS |
| 17 | The revoked device is gone from the other device's peers | PASS |
| 18 | The console shows the connection ended by the revocation | PASS |
| 19 | The audit log page shows every step taken | PASS |
| 20 | The audit log names the revoked device and the connections it ended | PASS |
| 21 | The audit log shows the refused reuse of a code | PASS |
| 22 | A later sign-in asks for the authenticator code after the password | PASS |
| 23 | Sign-in with password and a fresh code works, back on the page that was open | PASS |
| 24 | Session cookie: HttpOnly, SameSite=Strict, unreadable by scripts | PASS |
| 25 | CSRF cookie: SameSite=Strict, readable by the console as designed | PASS |
| 26 | No password, TOTP code, authenticator key or enrollment code in storage, cookies, the address or the browser console | PASS |
| 27 | localStorage and sessionStorage are empty | PASS |
| 28 | No Content Security Policy violation | PASS |
| 29 | No script errors in the browser console (expected 401/403 answers aside) | PASS |

The browser console held three lines: two `401` answers (the sign-in check at start and after signing out, both expected) and Chrome's note that the password forms had no username field. That note is addressed since: the password forms now carry the email in a hidden username field so password managers save the right account. The console was rebuilt and its 42 unit tests passed again after that change; the end-to-end run was not repeated for it.

Screenshots of each step were taken and checked by eye (sign-in, both setup steps, empty devices, a code shown once, the code list, pending devices, the approval dialog, a new connection, connections, devices after revocation, the audit log). They are not kept in the repository.

The development server's temporary password was read by the script from the server's own output and never printed. The cookies were not marked `Secure` in these runs, because `LocalDevServer` serves plain HTTP; the deployed API marks them `Secure` (`RealServerTest` checks that).

## Not covered

- A viewer signing in with a real account: there is no operator command for a viewer yet. The console hides every change for a viewer (unit tests), and the API refuses them (`PermissionTest`).
- HTTPS and a real reverse proxy in front of the console and the API.
- Browsers other than Chrome, phone-sized screens and screen readers.
- Session end by idle time or age while the console is open (the console's handling of a `401` is a unit test).
