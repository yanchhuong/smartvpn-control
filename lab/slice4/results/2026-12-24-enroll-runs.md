# Phase 1 Slice 4, part 1: engine enrollment against the real Cloud API

- Date: 2026-12-24, about 21:26 (run 1) and 21:28 (run 2), +07
- Host: macOS 26.5.2 (build 25F84), arm64
- Engine: `go/cmd/smartvpn-engine` (the folder is `vpn client/` since 2026-12-25) built with Go 1.27.5 for darwin/arm64. Each device is the binary run as a separate process with its own key folder
- API: `cloud-api/` `LocalDevServer` (test code), Java 21.0.13.1, embedded PostgreSQL, `http://127.0.0.1:8085`, on a fresh database each run, connected as the limited role made by `migrate`
- Administrator: through the console API (`/api/v1`), the same calls the web console makes, with a real TOTP code
- Script: [`lab/slice4/enroll-e2e.mjs`](../enroll-e2e.mjs), Node 22.24.0, no dependencies
- No tunnel is built: Cloud's configuration has no addresses yet and is not applied ([design §1](../../../docs/design/client-slice-4.md#1-what-part-1-is))

## Run 1: 25 of 25 passed

All checks passed. Reading the saved outputs showed one wording problem: when Cloud could not be reached during `enroll`, the message ended "nothing was changed", but the engine had already created the machine's keys. The message now ends "then try again". The same words were removed from the server-error message.

## Run 2: 25 of 25 passed

After that change, on a new empty database, with the engine rebuilt:

| # | Check | Result |
|---|---|---|
| 1 | Administrator signed in and finished setup through the console API | PASS |
| 2 | Engine enrolls with a code read from standard input; Cloud answers waiting for approval | PASS |
| 3 | The engine warned that plain HTTP is for development only | PASS |
| 4 | Key folder 0700; WireGuard key, identity key and enrollment record 0600 | PASS |
| 5 | `cloud-status`: waiting-for-approval, exit 6 | PASS |
| 6 | `cloud-config` before approval: no configuration, exit 6 | PASS |
| 7 | Cloud lists the device as PENDING, with the device's own WireGuard public key and identity key ID | PASS |
| 8 | A used code is refused (code-refused, exit 3), and no record is left | PASS |
| 9 | A second device enrolls with its own code | PASS |
| 10 | `cloud-status -wait` sees the approval by itself and exits 0 (7.5 s after approval; it asks every 10 s) | PASS |
| 11 | Approved, no connection yet: configuration with roles [client] and no peers | PASS |
| 12 | With a connection, each device's configuration lists the other with its WireGuard public key | PASS |
| 13 | `cloud-config` says the configuration is not applied (unsigned, no addresses) | PASS |
| 14 | A rejected device: state rejected, exit 3 | PASS |
| 15 | A revoked device: state revoked, exit 3, and no configuration | PASS |
| 16 | The revoked device disappears from its peer's configuration | PASS |
| 17 | Enrolling an enrolled machine again is refused locally, before anything is sent | PASS |
| 18 | A lost enrollment record is restored from Cloud with a signed request, and the code is not used up | PASS |
| 19 | That code still enrolls another device afterwards | PASS |
| 20 | Plain HTTP to a remote address is refused (exit 2) | PASS |
| 21 | An unreachable Cloud gives cloud-unreachable (exit 1) | PASS |
| 22 | The audit log has each enrollment request, the refused one as a failure (4 successes; 2 failures: the used code, and the identity already registered in check 18) | PASS |
| 23 | No enrollment code or key on any engine command line | PASS |
| 24 | No enrollment code, private key or authenticator key in any engine output | PASS |
| 25 | No enrollment code or private key in the Cloud API's log | PASS |

Checks 23 to 25 search for each enrollment code (with and without dashes), each private key file's content (base64, base64url and hex), and the authenticator key. The Cloud API's log holds the development administrator's temporary password by design (`LocalDevServer` prints it once); that is not searched for.

The API's log had two warnings, both expected: PostgreSQL's x64 binaries run on this ARM machine, and the two-step sign-in key file was created.

## What the engine printed

Enrollment (keys and IDs from run 1; the key folder path shortened):

```
created this machine's WireGuard key pair
created this machine's identity key pair
Smart Axus Cloud accepted the enrollment request.
  device:               laptop-a (ID 33668922-ed45-4256-9bca-b6d0c20cf3c1)
  tenant ID:            a07651e8-a12d-4434-8f1d-41103d06afde
  identity key ID:      QUMdSiPHA_kD_L5pSQ0NNXLcB6SFExtatvOpsNQQbhE
  WireGuard public key: coe56fdPt77gdlhiggEPEb1TEe//OXonC7JiwC+7Lmc=
Only public keys were sent; the private keys stay in …/keys-laptop-a.
state: waiting-for-approval
  Waiting for an administrator to approve this device in Smart Axus Cloud.
Next: run "smartvpn-engine cloud-status -wait 30m" to wait for the decision.
```

Waiting, then the administrator approves:

```
asking http://127.0.0.1:8085 every 10s, for at most 2m0s (Ctrl-C stops)
21:26:29  state: waiting-for-approval
  Waiting for an administrator to approve this device in Smart Axus Cloud.
21:26:39  state: approved
  An administrator approved this device.
```

The configuration once a connection exists:

```
configuration for laptop-a (ID 33668922-ed45-4256-9bca-b6d0c20cf3c1), issued 2026-12-24T14:26:39Z
  roles: client
  peers (1):
    - laptop-b (ID c6c3eecf-7b66-4e5e-805f-af9c154f04ad), WireGuard public key JCzOYhVnkxjffPJzH3WJHRrsbPFz0nGDugLZugl41jc=
Not applied: this configuration is not yet signed by Smart Axus Cloud and has no tunnel addresses, allowed ranges or endpoints, so the engine does not use it to change this machine.
```

Each command's full output was kept for the run, outside the repository. These are throwaway development keys, and only public keys and IDs appear above.

## Not covered by these runs

Windows; Linux; real HTTPS with a public certificate; a proxy; a wrong clock; a suspended tenant (covered against a fake Cloud in the unit tests only); typing the code in a terminal (the script sends it through a pipe).
