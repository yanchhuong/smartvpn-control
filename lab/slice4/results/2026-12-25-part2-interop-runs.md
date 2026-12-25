# Phase 1 Slice 4, part 2: signed configuration and endpoints against the real Cloud API

- Date: 2026-12-25, about 07:46 (run 1) and 07:47 (run 2), +07
- Host: macOS 26.5.2, arm64
- Engine: `vpn client/cmd/smartvpn-engine`, built once with Go 1.27.5 for darwin/arm64 and used for both runs. Two binaries:
  - one built with the development root key that `LocalDevServer` printed (`-ldflags "-X smartvpn/engine/internal/trust.devRootKey=…"`);
  - one built without a root key, to check that it refuses.

  Each device is the binary run as a separate process with its own key folder.
- API: `cloud-api/` `LocalDevServer` (test code), Java 21.0.13.1, embedded PostgreSQL, `http://127.0.0.1:8085`, connected as the limited role made by `migrate`. Each run used a fresh database.
  - The development signing keys in `cloud-api/target/dev-signing/` were kept between runs, so both runs used the same root and online key.
  - The Cloud session checked that the compiled classes and migrations used match `cloud-api/src`, including every rule it had planted faults in.
- Administrator: through the console API (`/api/v1`), with a real TOTP code.
- Script: [`lab/slice4/enroll-e2e.mjs`](../enroll-e2e.mjs), Node 22.24.0, no dependencies:

  ```
  node lab/slice4/enroll-e2e.mjs <dev-server-log> <engine-binary> <output-dir> <engine-without-root>
  ```

- No tunnel is built. `connect` needs Linux and root, and these runs are on macOS. `cloud-config` checks the configuration and shows it only ([design §10](../../../docs/design/client-slice-4.md#10-part-2-the-signed-configuration-and-the-tunnel-engine-side)).

What these runs show is that the engine and Cloud agree on the signed wire format of [D-SVPN-018](../../../docs/decisions.md) and [D-SVPN-019](../../../docs/decisions.md), as described in [cloud-api-slice-3.md §6 and §11](../../../docs/design/cloud-api-slice-3.md#11-signed-configuration-and-tunnel-addresses-d-svpn-018-d-svpn-019). Both sides were built from that description, separately, by two sessions.

## Run 1: 34 of 34 passed

Configurations were signed by online key `_jPNS-zik2A_Qub-uXG6dwGAEEieBJqPDh9IABNjFI0` from key set version 1. The tenant's block was 100.121.0.0/16, and the devices got 100.121.1.0/32 and 100.121.1.1/32.

## Run 2: 34 of 34 passed

Run 2 repeated run 1 on a fresh database with the same binaries and no code changes. The tenant's block was 100.76.0.0/16 this time, so each tenant gets its own random /16.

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
| 10 | `cloud-status -wait` sees the approval by itself and exits 0 (7.5 s after approval) | PASS |
| 11 | Approved, no connection yet: configuration with roles [client] and no peers | PASS |
| 12 | **New.** The configuration is signed by an online key from a key set the engine verified against its built-in root (D-SVPN-019) | PASS |
| 13 | **New.** The approved device has a tunnel address: a /32 in 100.64.0.0/10, outside the reserved first /24 (D-SVPN-018) | PASS |
| 14 | **New.** The verified key set and configuration are stored with mode 0600 | PASS |
| 15 | **New.** An engine built without a root key refuses the configuration (exit 3) | PASS |
| 16 | With a connection, each device's configuration lists the other with its WireGuard public key | PASS |
| 17 | **New.** Each peer is allowed exactly the other device's own address, both in the tenant's /16 | PASS |
| 18 | **New.** The configuration version went up (1, then 2 once the connection exists) | PASS |
| 19 | **Changed.** `cloud-config` shows the checked configuration, says it is shown only, and says the peer cannot be reached because neither device has an endpoint | PASS |
| 20 | **New.** laptop-a reports its endpoint with a signed request, and laptop-b's configuration gives it for laptop-a | PASS |
| 21 | **New.** Cloud refuses an endpoint inside the tenant's tunnel block, and the engine saves nothing (exit 3) | PASS |
| 22 | **New.** Clearing the endpoint removes it from laptop-b's configuration | PASS |
| 23 | A rejected device: state rejected, exit 3 | PASS |
| 24 | A revoked device: state revoked, exit 3, and no configuration | PASS |
| 25 | The revoked device disappears from its peer's configuration | PASS |
| 26 | Enrolling an enrolled machine again is refused locally, before anything is sent | PASS |
| 27 | A lost enrollment record is restored from Cloud with a signed request, and the code is not used up | PASS |
| 28 | That code still enrolls another device afterwards | PASS |
| 29 | Plain HTTP to a remote address is refused (exit 2) | PASS |
| 30 | An unreachable Cloud gives cloud-unreachable (exit 1) | PASS |
| 31 | The audit log has each enrollment request, the refused one as a failure (4 successes, 2 failures) | PASS |
| 32 | No enrollment code or key on any engine command line | PASS |
| 33 | No enrollment code, private key or authenticator key in any engine output | PASS |
| 34 | No enrollment code or private key in the Cloud API's log | PASS |

Checks 1–11, 16 and 23–34 are part 1's checks ([2026-12-24 runs](2026-12-24-enroll-runs.md)). They passed again against the signed format. Check 19 replaces part 1's "not applied (unsigned, no addresses)" check.

Check 19 covers [D-SVPN-018](../../../docs/decisions.md) point 6: when neither device of a connection has an endpoint, the engine says so. The Cloud session reports that the console now says it too, on the Connections page. These runs did not check the console.

## What the engine printed

From run 2. The key folder paths are shortened. All keys here are throwaway development keys, and only public keys and IDs appear.

The configuration once a connection exists:

```
configuration for laptop-a (ID 63098da5-10fe-4cf0-a900-3117f1821812), version 4
  signed by Cloud key _jPNS-zik2A_Qub-uXG6dwGAEEieBJqPDh9IABNjFI0 (key set version 1); signature and content checked
  issued 2026-12-25T00:47:45Z, valid until 2026-12-26T00:47:45Z
  roles: client
  tunnel address: 100.76.1.0/32
  peers (1):
    - laptop-b (ID 714d95d7-f5ad-49a7-a55f-214d33807a01), address 100.76.1.1/32, no endpoint (it connects out)
      WireGuard public key 0WXNFtRT0VPFS2D+7EAFdCiiaW7nA7hHNSNstsqySVU=
  1 peer(s) cannot be reached: neither they nor this device has an endpoint
Shown only: connect builds the tunnel from it.
```

The version here is 4, not 2, because the script reads the configuration several times. Each request is signed again, with a new configuration ID and version. Check 18 compares the configuration before and after the connection.

Reporting an endpoint (`cloud-endpoint -set 192.0.2.10:51820`):

```
Smart Axus Cloud now gives 192.0.2.10:51820 to this device's peers.
Make sure that UDP port is open (and forwarded, behind a router) to this machine.
Run connect to apply the new listen port.
```

laptop-b's next configuration then had, for laptop-a, `"allowedIps": ["100.76.1.0/32"]` and `"endpoint": "192.0.2.10:51820"`.

An endpoint inside the tunnel block (`-set 100.76.1.0:51820`), exit 3:

```
refused by Smart Axus Cloud: The endpoint 100.76.1.0:51820 is inside this organization's tunnel addresses. Give the address the device has on its own network or on the Internet.
Nothing was changed.
```

The engine built without a root key, exit 3:

```
error: this engine build has no Smart Axus root key, so it cannot check configurations from Smart Axus Cloud; a development build needs one at build time (-ldflags "-X smartvpn/engine/internal/trust.devRootKey=..."), and release builds get theirs from the root key ceremony
```

Each command's full output was kept for both runs, outside the repository. The key folders there hold private keys, so they are not copied here.

The API's log had the same two expected warnings as part 1: x64 PostgreSQL binaries on ARM, and the two-step sign-in key file was created. After each run, the server was stopped, and its database and two-step sign-in key file were deleted.

## Notes

- The first device in a tenant gets `x.y.1.0/32`. That is a valid /32 and the engine accepts it. Some Windows software has treated addresses that end in `.0` as invalid, so check this on the Windows test machine before relying on it.
- The engine checks the signed configuration only. It does not yet check a key set at enrollment, because Cloud's enrollment answer has none. D-SVPN-019 point 4's "and at enrollment" is not built on either side this round, and both sessions recorded this.

## Not covered by these runs

- `connect` and `run` against this Cloud. No tunnel was built, and the WireGuard device was not touched. These are covered against a fake Cloud in the unit tests only ([design §10.7](../../../docs/design/client-slice-4.md#107-verification)). Done since, on the Linux lab VMs: [2026-12-25-part2-linux-tunnel-runs.md](2026-12-25-part2-linux-tunnel-runs.md).
- Traffic between two devices through a tunnel built from a Cloud configuration.
- Windows and Linux; real HTTPS with a public certificate; a proxy; a wrong clock; carrier-grade NAT; IPv6 endpoints on a real network.
- Key rotation, and a key set with more than one online key, against the real Cloud.
- Typing the code in a terminal: the script sends it through a pipe.

## Runs 3 and 4, the key set at enrollment: 37 of 37

Later on 2026-12-25, after both sides of D-SVPN-019 point 4 were built. Cloud's enrollment answer now carries the signed key set, and `enroll` checks and stores it ([client-slice-4.md §10.2](../../../docs/design/client-slice-4.md#102-the-key-set)). The script gained three checks at its end, so checks 1 to 34 keep their numbers:

| # | Check | Run 3 | Run 4 |
|---|---|---|---|
| 35 | Enrollment verifies the key set in Cloud's answer against the built-in root and stores it (0600), before any configuration: the same key set `/config` sends | PASS | PASS |
| 36 | An engine built without a root is refused at enrollment (exit 3), with the record kept and no key set stored | PASS | PASS |
| 37 | No enrollment code or private key in that output either | PASS | PASS |

Checks 1 to 34 passed in both runs.
- Setup: each run used a fresh database. Both engines (with the development root, and without a root) were built for darwin/arm64 from the current source. Cloud's compiled classes were checked to be newer than every source file, and include the Cloud session's enrollment change.
- Before these runs, the device's first key set was stored only by its first `cloud-config`.

