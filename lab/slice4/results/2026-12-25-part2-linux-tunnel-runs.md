# Phase 1 Slice 4, part 2: a tunnel on Linux built from Cloud's signed configuration

- Date: 2026-12-25, about 08:17 (run 1), 08:20 (run 2), 08:22 (run 3), 08:57 (run 4, after the engine's layout change), and 20:07 to 20:16 (runs 5 to 7, after the root tool and D-SVPN-026), +07
- Machines:
  - this Mac: macOS 26.5.2, arm64, which runs the Cloud API and the script;
  - vm-a and vm-b: Multipass 1.17.2 VMs with Ubuntu 26.04.1 LTS, kernel 7.0.0-48-generic, arm64, and wireguard-tools v1.0.20250521. These are Slice 1's lab VMs.
- Engine: `vpn client/cmd/smartvpn-engine`, built once with Go 1.27.5 for linux/arm64 with the development root key, and used for every run. It runs as root on each VM.
- API: `cloud-api/` `LocalDevServer`, Java 21.0.13.1, embedded PostgreSQL, a fresh database for each run. It listens on the Mac's loopback address only.
  - Its compiled classes were current with `cloud-api/src`: the newest source file and the newest compiled file were both from 07:39:48.
  - `cloud-api/target/dev-signing/` was kept, so every run used the same root and online key.
- Script: [`lab/slice4/tunnel-e2e.mjs`](../tunnel-e2e.mjs), Node 22.24.0, with no dependencies. The administrator's console calls are in [`console.mjs`](../console.mjs).

## What was set up

```
 this Mac                                      vm-a 192.168.252.2              vm-b 192.168.252.3
 ┌───────────────────────────┐   ssh -R        ┌──────────────────────┐        ┌──────────────────────┐
 │ Cloud API 127.0.0.1:8085  │◀────────────────│ 127.0.0.1:8085       │        │ 127.0.0.1:8085 ──────┼──▶ (ssh -R to the Mac)
 │ tunnel-e2e.mjs (admin)    │                 │ smartvpn-engine      │        │ smartvpn-engine      │
 └───────────────────────────┘                 │ svpn1 100.x.1.0/32   │◀══════▶│ svpn1 100.x.1.1/32   │
                                               │ listens on UDP 51822 │  UDP   │ no endpoint, sends a │
                                               │ (its endpoint)       │        │ keepalive every 25 s │
                                               └──────────────────────┘        └──────────────────────┘
```

- **The way to the API.** The engine sends plain HTTP only to a loopback address. The script therefore opens an SSH connection from the Mac out to each VM, with a remote forward. Each VM's engine then reaches the API at the VM's own `127.0.0.1:8085`. Nothing listens on the Mac's network, so the Mac's firewall, which is on, does not need to allow anything.
- **The tunnel** is a new interface `svpn1`, so Slice 1's `wg0` (10.200.0.0/24, UDP 51820) and Slice 2's `svpn0` (10.201.0.0/24, UDP 51821) are not touched.
  - vm-a reports the endpoint `192.168.252.2:51822` to Cloud.
  - vm-b reports none, so it connects out.
- **Everything the run adds is removed at the end,** also when a check fails:
  - the engine and its key folder;
  - `svpn1`;
  - the `systemd-run` unit;
  - one line in `~ubuntu/.ssh/authorized_keys`, a throwaway key;
  - one firewall rule on vm-a.

  The last check compares each VM with how it was before. This includes fingerprints of `wg0` and `svpn0`, and hashes of `authorized_keys` and of the firewall rules.

## Run 1: 19 of 24 passed

| Failed check | Cause |
|---|---|
| The engine is installed and reaches the API | A mistake in the script: the API answers the CSRF call with 204, and the script expected 200. Enrollment over the same path worked right after it |
| Ping between the tunnel addresses | **vm-a's firewall** (`ufw`) allows only UDP 51820 and 51821, the ports Slices 1 and 2 opened, so it dropped vm-b's handshakes to 51822. vm-b sent 296 bytes and received none |
| `status`: connected | The same cause. Both VMs said `waiting-for-handshake` (exit 5) and did not claim a connection, which is the right answer |
| `run` keeps the tunnel up, then removes it when stopped | The same cause: the check pings. The journal shows the tunnel removed "because the engine is stopping" |
| Revocation while `run` is running | The same cause: the check pings first. The revocation part worked: 53 s after it, the tunnel was gone, the stored configuration was deleted and `run` had stopped |

`cloud-endpoint -set` tells the operator "Make sure that UDP port is open (and forwarded, behind a router) to this machine". The engine does not open ports in the host firewall, and it should not do so silently.

After run 1, the script was changed in two ways:
- it accepts any 2xx answer from the CSRF call;
- it now does what an operator would do after `cloud-endpoint`: it allows UDP 51822 on vm-a, from vm-b's address only, and removes that rule at the end.

The firewall finding also became a check: before the port is open, `status` must not say connected.

## Runs 2 and 3: 26 of 26 passed

Run 3 repeated run 2 on a fresh database, with no changes. The addresses differ between runs because each tenant gets its own random /16: 100.72.0.0/16 in run 2 and 100.99.0.0/16 in run 3.

| # | Check | Result |
|---|---|---|
| 1 | Before: no `svpn1`, no route in 100.0.0.0/8, no files, key line or firewall rule of this run on either VM | PASS |
| 2 | Administrator signed in and finished setup through the console API | PASS |
| 3 | The engine is installed on both VMs, and each reaches the API at its own loopback address | PASS |
| 4 | vm-a enrolls with a code read from standard input and waits for approval | PASS |
| 5 | vm-b enrolls the same way | PASS |
| 6 | On Linux: key folder 0700 and key files 0600, owned by root | PASS |
| 7 | The administrator approves both devices and allows a connection between them | PASS |
| 8 | vm-a reports its endpoint `192.168.252.2:51822` with a signed request | PASS |
| 9 | Each VM has a verified configuration with its own /32 and the other VM as its only peer | PASS |
| 10 | `connect` builds the tunnel on both VMs (exit 0) | PASS |
| 11 | vm-a: `svpn1` has Cloud's address and its own key, listens on 51822, and allows only vm-b's address | PASS |
| 12 | vm-b: it allows only vm-a's address, uses vm-a's endpoint from Cloud, and sends a keepalive every 25 s because it has no endpoint | PASS |
| 13 | Each VM routes the other's tunnel address into `svpn1`, and nothing else in 100.64.0.0/10 | PASS |
| 14 | While vm-a's firewall blocks UDP 51822: `status` says waiting-for-handshake, not connected (exit 5) | PASS |
| 15 | vm-a's firewall allows UDP 51822 from vm-b's address only | PASS |
| 16 | Ping between the two tunnel addresses, both ways, with no loss, after a WireGuard handshake | PASS |
| 17 | `status`: connected on both VMs, with a recent handshake and the routes in place (exit 0) | PASS |
| 18 | `run` keeps the tunnel up, and removes it when systemd stops it with SIGTERM | PASS |
| 19 | Revoked while `run` is running: within one round (1 minute) it removes the tunnel, deletes the stored configuration and stops. It took 56 s in both runs | PASS |
| 20 | vm-a's next `connect` removes the revoked vm-b: no peer, and no route to its address | PASS |
| 21 | `disconnect` removes `svpn1` and leaves no route in 100.64.0.0/10 | PASS |
| 22 | No enrollment code or key on any engine command line | PASS |
| 23 | No enrollment code, private key or authenticator key in any engine output or in the `run` journal | PASS |
| 24 | No enrollment code or private key in the Cloud API's log | PASS |
| 25 | Afterwards: `wg0` and `svpn0` unchanged on both VMs | PASS |
| 26 | Afterwards: no `svpn1`, no route in 100.0.0.0/8, no files of this run; `authorized_keys` and firewall rules exactly as before | PASS |

The fingerprints of `wg0` and `svpn0` were the same before and after every run, including run 1.

## Run 4, after the layout change: 26 of 26 passed

The engine's code was split into `internal/core/` (shared by every role) and `internal/client/` (the Client role); see [vpn client/README.md](<../../../vpn client/README.md#layout>). After that change, the engine was built again exactly as [lab/README.md](../../README.md) says, with the root's linker path now `smartvpn/engine/internal/core/trust.devRootKey`. It was run once more on a fresh database. All 26 checks passed, with the same results as runs 2 and 3: 0% loss both ways, and the revoked device's tunnel gone 56 s after the revocation.

## Runs 5 to 7, later the same day: 25 of 26, then 26 of 26 twice

What had changed since run 4:
- the engine: two small helpers in `internal/core/trust` for the offline root tool, and one comment;
- Cloud: configurations now last 72 hours (D-SVPN-026), and `LocalDevServer` prints its signing-key line.

The engine was built again for linux/arm64 with the same development root. Cloud's compiled classes were checked to be newer than every source file before each start. Each run used a fresh database.

**The VM clocks were 9 hours 42 minutes slow** before run 5 (about 34,950 s), again most likely from the VMs pausing while the Mac slept. This time `chronyc makestep` did nothing. chrony could reach its servers, but it marked them all unusable, because its samples had moved by about 275 s between polls. Each VM's clock was set from the Mac's (`date -u -s @<Mac epoch>`). Afterwards chrony saw consistent offsets of about 1 s, well inside the engine's 10-minute tolerance.

**Run 5: 25 of 26.** Check 16, the ping, failed:
- vm-b to vm-a lost 3 of 3;
- vm-a to vm-b lost 1 of 3, and its first ping got "Destination address required";
- `status` said connected on both VMs right afterwards (check 17), and every later ping in the run had no loss.

The cause was the script, not the engine. It pinged straight after opening vm-a's port, and checked for a handshake only afterwards. While the port was blocked, vm-b's handshake attempts were dropped, and WireGuard retries every 5 s. Until a handshake succeeds, WireGuard holds vm-b's packets, and vm-a cannot send to vm-b at all: vm-b has no endpoint, so vm-a learns its address only from vm-b's handshake. The handshake landed during the pings: vm-a's second ping, about 3 to 4 s after the port opened, already had a reply. Runs 2 to 4 had started their pings after a handshake by chance.

The script now waits for the handshake to reach vm-a, polling for up to 35 s, before it pings. It still requires no loss both ways, and it reports how long the handshake took. The check keeps its number and name ("… after a WireGuard handshake"), which it now matches.

**Runs 6 and 7: 26 of 26 passed.**
- Handshake 5 s (run 6) and 1 s (run 7) after the port opened.
- 0% loss both ways.
- The revoked device's tunnel was gone 55 s (runs 5 and 6) and 56 s (run 7) after the revocation.
- `wg0` and `svpn0` had the same fingerprints before and after, as in runs 1 to 4.

## What the engine printed

From run 3, on vm-b. Only public keys and IDs appear, and they are throwaway development keys.

`connect`:

```
Smart Axus Cloud sent configuration version 4; its signature and content were checked.
applied 6 change(s):
  - create WireGuard interface svpn1
  - load this machine's private key from the key store into svpn1
  - add peer fbfd0162-240d-4506-8c46-b417faca1124 (/juoHkFn…)
  - add address 100.99.1.1/32
  - bring svpn1 up
  - add route 100.99.1.0/32 via svpn1
verified: the system now matches the configuration
tunnel svpn1: address 100.99.1.1/32, 1 peer(s); configuration version 4, valid until 2026-12-26 08:22 +07
  this device has no endpoint: it only connects out
  - vm-a (fbfd0162-240d-4506-8c46-b417faca1124) 100.99.1.0/32: reached at 192.168.252.2:51822
note: development build; it trusts the development root key it was built with
```

`status -json` after the pings (shortened):

```json
{
  "interface": "svpn1",
  "connected": true,
  "peers": [
    {
      "name": "fbfd0162-240d-4506-8c46-b417faca1124",
      "state": "connected",
      "detail": "handshake 3s ago; all 1 allowed ranges route through svpn1",
      "endpoint": "192.168.252.2:51822",
      "receive_bytes": 860,
      "transmit_bytes": 1096
    }
  ],
  "config_version": 4,
  "config_expired": false
}
```

The `run` journal when the administrator revoked vm-b (the "note:" line left out):

```
keeping svpn1 matched to Smart Axus Cloud's configuration, checking every 1m0s (Ctrl-C stops and removes the tunnel)
--- 2026-12-25 08:22:43
Smart Axus Cloud sent configuration version 7; its signature and content were checked.
no changes: the system already matches the configuration
tunnel svpn1: address 100.99.1.1/32, 1 peer(s); configuration version 7, valid until 2026-12-26 08:22 +07
  this device has no endpoint: it only connects out
  - vm-a (fbfd0162-240d-4506-8c46-b417faca1124) 100.99.1.0/32: reached at 192.168.252.2:51822
--- 2026-12-25 08:23:44
state: revoked
  An administrator revoked this device. Smart Axus Cloud gives it no configuration, and other devices no longer list it as a peer.
removed interface svpn1 and its routes, because Smart Axus Cloud says this device is revoked
Stopping: only an administrator, or enrolling again, can change this.
smartvpn-s4lab-run.service: Main process exited, code=exited, status=3/NOTIMPLEMENTED
```

Exit code 3 means "refused" in the engine; systemd's label `NOTIMPLEMENTED` is only its generic name for that number.

Each command's full output was kept for every run, outside the repository. The throwaway SSH keys were deleted.

## Findings

- **The VMs' clocks were 26.5 hours slow.** Before the runs, both VMs were 95,301 seconds behind network time. chrony knew this but was correcting it only gradually. The cause is most likely the VMs being paused while the Mac slept. With that error, the engine would rightly have refused Cloud's configuration as issued in the future. Before run 1, `chronyc makestep` stepped both clocks to network time. A wrong clock on a real machine is still not tested end to end. Whoever runs this lab next should check `chronyc tracking` first; the [lab README](../../README.md) says so.
- **An endpoint needs an open port.** Reporting an endpoint to Cloud does not open the host firewall, and the engine says so. This matters for Windows: the installer or service must open the listen port in Windows Firewall, or the device must have no endpoint. That is to be decided with the Windows packaging.
- **`status` does not overclaim.** With the port blocked, both devices said `waiting-for-handshake` and exit 5, not connected (S4-05).
- **Revocation reaches a running device within one `run` round.** It took 53 s in run 1 and 56 s in runs 2 and 3, with `-every 1m`. The default round is 5 minutes, so with the default a revoked device keeps its tunnel for up to 5 minutes. Both the default and the 1-minute lower limit are recorded in [design §10.6](../../../docs/design/client-slice-4.md#106-run).
- **A removed peer's address has no route left,** so traffic to it does not go into the tunnel. It may then follow the machine's default route, as before Smart VPN. Blocking company ranges while the tunnel is down (T-27) is designed but not built.

## Not covered by these runs

- Windows.
- Two devices both behind NAT (Phase 3), and carrier-grade NAT.
- Rebooting a VM while `run` is running. Nothing restarts `run` after a reboot yet: that is the Windows service's job (S4-01, S4-06).
- An expired configuration while Cloud cannot be reached (unit tests only).
- Key rotation, and a key set with more than one online key, against the real Cloud. Shown on macOS, without a tunnel, in the [key rotation runs](2026-12-25-keyset-rotation-runs.md).
- IPv6 endpoints.
