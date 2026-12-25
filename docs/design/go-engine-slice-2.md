# Go Engine, Phase 1 Slice 2: design notes

Status: Drafted, 2026-12-23. This describes the code in [`vpn client/`](<../../vpn client>) (named `go/` until 2026-12-25) as built in Slice 2, the reasons behind it, and two designs that Slice 2 only had to write down: blocking traffic while the tunnel is down (T-27) and authorizing the Connector and Relay roles (T-28). Acceptance criteria: [acceptance/phase-1.md](../acceptance/phase-1.md) S2-01 to S2-07. Lab evidence: [lab/README.md](../../lab/README.md#phase-1-slice-2-the-go-engine).

## 1. What Slice 2 is

One program, `smartvpn-engine`, that:

- generates this machine's WireGuard key pair and keeps the private key on the machine;
- reads a configuration file that describes one WireGuard interface and its peers, and refuses anything unsafe before changing the system;
- makes the system match the file, changing only what differs, then reads the system back to prove it;
- reports, per peer, whether the tunnel is really connected, and if not, what is missing.

It is the start of the Go Engine of D-SVPN-011: one engine with role modules. Only the Client role exists. It runs on Linux only; the Windows device layer is Slice 4. There is no Cloud, enrollment or signed configuration yet (Slice 3 onwards), so the configuration file is written by hand.

## 2. Layout

`vpn client/` is one Go module, `smartvpn/engine`, building one binary. Since 2026-12-25 the packages every role shares are under `internal/core/`, and the Client role's are under `internal/client/`. The full layout is in [vpn client/README.md](<../../vpn client/README.md#layout>). The Slice 2 packages:

| Package | Job |
|---|---|
| `cmd/smartvpn-engine` | Command line: `keygen`, `pubkey`, `validate`, `apply [-dry-run]`, `status [-json]`, `down` |
| `internal/core/secret` | The `PrivateKey` type that cannot be printed, logged or encoded, and the key file store |
| `internal/core/config` | Strict parsing and validation of the configuration file |
| `internal/roles` | Which role modules may run: Client only for now |
| `internal/core/wgdevice` | Reading and changing the system: WireGuard through `wgctrl`, addresses and routes through `netlink`. A stub on other systems |
| `internal/core/engine` | Plan, apply and verify; `down` |
| `internal/core/status` | Connection state per peer |

Libraries: `golang.zx2c4.com/wireguard/wgctrl` (WireGuard's own Go control library) and `github.com/vishvananda/netlink`, both MIT/BSD licensed, plus `golang.org/x` modules updated to their current releases. No cgo; the Linux build is a static binary.

## 3. Configuration file

```json
{
  "interface": {"name": "svpn0", "address": "10.201.0.2/32", "listen_port": 0, "mtu": 0},
  "peers": [
    {"name": "vm-a", "public_key": "<base64 public key>", "allowed_ips": ["10.201.0.1/32"],
     "endpoint": "192.168.252.2:51821", "persistent_keepalive_seconds": 25}
  ],
  "full_tunnel": false,
  "roles": ["client"]
}
```

There is no private key field; the engine loads the key from its key store. Unknown fields are refused, so a misspelt option (or a pasted `private_key`) fails loudly. Every problem is reported at once, and nothing on the system changes while any remains (exit code 3).

Refused, with the reason:

- interface names that are not 1–15 lower-case letters and digits; addresses that are not a usable host address with a prefix length; MTU outside 1280–1420 (0 means 1420, from S1-09);
- malformed, all-zero or duplicate public keys, and a peer whose key is this machine's own;
- `0.0.0.0/0` and `::/0`, and `full_tunnel: true`, because a full tunnel needs DNS and leak protection designed first (Slice 4). This is stricter than S2-03, which allows them with an explicit flag;
- ranges broader than /8 (IPv4) or /16 (IPv6), ranges that are not written as a network (`10.201.0.1/24`), IPv4-mapped IPv6, and anything overlapping loopback, link-local or multicast;
- a range that overlaps another range of the same or another peer: WireGuard would silently give the address to one of them;
- an endpoint inside any allowed range, which would loop the tunnel into itself; endpoints given as host names (no DNS handling yet);
- the Connector and Relay roles, and unknown roles (section 8).

At `apply`, two more checks look at the system itself:

- **Overlap with existing routes.** A range that overlaps a route on another interface (for example Slice 1's `10.200.0.0/24` on `wg0`) is refused. Overlapping company and local ranges need an explicit renumbering or NAT plan, as the skill's networking rules require. Default routes are not counted.
- **Ownership.** The engine marks interfaces it creates with the Linux link alias `smart-vpn-engine` and refuses to change or remove any interface without it, such as `wg0` made by `wg-quick`. The lab found that the kernel ignores an alias given when the interface is created, so the engine sets it in a second step and removes the interface again if that step fails.

## 4. Keys

- `keygen` generates the key pair with `wgtypes.GeneratePrivateKey` (the system's random source). It refuses to replace an existing key: replacing a key is rotation, which needs its own flow with the Cloud.
- The private key is stored in `/var/lib/smart-vpn/wireguard.key`, in the base64 form `wg` uses. The folder is created 0700 and the file 0600, owned by the user running the engine (root for now, section 10). Like ssh, `Load` refuses a key file or folder that is a symbolic link, is owned by someone else, or gives group or others any access.
- Only the public key is ever printed (`keygen`, `pubkey`, status). The configuration file holds only public keys.
- Slice 4 adds a second key in the same folder, the device's identity key, with the same protections: [client-slice-4.md §3](client-slice-4.md#3-keys-and-the-enrollment-record).
- In memory the key is a `secret.PrivateKey`. Printing it with any `fmt` verb, logging it with `slog` (text or JSON, under any attribute name) or encoding it gives `[REDACTED]` or an error. Redaction does not depend on field or attribute names, unlike Smart Shield's gap 7 in [smart-shield-reuse.md](../smart-shield-reuse.md).
- The unit tests found one leak path while this was being built: when a struct holding a key in an *unexported* field is printed with an unsupported verb such as `%s`, `fmt` cannot call the key's methods and prints the raw bytes behind a pointer. The key is therefore reachable only through a closure, which `fmt` and other reflection-based printers print as an address. The tests cover 16 verbs on 8 shapes of value.
- The raw key is copied out only to hand to WireGuard (`ForDevice`) and the copy is cleared straight after. When the engine reads the device, `wgctrl` returns the interface's private and preshared keys too; the engine keeps only "a key is set" and the public key, and clears the rest at once. The `State` type has no field that could hold a private key (a unit test checks).
- Clearing memory is best effort in Go: the runtime may make copies the program cannot reach.

## 5. Apply and verify

`apply` reads the system, refuses unsafe states (section 3), and compares the configuration with what it found. The comparison (the plan) lists only differences:

1. create the interface (marked as managed);
2. set the MTU;
3. load the private key, **only if** the interface has no key or a key with a different public key; listen port; add, update or remove peers. Peers are changed one by one, never by replacing the whole peer list, so unchanged peers keep their sessions. A peer configured without an endpoint keeps the endpoint WireGuard learned when it connected;
4. add or remove the interface's addresses;
5. bring the interface up (routes need it up);
6. remove static routes on the interface that the configuration no longer has; add missing ones. Routes the engine did not add (not `proto static`) are left alone.

Then it reads the system again and makes the plan once more. That second plan must be empty, or `apply` fails with a verification error (exit code 4) that lists what is still different. A command that succeeded is not taken as proof (S2-02). Because unchanged things are not touched, applying the same file again changes nothing and does not disturb traffic (S2-04).

`down` removes the engine's interface, which also removes its addresses and routes. The key stays in the key store.

Not yet handled: two `apply` runs at the same time (there is no lock), and undoing earlier steps when a later step fails; running `apply` again finishes the job.

## 6. Status

Per configured peer, the first state that applies:

| State | Meaning |
|---|---|
| `interface-missing` | The interface does not exist |
| `interface-not-managed` | It exists but the engine did not create it |
| `interface-down` | It is down |
| `peer-missing` | The peer is not configured on it |
| `waiting-for-handshake` | The peer has never completed a handshake |
| `handshake-stale` | The last handshake is over 180 s old: WireGuard rejects session keys after 180 s (REJECT_AFTER_TIME), so there is no working session. A peer with no keepalive and no traffic also ends up here; sending traffic shows whether it is reachable |
| `route-missing` | Traffic for one of the peer's ranges would not leave through the interface (the system's route lookup is asked) |
| `connected` | All of the above checks pass |

`status` exits 0 only when every peer is connected, and 5 otherwise. `status -json` gives the same with byte counts and handshake times, public keys only.

## 7. Blocking company ranges while the tunnel is down (T-27): design only

**Problem.** When the tunnel is down, traffic for company ranges follows the normal route to the local network. The Slice 1 lab saw this (S1-08: `10.200.0.1 via 192.168.252.1 dev enp0s1`), and Slice 2's `route-missing` check shows it again for `svpn0`. On a hostile network (hotel Wi-Fi) something could answer as an internal server, and the user's traffic for it would leave unencrypted.

**Proposal for Linux.** For every allowed range the engine also installs a fallback route that rejects traffic, with a worse metric than the tunnel route, for example `unreachable 10.201.0.1/32 metric 4096 proto static`. The fallback is not tied to any interface, so it stays when the tunnel's interface goes down or is removed. While the tunnel is up its route wins; while it is down, traffic for company ranges is refused at once, and nothing goes to the local network. Status gains a state such as `blocked-while-down` that explains this to the user.

**Proposal for Windows (Slice 4).** The same effect with Windows Filtering Platform rules that block the company ranges except through the Smart VPN interface. WFP is what WireGuard for Windows uses for its kill switch.

**Questions to settle before building it:**

- Does an intentional disconnect remove the block, or does the block stay while a policy assigns the range to the tunnel (an "always-on" mode for managed devices)? This is a product policy decision for the user.
- A local network that uses the same addresses as a company range (common with `10.0.0.0/8` and `192.168.1.0/24`). Today `apply` refuses such an overlap; with a block in place the user would lose the local network. This needs a visible conflict message and an administrator-chosen rule.
- DNS: names of internal servers must not be sent to the local network's resolver either. This belongs with split DNS (Slice 4 and Phase 3).

## 8. Roles and their authorization (T-28): design only

The configuration may list roles, but in Slice 2 the engine accepts only `client`, which is also the default. `connector` and `relay` are refused with the reason, and nothing changes.

The intended rule for when they exist:

- A local file can never switch on Connector or Relay by itself. Activation needs a **role grant** signed by Smart Axus Cloud (or the Local Server within its authority) and bound to this host's identity: tenant ID, `DEVICE_ID` or `CONNECTOR_ID`, role, permitted ranges, expiry, a unique ID and a nonce against replay.
- The engine checks the signature against the key it pinned at enrollment (not trust on first use; Smart Shield gap 2), checks expiry and scope, and refuses a grant for another host.
- Activation, expiry and removal are audited and visible to administrators. When the grant expires or cannot be checked, the role stops (fail closed for new privileged access).
- Connector additionally needs the subnet-routing checks of the skill's networking rules (overlap, forwarding, firewall, return routes) before it routes anything, and may run as a separate, more privileged internal process (D-SVPN-012, T-29).

## 9. Exit codes

| Code | Meaning |
|---|---|
| 0 | Done; for `status`, every peer connected |
| 1 | Error (for example a missing file or no permission) |
| 2 | Wrong command line |
| 3 | Refused: configuration or system state not accepted; nothing was changed |
| 4 | Changes made, but the system did not match afterwards |
| 5 | `status`: at least one peer is not connected |
| 6 | `cloud-status`, `cloud-config` (Slice 4): waiting for an administrator's approval. The Cloud commands' other codes are in [client-slice-4.md §5](client-slice-4.md#5-states-and-exit-codes) |

## 10. Known limitations of Slice 2

- Runs as root. A dedicated service account with only the network capability, and a system service that starts at boot, come with the installer work (Slice 4). Until then the tunnel does not come back after a reboot unless `apply` is run again.
- Linux only, and tested on IPv4 only. IPv6 is accepted by the validation but has not been tried in the lab.
- No key rotation, no signed configuration. Slice 4 part 1 added the connection to Cloud (enrollment, status, configuration shown but not applied): [client-slice-4.md](client-slice-4.md).
- No lock against concurrent `apply`; no rollback of a partly applied plan.
- Endpoints must be IP addresses.
- Fixed limits that are not yet product decisions: 256 peers, MTU 1280–1420, smallest allowed range /8 (IPv4) and /16 (IPv6).
