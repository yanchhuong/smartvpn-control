# Smart VPN Client, Phase 1 Slice 4: design notes

Status: Part 1 built and tested, 2026-12-24: the Go Engine enrolls with Smart Axus Cloud. Part 2, the engine side, built on 2026-12-25 (section 10): the engine checks Cloud's signed configuration (D-SVPN-019) and builds the tunnel from it (D-SVPN-018). It was tested against a fake Cloud, then against the real Cloud API: 34 of 34 checks passed in each of two runs ([report](../../lab/slice4/results/2026-12-25-part2-interop-runs.md)). On the two Linux lab VMs, `connect` built a WireGuard tunnel from Cloud's signed configuration, and traffic passed through it. `run` removed the tunnel within one round of a revocation. 26 of 26 checks passed in two runs ([report](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). The Windows service and installer and Windows key storage have not started: they wait for a Windows x64 test machine and two open decisions (section 9). Code: [`vpn client/`](<../../vpn client>) (named `go/` until 2026-12-25). Acceptance criteria: [acceptance/phase-1.md](../acceptance/phase-1.md) S4-01 to S4-10. Lab evidence: [lab/README.md](../../lab/README.md#phase-1-slice-4-part-1-engine-enrollment) and [lab/slice4/results/](../../lab/slice4/results/).

## 1. What part 1 is

The part of Slice 4 that is the same on every operating system: the Go Engine talking to Smart Axus Cloud's device API ([cloud-api-slice-3.md §5–6](cloud-api-slice-3.md#5-device-identity-and-requests-d-svpn-016)). The engine can now:

- make the device's identity key (Ed25519, D-SVPN-016) next to its WireGuard key, and keep both private keys on the machine;
- enroll with a one-time code from an administrator, sending only the two public keys and a signed proof;
- ask Cloud, with a request signed by the identity key, whether an administrator has approved, rejected or revoked the device, and wait for that decision;
- fetch the device's configuration, check it, and show its peers.

In part 1 the engine did **not** use that configuration to build a tunnel, because Cloud's configuration was not signed and had no tunnel addresses, allowed ranges or endpoints. Part 2 (section 10) adds both, after D-SVPN-018 and D-SVPN-019 were approved. A tunnel can still be built from a local file, as in Slice 2.

## 2. Commands

| Command | What it does |
|---|---|
| `enroll -cloud URL [-name NAME] [-keys DIR]` | Reads the code from standard input, without showing it when typed at a terminal. Creates whichever keys are missing, enrolls, and saves the enrollment record. Checks the key set in Cloud's answer and stores it (section 10.2) |
| `cloud-status [-wait D] [-json] [-keys DIR]` | Asks Cloud how the enrollment stands. With `-wait`, asks every 10 seconds until an administrator decides, or for at most `D` |
| `cloud-config [-json] [-keys DIR]` | Fetches the signed configuration, checks it (section 10.3), stores it and shows it. It never applies it |
| `cloud-endpoint [-set IP:PORT [-listen-port N] \| -clear] [-keys DIR]` | Shows, sets or clears where other devices can reach this one, reporting it to Cloud in a signed request (section 10.5). Part 2 |
| `connect [-interface svpn0] [-dry-run] [-keys DIR]` | Fetches and checks the configuration, then builds the tunnel from it and verifies the result (section 10.4). Part 2, Linux only |
| `disconnect [-interface svpn0]` | Removes the tunnel; the stored configuration stays. Part 2, Linux only |
| `run [-interface svpn0] [-every 5m] [-keys DIR]` | Keeps the tunnel matched to Cloud's configuration until stopped (section 10.6). Part 2, Linux only |
| `status [-interface svpn0] [-json] [-keys DIR]` | Without `-config`: the state of the tunnel built by `connect`, from the stored configuration, without asking Cloud. Part 2, Linux only |

**The code never goes on the command line.** Other users of a machine can read every process's command line, and shells save it in their history. `enroll` reads the code from standard input: it asks for it when run in a terminal, or reads it from a pipe or file (`< code.txt`). If the code is given as an argument, `enroll` refuses without repeating the arguments. The code is never printed, logged, or saved. Typed at a terminal, the code is not shown on screen (built on 2026-12-25 with `golang.org/x/term`, already in the module for the offline root tool), so it is not left in the terminal's scrollback; the prompt says so. The code is short-lived and works once.

The device name defaults to the machine's host name. It is a label for administrators, not a security identity.

## 3. Keys and the enrollment record

All in the key folder (`/var/lib/smart-vpn` by default), with the Slice 2 rules: folder 0700, files 0600, owned by the user running the engine. Like ssh, the engine refuses a folder or file that is a symbolic link, belongs to someone else, or lets others in.

| File | Content | Secret |
|---|---|---|
| `wireguard.key` | WireGuard private key, base64 (Slice 2) | Yes |
| `identity.key` | Ed25519 private key: base64 of the 32-byte seed (RFC 8032) | Yes |
| `enrollment.json` | Cloud address, device ID, tenant ID, device name, identity key ID, enrollment time | No, but only the engine may change it: a changed Cloud address would send the device's requests elsewhere |
| `keyset.jws` | The newest key set this device has verified (part 2) | No, but only the engine may change it: an older key set could bring back a withdrawn signing key |
| `config.jws` | The newest configuration this device has verified (part 2) | No. Checked again every time it is read; an older one written here would be refused by the version check only if this file is intact |
| `endpoint.json` | This device's own endpoint and WireGuard listen port (part 2) | No, but only the engine may change it: the endpoint is reported to Cloud |

- The identity key is held in memory like the WireGuard key (`secret.IdentityKey`): printing, logging or encoding it shows `[REDACTED]` or fails. Unit tests cover 16 print verbs on 8 shapes of value, both log formats, and JSON, text and binary encoding.
- `enroll` never replaces a key. Replacing one is rotation, which is not built (section 9).
- The record is replaced in one step: a crash leaves the old or the new file, never a mix.
- The record is read strictly. An unknown field, an invalid ID, or a Cloud address that breaks the rules in section 4 refuses the record. So does a record made for a different identity key.
- The Cloud client signs through an interface (`cloud.Signer`), not with a raw key. A Windows identity key that stays inside the TPM or Windows key storage and cannot be exported (an option in the open decision on Windows key storage) can therefore be added without changing the Cloud client.

## 4. Talking to Cloud

- **HTTPS only**, with the system's trusted certificates and TLS 1.2 or later. Plain `http://` is accepted only to this machine's own loopback address (127.0.0.1, ::1, localhost), for development against a local Cloud, and the engine warns each time. A Cloud address with a user name, password, query, fragment or `..` in its path is refused.
- **No redirects.** A redirected enrollment would send the code to another address. A redirect answer is an error that names the target, and nothing is sent there.
- **Signed requests** (`cloud-status`, `cloud-config`): each request carries a new token, signed with the identity key and valid for 60 seconds, for that method and path only, with a random ID that Cloud accepts once. Cloud allows at most 5 minutes.
- **Answers are checked.** The enrollment answer must say `PENDING` and carry this device's identity key ID. A status answer about another device or tenant is refused. Answers over 1 MiB are refused. Text from Cloud is printed only after control characters are removed, so an answer cannot move the cursor or fake output lines.
- 30-second time limit per request. Proxies set in the environment are used; TLS still runs end to end through them.

## 5. States and exit codes

Each command ends with a state a person can act on (S4-05 lists the states the Windows Client must show):

| State | Meaning | Exit code |
|---|---|---|
| `approved` | An administrator approved the device | 0 |
| `waiting-for-approval` | Enrolled; no decision yet | 6 |
| `rejected`, `revoked` | An administrator decided against the device. It gets no configuration, and other devices no longer list it as a peer | 3 |
| `tenant-suspended` | The organization's account is suspended | 3 |
| `not-recognized` | Cloud does not know this identity key (the device was removed, or its keys replaced) | 3 |
| `code-refused` | Mistyped, used, expired or revoked code. Cloud gives one answer for all four, so the engine cannot say which | 3 |
| `clock-wrong` | The device's clock is too far from Cloud's | 1 |
| `cloud-unreachable` | No answer: no network, a wrong address, a refused connection, a time-out or an untrusted certificate | 1 |
| `cloud-busy` | Too many attempts (with the wait Cloud gives), or a server error | 1 |
| `unexpected-answer` | Cloud answered outside the contract | 1 |

Other exit codes are those of Slice 2 ([go-engine-slice-2.md §9](go-engine-slice-2.md#9-exit-codes)). `cloud-status -wait` keeps asking while the state is `waiting-for-approval`, `cloud-unreachable` or `cloud-busy`, and stops on any other state, because only a person can change those.

## 6. Checking the configuration (fail closed)

Part 1 refused the whole configuration if it was for another device or tenant, listed a role this build cannot run (`connector` and `relay` are refused, T-28, S4-10), had no issue time or one more than 10 minutes in the future, or had more than 256 peers or a peer that was malformed, listed twice or this device itself. Those checks remain. In part 2 they come after the signature has been checked, and more are added: section 10.3.

## 7. Restoring a lost record

If `enrollment.json` is lost, for example after a crash between Cloud's answer and saving the record, the keys still exist and Cloud still knows the identity. Running `enroll` again with a new code:

1. Cloud answers that the identity is already registered (`409 device_already_enrolled`). The code is not used up, because Cloud undoes the whole enrollment;
2. the engine asks `GET /status` with a signed request, which proves it holds the identity key, and learns the device and tenant IDs;
3. it saves the record and says so.

This works only with the same identity key. A machine whose keys are lost has to enroll as a new device.

## 8. Verification of part 1

On macOS 26.5.2 (arm64), Go 1.27.5, 2026-12-24:

- `go test ./...` in `go/` (now `vpn client/`): 53 top-level tests pass, 19 of them new. The Cloud client is tested against a fake Cloud over HTTPS that checks the proof and tokens with its own code, written separately from the client's. The tests cover the exact proof text, the token claims and their binding to one path and one use, redirects, an untrusted certificate, oversized answers, control characters, 429 answers with a wait, every state, the configuration checks, the record, and the commands' output.
- **Planted faults.** Seven faults were planted one at a time, the tests were run, and the code was restored. Each was caught: proof over the code as typed instead of normalized (4 tests failed); redirects followed (1); token not bound to the path (2); roles from Cloud not checked (2); own WireGuard key accepted as a peer (1); plain HTTP to any host (3); code accepted on the command line (1). After restoring, all tests passed.
- **Against the real Cloud API.** The engine binary against `LocalDevServer` on a fresh database: [lab/slice4/results/2026-12-24-enroll-runs.md](../../lab/slice4/results/2026-12-24-enroll-runs.md), 25 of 25 checks in each of two runs. This is the first time the Go Engine and the Java API were run against each other.
- Builds for Linux (amd64). The new tests were run on macOS only, not on Linux.

Not verified: Windows (no test machine), Linux, real HTTPS with a public certificate, a proxy, a clock that is wrong, a suspended tenant against the real API (the fake Cloud covers it), and typing the code in a terminal (every test sends it through a pipe).

## 9. Not built yet

| Missing | Waiting for |
|---|---|
| Opening the listen port in the host firewall | Reporting an endpoint does not open the port, and the engine says so after `cloud-endpoint -set`. The Linux runs found this when `ufw` dropped the handshakes ([report](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md)). For Windows, the installer or service has to open the listen port in Windows Firewall, or the device has no endpoint. To be decided with the Windows packaging |
| A release root key | The root key ceremony in D-SVPN-019. The tool for it, `smartvpn-root`, was built on 2026-12-25, with a draft procedure ([offline-root-tool.md](offline-root-tool.md)). The ceremony needs the people, places and passphrase custody decided first. Until then a release build refuses every configuration from Cloud |
| Windows key storage, folder permissions, service account | **Decision**, made in this slice (D-SVPN-016): for example DPAPI for the WireGuard key and a non-exportable TPM or Windows key for the identity key. Until then the key store builds only on Linux and macOS: its permission checks are Unix ones. The Cloud client, signature and trust code build for Windows |
| Windows service, installer, local access control (S4-01, S4-04, S4-08, T-17); the Windows tunnel (device layer) | A Windows x64 test machine, and the open decision on the installer and WireGuard packaging. `run` (section 10.6) is the loop the service will run |
| Blocking company ranges while the tunnel is down (T-27) | Designed in [go-engine-slice-2.md §7](go-engine-slice-2.md#7-blocking-company-ranges-while-the-tunnel-is-down-t-27-design-only), not built. Today a peer without an endpoint keeps its route into the tunnel, but a removed tunnel removes its routes too |
| Host names as endpoints | Endpoints are IP:port only, as in Slice 2 |
| Key rotation and re-enrollment with a new identity | Later in Slice 4 or after it. Today a rejected, revoked or unrecognized device must delete its key folder and enroll as a new device. The engine never deletes keys by itself |
| A custom certificate authority for a private Cloud | Not needed yet: only loopback HTTP and publicly trusted HTTPS are supported |
| Pinning Cloud's TLS certificate (T-03) | Open in D-SVPN-019. Configurations no longer depend on TLS alone: they are signed |

## 10. Part 2: the signed configuration and the tunnel (engine side)

Built on 2026-12-25. It is the engine's part of D-SVPN-018 (tunnel addresses) and D-SVPN-019 (Cloud's signing keys). The wire format (JWS headers, key set and configuration fields, and `PUT /endpoint`) was agreed with the Cloud side and is written once, in [cloud-api-slice-3.md §6 and §11](cloud-api-slice-3.md#what-a-device-receives). This section says what the engine does with it.

### 10.1 Where trust starts

- **The root's public key is built into the engine.** It is never learned from the network, so nothing is trusted on first use.
  - Development and test builds take it from the linker variable `smartvpn/engine/internal/core/trust.devRootKey` (`internal/trust` until the layout change of 2026-12-25): Base64url without padding of the raw 32-byte Ed25519 key. For example: `go build -ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=$(tr -d '\n' < root.pub)" ./cmd/smartvpn-engine`.
  - Release builds (`-tags release`) do not have that variable, so they cannot be given the development root. Their root comes from the source, and that list stays empty until the root key ceremony. So a release build refuses every configuration from Cloud for now.
  - A build without a root says so and sends nothing to Cloud.
- **Signatures** are compact JWS with EdDSA (Ed25519, RFC 7515 and RFC 8037), checked with Go's standard library only. No new dependency.
- **The header must be exactly `alg`, `typ` and `kid`.** Anything else is refused, including `crit`, `jwk`, `jku` and `x5u`, so a message can never pick its own algorithm or bring its own key.
- **The type must match.** A signed key set cannot be passed off as a configuration, or the reverse.
- **Content is read strictly:** a JSON key given twice (at any depth), an unknown field, or data after the value refuses the message.

### 10.2 The key set

The key set lists Cloud's online signing keys and is signed by the root. The engine refuses it unless:

- it is signed by a root built into this engine (`kid` is the root's key ID);
- its version is 1 or more, and it has an issue time;
- it lists 1 to 16 keys;
- each key's `kid` matches its public key, and no key is listed twice;
- each key's `notBefore` is before its `notAfter`, at most 90 days apart.

A key with a purpose this engine does not know is kept but never used, so later phases can add purposes. The engine stores the newest key set it has verified (`keyset.jws`). An older version is refused, and so is the same version with different bytes. This stops an old key set from bringing back a withdrawn key.

**At enrollment** (D-SVPN-019 point 4, built on 2026-12-25, after Cloud's side). Cloud's enrollment answer carries the same signed key set as each configuration. `enroll` checks it against the built-in root, and against any key set already stored, which must not be newer. Then it stores it as `keyset.jws`. So the device refuses older key sets from enrollment on, and a wrong Cloud address or wrong engine build shows at once, not at the first configuration:
- **It passes:** `enroll` shows its version and root, and stores it.
- **It fails, or the build has no root:** the enrollment is already registered at Cloud, so the record is kept, but no key set is stored. `enroll` exits 3 (refused), saying that every configuration from this Cloud would be refused, and why.
- **No key set in the answer** (a Cloud from before this change): `enroll` says so and goes on. The key set is then first checked with the first configuration, as before.
- **A restored record** (section 7) comes from the status call, which carries no key set. Nothing is checked or stored then.

### 10.3 The configuration

It is checked in this order. Every problem is listed, and any problem refuses the whole configuration:

1. **Signature.** It is signed by a key in the key set whose purpose is `device-config`, valid now, with 10 minutes of tolerance for this device's clock.
2. **This device.** It is for this device and tenant, with a valid configuration ID. Its version is 1 or more and not lower than the version this device holds (T-04). An equal version is accepted only with the same configuration ID.
3. **Times.**
   - It has an issue time and an expiry time.
   - It expires after it was issued, at most 7 days later, and no later than its signing key's `notAfter`.
   - It has not expired, and it was not issued more than 10 minutes in the future.

   The 7-day ceiling is a safety limit, not the offline limit: Cloud issues configurations for 72 hours (D-SVPN-026), never past the signing key's end.
4. **Roles.** As in part 1: `connector` and `relay` are refused (T-28, S4-10).
5. **This device's address** is an IPv4 /32 in `100.64.0.0/10`, outside the first /24 of its tenant's /16, which D-SVPN-018 keeps for Smart VPN's own services.
6. **Each peer:**
   - has a valid ID, name and WireGuard key, is not this device, and is listed once;
   - has exactly one allowed address: an IPv4 /32 in the same /16, not in the reserved /24, not this device's address, and not given to another peer (T-05);
   - if it has an endpoint, it is an IP address and port (IPv4, or IPv6 in brackets) another device can reach, outside the tenant's tunnel block. Host names are not accepted yet.
7. **Slice 2's checks, again,** when the configuration is turned into the engine's tunnel configuration: reserved and overlapping ranges, an endpoint inside the tunnel, and a route that clashes with one already on this machine. The last is the D-SVPN-018 risk of a carrier network that uses `100.64.0.0/10` itself.

### 10.4 What `connect` does

| What Cloud answers | What the engine does | Exit code |
|---|---|---|
| A configuration that passes every check | Stores it, applies it, and checks that the system now matches | 0 |
| A configuration that fails a check | Applies nothing new. It keeps the tunnel on the last configuration it verified, until that one expires, and removes the tunnel once it has expired | 3 |
| Revoked, rejected, not recognized, tenant suspended | Removes the tunnel and deletes the stored configuration | 3 |
| A configuration that passes every check but cannot be applied on this machine (Slice 2's checks fail, for example a route clash, or the system refuses the change) | Removes the tunnel. An older tunnel must not stay up, because it is no longer what Cloud allows: it may still list a peer that has since been revoked | 3 |
| Waiting for approval | Changes nothing | 6 |
| No answer, busy (including `503 config_signing_unavailable`), clock wrong, unexpected answer | Keeps the last verified configuration until it expires, then removes the tunnel | 1 |

A stored configuration is checked again, in full and with the current time, every time it is used. One that no longer passes, because it was changed on disk or the engine was built with another root, is ignored, with a note saying why.

### 10.5 Reaching peers

- **Peer names.** The WireGuard configuration names each peer by its device ID. The output shows Cloud's names.
- **This device's endpoint.** `cloud-endpoint -set IP:PORT` reports it to Cloud in a signed `PUT /endpoint`. The engine saves it locally only after Cloud has recorded it.
  - The listen port defaults to the endpoint's port. `-listen-port` sets a different local port, for a router that forwards one port to another.
  - An endpoint needs a fixed listen port: `-listen-port 0` (any port) with an endpoint is refused before anything is sent to Cloud, because peers would be sent to a port nobody listens on.
  - `-clear` reports that this device only connects out.
- **Keepalive.** When this device has no endpoint, it sends a keepalive every 25 seconds to each peer that has one, so the NAT in front of it keeps the way back open.
- **When neither device has an endpoint,** the peer stays in the configuration, so its traffic stays in the tunnel rather than going out onto the local network, but no connection is tried. `connect`, `cloud-config` and `status` say the peer cannot be reached and what an administrator has to do (D-SVPN-018 §6).

### 10.6 `run`

`run` keeps the tunnel matched to Cloud's configuration:

- It asks Cloud every 5 minutes (configurable from 1 minute to 1 hour). Each round reads the local endpoint setting again, so a change made with `cloud-endpoint` is applied at the next round. It also wakes when the configuration in use expires, so an expired configuration is removed even while Cloud cannot be reached.
- It stops on revoked, rejected and not recognized, because only a person can change those. On tenant suspended it removes the tunnel and keeps asking.
- When stopped (SIGTERM or Ctrl-C) it removes the tunnel, because nothing enforces expiry or revocation once the engine is gone. A crash leaves the tunnel up until the next start. The Windows service and its restart policy (S4-01) are meant to cover that.

`run` is the loop the Windows service will run. It is not a service itself.

### 10.7 Verification

On macOS 26.5.2 (arm64), Go 1.27.5, 2026-12-25:

- **Unit tests.** `go test ./...` in `vpn client/`: 72 top-level tests pass, against 53 before. 20 are new: 4 for the JWS format, 6 for the key set and roots, 7 for checking configurations, storing them and turning them into a tunnel, and 3 for the commands. One part 1 test was replaced, and its checks moved into the new configuration test.
  - The fake Cloud signs with its own code (`internal/core/trust/trusttest`), not with the engine's JWS package, so a mistake in the engine is not repeated there.
  - The commands are tested with an in-memory WireGuard device (`internal/core/wgdevice/wgfake`, moved out of the engine's tests so both can use it).
- **Builds.** `go vet` is clean for macOS, Linux and `-tags release`. The trust and JWS tests also pass with `-tags release`. The Cloud client, JWS and trust packages build for Windows.
- **Planted faults.** Twenty-three faults were planted one at a time, the tests run, and the code restored. Every one made at least one test fail:
  1. signatures never checked;
  2. any algorithm accepted;
  3. extra header fields accepted;
  4. the message type not checked;
  5. the key set's root picked without matching its `kid`;
  6. an older key set accepted;
  7. a key's purpose ignored;
  8. an expired online key accepted;
  9. a key-set entry's `kid` not bound to its key;
  10. an older configuration accepted;
  11. an expired configuration accepted;
  12. a peer range wider than /32 accepted;
  13. a peer outside the tenant's block accepted;
  14. a configuration for another device accepted;
  15. the stored key set not compared;
  16. the reserved /24 accepted;
  17. a revoked device keeping its tunnel;
  18. an expired stored configuration used while Cloud is down;
  19. a revoked device keeping its stored configuration;
  20. a keepalive sent although this device can be reached;
  21. `run` leaving the tunnel up when stopped;
  22. an older tunnel kept when the newest configuration cannot be applied on this machine;
  23. an endpoint accepted without a fixed listen port.

  Fault 17 exposed a weak spot: `run` relied on the tunnel removal to learn that it had to stop. That was fixed so the stop no longer depends on it, and all tests pass after the fix.

  Faults 22 and 23 cover three gaps found while reviewing the code, all fixed before the runs below:
  - an older tunnel stayed up when a newer configuration could not be applied;
  - `run` did not read an endpoint change until it restarted;
  - an endpoint could be reported with no fixed listen port.
- **The code is not shown when typed** (2026-12-25). [`lab/slice4/hidden-code-check.py`](../../lab/slice4/hidden-code-check.py) runs `enroll` in a pseudo-terminal, types a made-up code and reads everything the terminal shows: 5 of 5 checks in two runs on macOS. The same check against the build from `main` failed 2 of them, because the code appeared after the prompt, so the check tells the two apart. The pipe path is covered by the existing unit tests. Not run on Linux or Windows terminals ([report](../../lab/slice4/results/2026-12-25-hidden-code-runs.md)).
- **Against the real Cloud API.** [`lab/slice4/enroll-e2e.mjs`](../../lab/slice4/enroll-e2e.mjs) ran against `LocalDevServer`, on a fresh database each time, with one engine built with the development root and one built without a root. Both runs passed 34 of 34 checks. The 9 new checks cover:
  - the key set and signature checked against the built-in root;
  - the tunnel address and peer address rules;
  - stored files at 0600;
  - the engine without a root refusing;
  - the version going up;
  - the "cannot be reached" message;
  - reporting, refusing and clearing an endpoint.

  Report: [2026-12-25-part2-interop-runs.md](../../lab/slice4/results/2026-12-25-part2-interop-runs.md).
- **A tunnel on Linux, from the real Cloud.** [`lab/slice4/tunnel-e2e.mjs`](../../lab/slice4/tunnel-e2e.mjs) ran the engine as root on the two Ubuntu 26.04 lab VMs, against `LocalDevServer` on the Mac. It used a new interface `svpn1` beside Slice 1's `wg0` and Slice 2's `svpn0`, which did not change. Runs 2 and 3 passed 26 of 26 checks. They showed:
  - `connect` builds the tunnel from the signed configuration, with exactly the address, peer, allowed address, endpoint, keepalive and route that Cloud gave;
  - pings pass between the two tunnel addresses after a WireGuard handshake;
  - `status` says waiting-for-handshake while the firewall blocks the port, and connected only after the handshake;
  - `run` removes the tunnel when systemd stops it;
  - a revoked device's `run` removes the tunnel, deletes the stored configuration and stops, within one round (56 s with `-every 1m`);
  - the peer's next `connect` drops the revoked device;
  - `disconnect` leaves no route behind.

  Run 1 passed 19 of 24 because vm-a's firewall dropped UDP 51822. Report: [2026-12-25-part2-linux-tunnel-runs.md](../../lab/slice4/results/2026-12-25-part2-linux-tunnel-runs.md).
- **The key set at enrollment.** 6 new unit cases (verified and stored; none sent; another root; not a key set; no root in the build; older than the stored one), and 7 planted faults, each caught. Full suite: 82 tests pass. Against the real Cloud API, `enroll-e2e.mjs` gained 3 checks at its end (so the earlier numbers stay): the key set is verified and stored at enrollment, before any configuration, and is the same one `/config` sends; an engine without a root is refused at enrollment, with its record kept; and no secret appears in those outputs. Two runs on fresh databases passed 37 of 37 ([report](../../lab/slice4/results/2026-12-25-part2-interop-runs.md#runs-3-and-4-the-key-set-at-enrollment-37-of-37)).
- **Key rotation and withdrawal against the real Cloud.** Shown later on 2026-12-25 with the offline root-key tool. Key sets with up to three online keys were accepted. The device followed Cloud from K1 to K2 with nothing done on it. After the key set that withdrew K1, it refused K1 even with the older key set that listed it. Runs 3 and 4 passed 23 of 23 ([offline-root-tool.md §6.1](offline-root-tool.md#61-rehearsal-against-the-real-cloud), [report](../../lab/slice4/results/2026-12-25-keyset-rotation-runs.md)).

Not verified:

- the unit tests on Linux: they ran on macOS only. The Linux runs above cover the device code on Linux;
- `run` across a reboot, sleep or network change: nothing restarts it yet (the Windows service, S4-01, S4-06);
- an expired configuration while Cloud cannot be reached, on a real machine (unit tests only);
- Windows;
- a carrier network that uses `100.64.0.0/10`;
- a wrong clock on a real machine. The lab VMs were found 26.5 hours slow before the Linux runs and were corrected first, so this is still not tested end to end;
- IPv6 endpoints on a real network.
