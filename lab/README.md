# Smart VPN Lab

Test setups for proving networking behavior before it is built into the product, and end-to-end runs of what is built (Slices 1 to 3, and Slice 4 so far). Acceptance criteria live in [docs/acceptance/phase-1.md](../docs/acceptance/phase-1.md).

## Phase 1 Slice 1: WireGuard between two Linux VMs

### What it is

```
 macOS host (Multipass)
 ┌───────────────────────────────────────────────────────────┐
 │  vm-a                                   vm-b              │
 │  tunnel 10.200.0.1  ◀════ WireGuard ════  tunnel 10.200.0.2│
 │  listens UDP 51820                       connects to vm-a │
 │        └──────── Multipass lab network (NAT) ──────┘      │
 └───────────────────────────────────────────────────────────┘
```

- Two Ubuntu LTS VMs on Multipass's own NAT network. They are not bridged to any office or production network.
- `vm-a` listens on UDP 51820. `vm-b` connects to it. So the Phase 1 rule holds: one peer has a reachable UDP endpoint. Nothing here tests NAT traversal.
- `10.200.0.0/24` is a lab-only tunnel range, not the product's addressing plan.
- Each VM generates its own private key, which never leaves it. The scripts never read a private key.
- Each VM's firewall is on (ufw). Inbound, it allows only SSH, which Multipass needs to manage the VM, and UDP 51820 on `vm-a`.

### Requirements

- macOS with [Multipass](https://canonical.com/multipass) (`brew install --cask multipass`; asks for your Mac password).
- About 2 GB free RAM and 10 GB disk while the VMs run.
- Internet access for the VMs (Ubuntu image and the `wireguard-tools` package).

### Run it

From this folder (`lab/slice1`):

```sh
./setup.sh                                          # create VMs, keys, configs, firewall, tunnel
./checks.sh | tee results/$(date +%F)-run.md        # run checks S1-01 to S1-10, save the report
./scan-for-keys.sh results/$(date +%F)-run.md setup.sh checks.sh   # prove no private key leaked
```

If `setup.sh` fails with "Hash … does not match", the connection broke the image download. Download the image with a tool that can resume, check it against Ubuntu's published `SHA256SUMS`, and pass it in:

```sh
URL=https://cloud-images.ubuntu.com/releases/resolute/release-20261212
curl -fL -C - --retry 5 -O "$URL/ubuntu-26.04-server-cloudimg-arm64.img"   # re-run until complete
curl -fsSL "$URL/SHA256SUMS" | grep 'server-cloudimg-arm64.img$'            # published checksum
shasum -a 256 ubuntu-26.04-server-cloudimg-arm64.img                         # must match
IMAGE=file://$PWD/ubuntu-26.04-server-cloudimg-arm64.img ./setup.sh
```

`checks.sh` briefly breaks and restores the tunnel (S1-04 to S1-08) and reboots `vm-a` (S1-07). It exits non-zero if any check fails.

### Remove it

```sh
multipass delete --purge vm-a vm-b
```

This deletes both VMs and their keys. Nothing else on the Mac is changed.

### Results

| Date | Report | Outcome |
|---|---|---|
| 2026-12-23 | [run 1](slice1/results/2026-12-23-run-1.md) | 9 of 10 passed. S1-05 failed because the test itself was wrong: Ubuntu's AppArmor profile stopped `wg` reading the throwaway key from `/root`, so the unknown key was never tried. Fixed by putting the throwaway key in `/etc/wireguard`. |
| 2026-12-23 | [run 2](slice1/results/2026-12-23-run-2.md) | **10 of 10 passed.** `scan-for-keys.sh` found no private key in either report, the scripts or this README. |

### Findings from the runs

- **Tunnel down means traffic falls through to the normal network.** With `wg0` stopped, the route to `10.200.0.1` goes via the lab network's gateway (S1-08), so the traffic is sent unencrypted to whatever network the machine is on. For real company address ranges, the Client must block this traffic while the tunnel is down rather than let it fall through (threat T-27).
- **Revocation is immediate; re-admission takes a few seconds.** Removing a peer cut it off at once (S1-06). After re-adding it, traffic resumed after 11 s, because WireGuard waits about 15 s without replies before starting a fresh handshake. A product "approved again" flow should expect that delay or trigger a new handshake itself.
- **Reboot recovery:** 30 s from restart command to a working tunnel, 16 s of that after the VM was up (target 60 s). The VM kept its lab address.
- **Ubuntu 26.04 confines `wg` with AppArmor** to key files under `/etc/wireguard`. Keep key files for the `wg` program there. (The Slice 2 engine does not use `wg`; it talks to the kernel directly, so its key in `/var/lib/smart-vpn` is not affected.)
- **MTU:** 1420 on a 1500-byte lab network. Oversized packets with do-not-fragment are refused locally with "Message too long", not silently lost.

## Phase 1 Slice 2: the Go Engine

### What it is

The engine (`smartvpn-engine`, built from [vpn client/](<../vpn client>)) runs on the two Slice 1 VMs and manages its own WireGuard interface, `svpn0`, beside Slice 1's `wg0`:

```
 vm-a                                              vm-b
 svpn0 10.201.0.1/32  ◀════ WireGuard (engine) ════  svpn0 10.201.0.2/32
 listens UDP 51821                                  connects to vm-a, keepalive 25 s
 wg0   10.200.0.1     ◀════ WireGuard (Slice 1) ═══  wg0   10.200.0.2
```

- Each VM's engine generates its own key pair (`smartvpn-engine keygen`). The private key stays in `/var/lib/smart-vpn/wireguard.key` (file 600, folder 700, root). The configuration, `/etc/smart-vpn/engine.json`, holds only public keys.
- `/32` addresses mean the only routes are the ones the engine adds, so a missing route shows up in status.
- `10.201.0.0/24` is lab-only, like `10.200.0.0/24`.
- `setup.sh` opens UDP 51821 on `vm-a` only.
- How the engine works and why: [docs/design/go-engine-slice-2.md](../docs/design/go-engine-slice-2.md).

### Run it

Needs the Slice 1 lab and Go on the Mac. From this folder (`lab/slice2`):

```sh
./setup.sh                          # build for Linux, install, keygen in each VM, write configs, apply
RUN=$(date +%F)-run ./checks.sh     # S2-01 to S2-07 plus X1 to X3; writes results/$RUN.md and results/$RUN-engine.log
```

`checks.sh` builds and runs the unit tests, takes `svpn0` down and up several times, makes faults by hand (deleted route, interface down, removed peer) and waits about three minutes for a handshake to go stale. It scans its report and the full engine log for private keys inside the VMs at the end (with `../slice1/scan-for-keys.sh`, which now checks both the Slice 1 and the engine key). It exits non-zero if any check fails. Slice 1's `wg0` is not touched (X2).

To use the engine by hand inside a VM: `sudo smartvpn-engine status -config /etc/smart-vpn/engine.json` (also `validate`, `apply -dry-run`, `apply`, `down`).

### Remove it

Inside each VM: `sudo smartvpn-engine down -config /etc/smart-vpn/engine.json`, then `sudo rm -rf /var/lib/smart-vpn /etc/smart-vpn /usr/local/bin/smartvpn-engine`. On `vm-a`: `sudo ufw delete allow 51821/udp`. Deleting the VMs (above) removes all of it too.

### Results

| Date | Report | Outcome |
|---|---|---|
| 2026-12-23 | [run 1](slice2/results/2026-12-23-run-1.md) ([engine log](slice2/results/2026-12-23-run-1-engine.log)) | 10 of 11 passed. S2-03 failed because of a fault in the test: macOS `/bin/sh` mangled the quoting of one of the seven invalid configurations, so the engine refused broken JSON instead of the overlapping ranges the case was meant to test (it still refused, with svpn0 unchanged). The run also showed that a refused `apply` printed "no changes: the system already matches the configuration" before the refusal; that line was misleading and is no longer printed. |
| 2026-12-23 | [run 2](slice2/results/2026-12-23-run-2.md) ([engine log](slice2/results/2026-12-23-run-2-engine.log)) | **11 of 11 passed**, with the quoting and message fixes. The scan found no private key in the report or the engine log. |

### Findings from building and running it

- **The kernel ignores an interface alias given at creation.** The engine marks its interfaces with the alias `smart-vpn-engine` and refuses others. The first lab run created `svpn0` without the mark, and the engine then rightly refused to configure it. The engine now sets the alias in a second step, and removes the interface if that fails.
- **A missing route sends tunnel traffic to the normal network, again.** With the route to `10.201.0.1` deleted, traffic for it went `via 192.168.252.1 dev enp0s1` (S2-05), as in Slice 1's S1-08. Status reports `route-missing` and names the interface the traffic would use. The design for blocking it is in the design note, section 7 (T-27).
- **Handshakes start at once.** The engine brings the interface up after configuring the peer, and WireGuard then sends a keepalive straight away, so status was `connected` within a second of `apply` on the connecting side. When the peer was removed on the connecting side (`vm-b`) and re-added by `apply`, the tunnel was back within a second, most likely because setting the keepalive again sends a packet at once. This is not comparable with Slice 1's 11 s (S1-06): there the peer was removed on the listening side, which has to wait for the other side to retry.
- **Stale detection matches WireGuard's 180 s session limit:** `vm-a` reported `handshake-stale` 181 s after its last handshake with the stopped `vm-b`.
- **A `fmt` corner case could print key bytes.** Found by the unit tests, not in the lab: a key held in an unexported struct field and printed with a wrong verb such as `%s` showed the raw bytes. The key type was redesigned so that cannot happen (design note, section 4).

## Phase 1 Slice 3: the admin web console

### What it is

```
 this Mac
 ┌──────────────────────────────────────────────────────────────────────────┐
 │  headless Chrome ──▶ console (vite preview, :4173) ──/api──▶ Cloud API (:8085)
 │        ▲                                                      │           │
 │        └── console-e2e.mjs drives it                 embedded PostgreSQL  │
 │            and plays two devices ───────── device API ───────▶│           │
 └──────────────────────────────────────────────────────────────────────────┘
```

- The built console in real Chrome, against the real Cloud API on a fresh database (`LocalDevServer`, test code in `cloud-api`). Everything listens on the loopback address only.
- The script signs in with the new owner's temporary password, finishes the first-sign-in setup with a real authenticator code, creates enrollment codes, approves, connects and revokes devices in the console, and reads the audit log. It plays the two devices itself, as the Go Engine will: each makes its own keys and sends only the public halves. No tunnel is built.
- Console roles (D-SVPN-020): as the owner it adds an auditor and an administrator on the Users page, changes the administrator into a viewer, resets, disables and enables them. Then it signs in as the auditor and as the viewer, and checks what each may see in the console and what the API refuses them.
- It also checks what the browser kept: cookies, storage, the address and the browser console must hold no password, code or key. The only thing allowed in `localStorage` is the theme, and only after the administrator picks one.
- It switches to the dark theme and to a phone-sized window (390 × 844) and takes screenshots of both.

### Run it

Needs Java 21, Node 22 and Google Chrome. Three terminals, from the repository root:

```sh
# 1. The API, on a fresh database. Note the temporary password it prints.
rm -rf cloud-api/target/dev-postgres cloud-api/target/dev-mfa.key
(cd cloud-api && SMARTVPN_DEV_ADMIN_EMAIL=dev-admin@example.test \
  ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.cloud.LocalDevServer) | tee /tmp/smartvpn-dev.log

# 2. The built console.
(cd web-dashboard && npm run build && npx vite preview)

# 3. The check.
node lab/slice3/console-e2e.mjs /tmp/smartvpn-dev.log /tmp/smartvpn-console-run
```

The script exits with 0 only if every check passed, and leaves screenshots and `results.json` in the output folder. It needs a new owner: run it again only after starting the API on a fresh database.

On this Mac, `spring-boot:test-run` could not run offline (some of the plugin's libraries are not in the local cache), so the recorded runs started `LocalDevServer` with `java -cp` and the test class path that `./mvnw -X test` prints. With Internet access the command above is the simple way.

### Results

| Date | Report | Outcome |
|---|---|---|
| 2026-12-24 | [runs 1 and 2](slice3/results/2026-12-24-console-runs.md) | Run 1: 22 of 23; the fault was the script's (it expected the Devices page after a sign-in that rightly returned to the audit log). **Run 2: 29 of 29 passed.** |
| 2026-12-25 | [runs 1 to 4, after the restyle](slice3/results/2026-12-25-console-restyle-runs.md) | The console restyled to the UI sample; the script updated to 34 checks (theme, phone size, the approval checkbox, fonts from the console itself). Run 1 stopped at check 15 on a script fault. Runs 2 and 3 passed and their screenshots led to small fixes. **Run 4: 34 of 34 passed**, with only the two expected `401` lines in the browser console. |
| 2026-12-25 | [runs 1 to 3, console roles and users](slice3/results/2026-12-25-console-users-runs.md) | The script gained 18 checks for the Users page and for signing in as an auditor and a viewer. Run 1 stopped at check 17 on a script fault (it read the device configuration in its format from before D-SVPN-019). Run 2's screenshots led to three fixes, one of them in the audit log. **Run 3: 52 of 52 passed.** |

### Findings

- **The fakes in the unit tests matched the real API.** The API refuses any request with a field it does not know, and it accepted every request the console made in the run; nothing had to change in the console's API client after meeting the real server.
- **Two labels read badly with real data** and were changed: a refused enrollment showed "Not signed in" as its actor (now "Unidentified"), and "Mfa enabled" (now "Two-step sign-in turned on").
- **Password managers** need a username field in a form that sets a new password; Chrome said so. Added, hidden. After the restyle Chrome still complained, because the hidden field was not the first field in the form. It now comes first in each password form, and run 4 of 2026-12-25 showed no such note.
- **The database decides the order of audit details.** PostgreSQL's `jsonb` keeps no key order, so a role change read "To: Viewer · From: Administrator". The unit test's fake had sent the keys in the natural order. The audit page now orders them itself, and the fake sends them as the database does.
- **The restyle changed no request.** The restyled console made the same calls to the API as before, and the API accepted all of them. Only the screens changed.

## Phase 1 Slice 4, part 1: engine enrollment

### What it is

```
 this Mac
 ┌───────────────────────────────────────────────────────────────────────────┐
 │  smartvpn-engine (laptop-a)  ─┐                                           │
 │  smartvpn-engine (laptop-b)  ─┼── device API ──▶ Cloud API (:8085)        │
 │  …  each with its own keys   ─┘                     │   embedded PostgreSQL│
 │                                                     │                     │
 │  enroll-e2e.mjs ── console API (the administrator) ─┘                     │
 └───────────────────────────────────────────────────────────────────────────┘
```

- The real Go Engine binary against the real Cloud API on a fresh database. Each device is the binary run with its own key folder. Everything listens on the loopback address only.
- The script plays the administrator through the console API, with a real authenticator code: it creates codes, approves, rejects, connects and revokes. The engine enrolls (the code goes in on standard input), waits for approval, and fetches its configuration.
- Since part 2 (2026-12-25), the configuration is signed and carries tunnel addresses (D-SVPN-018, D-SVPN-019). The script checks that the engine verifies it against its built-in root, and that an engine built without a root refuses it. It also checks that an endpoint reported with `cloud-endpoint` reaches the peer's configuration.
- No tunnel is built: `connect` needs Linux, and this runs on macOS ([design §10](../docs/design/client-slice-4.md#10-part-2-the-signed-configuration-and-the-tunnel-engine-side)).
- It also checks that no code or private key appears on a command line, in the engine's output, or in the API's log.

### Run it

Needs Go 1.27, Java 21 and Node 22. Two terminals, from the repository root:

```sh
# 1. The API, on a fresh database.
rm -rf cloud-api/target/dev-postgres cloud-api/target/dev-mfa.key
(cd cloud-api && SMARTVPN_DEV_ADMIN_EMAIL=dev-admin@example.test \
  ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.cloud.LocalDevServer) | tee /tmp/smartvpn-dev.log

# 2. Two engines: one with the development root the API printed, one without. Then the check.
ROOT=$(sed -n 's/^Development root key (for the engine build): //p' /tmp/smartvpn-dev.log)
(cd "vpn client" && go build -ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=$ROOT" -o /tmp/smartvpn-engine ./cmd/smartvpn-engine \
  && go build -o /tmp/smartvpn-engine-noroot ./cmd/smartvpn-engine)
node lab/slice4/enroll-e2e.mjs /tmp/smartvpn-dev.log /tmp/smartvpn-engine /tmp/smartvpn-enroll-run /tmp/smartvpn-engine-noroot
```

Step 1 keeps `cloud-api/target/dev-signing/`, the throwaway development root, online key and key set. So the root normally stays the same between runs, and an engine built once keeps working. `LocalDevServer` makes new development keys, with a new root, when that folder is deleted, when its keys are no longer valid, or when a key it now needs is missing. That happened once on 2026-12-25, when a `server-snapshot` key was added for the Local Server. After such a start, build the engine again with the root it prints. An engine built with the old root refuses Cloud's key set as "not a Smart Axus root key built into this engine": that is expected.

The script exits with 0 only if every check passed. It leaves each command's output, the devices' key folders and `results.json` in the output folder. The key folders hold throwaway private keys: delete the folder when done. Like the Slice 3 check, it needs a new administrator, so start the API on a fresh database before each run. The note there about running `LocalDevServer` offline applies here too.

To try the engine by hand against the same API (the code goes in on standard input, never on the command line):

```sh
/tmp/smartvpn-engine enroll -cloud http://127.0.0.1:8085 -name my-laptop -keys /tmp/svpn-keys
/tmp/smartvpn-engine cloud-status -wait 30m -keys /tmp/svpn-keys
/tmp/smartvpn-engine cloud-config -keys /tmp/svpn-keys
/tmp/smartvpn-engine cloud-endpoint -set 192.0.2.10:51820 -keys /tmp/svpn-keys   # or -clear
```

`connect`, `disconnect` and `run` change the machine's network, so they run only on Linux, as root.

Typed at a terminal, the code is not shown. To check that, with no Cloud needed (it types a made-up code; the Cloud address is a closed loopback port, so nothing is sent):

```sh
python3 lab/slice4/hidden-code-check.py /tmp/smartvpn-engine
```

It runs `enroll` in a pseudo-terminal and exits with 0 only if the prompt appears, says the code is not shown, and the typed code never appears on the terminal. Results: [2026-12-25-hidden-code-runs.md](slice4/results/2026-12-25-hidden-code-runs.md).

### Results

| Date | Report | Outcome |
|---|---|---|
| 2026-12-24 | [runs 1 and 2](slice4/results/2026-12-24-enroll-runs.md) | **Run 1: 25 of 25 passed.** One message was reworded afterwards. **Run 2: 25 of 25 passed.** |
| 2026-12-25 | [part 2, runs 1 and 2](slice4/results/2026-12-25-part2-interop-runs.md) | Signed configuration, tunnel addresses and endpoints. **Run 1: 34 of 34 passed. Run 2: 34 of 34 passed**, on a fresh database, with no changes. |
| 2026-12-25 | [runs 3 and 4](slice4/results/2026-12-25-part2-interop-runs.md#runs-3-and-4-the-key-set-at-enrollment-37-of-37) | The key set at enrollment (D-SVPN-019 point 4), 3 new checks. **Runs 3 and 4: 37 of 37 passed.** |

### Findings

- **The Go Engine and the Java API worked together on the first try.** This was their first meeting. The proof and token formats came from the written contract ([cloud-api-slice-3.md §5–6](../docs/design/cloud-api-slice-3.md#5-device-identity-and-requests-d-svpn-016)) and a fake Cloud written separately from the client. The API accepted every proof and token.
- **One message claimed too much.** When Cloud could not be reached, `enroll` said "nothing was changed", but it had already created the machine's keys. Reworded.
- **A lost record can be restored safely.** Cloud undoes a whole enrollment when the identity is already registered, so the code is not used up. A signed status request then tells the engine which device it is.
- **Part 2: the signed format matched.** The engine and Cloud were built separately from the format written in [cloud-api-slice-3.md §11](../docs/design/cloud-api-slice-3.md#what-a-device-receives), by two pieces of work. The engine with the development root accepted every key set and configuration Cloud signed. Cloud accepted the engine's signed endpoint requests, and refused the one inside the tenant's block, as it should.
- **A configuration's version counts signatures, not changes.** Each `GET /config` is signed again, with a new ID and a higher version. The engine only refuses older versions, so this is harmless. It does mean a version number does not say how many times the configuration changed.
- **The first device in a tenant gets `x.y.1.0/32`.** That is a valid /32, but some Windows software has treated addresses that end in `.0` as invalid. To check on the Windows test machine. If it causes trouble, Cloud will skip `.0` and `.255` for new devices.

## Phase 1 Slice 4, part 2 on Linux: a tunnel from Cloud's configuration

### What it is

The real Go Engine, as root on vm-a and vm-b, builds a WireGuard tunnel from the configuration the real Cloud API signs. The API runs on this Mac.
- **The way to the API.** The script opens an SSH connection from the Mac out to each VM, with a remote forward. Each VM's engine reaches the API at the VM's own `127.0.0.1:8085`. So nothing listens on the Mac's network, and the engine's "plain HTTP only to loopback" rule still holds.
- **The tunnel** is interface `svpn1`, beside Slice 1's `wg0` and Slice 2's `svpn0`, which must not change.
  - vm-a reports the endpoint `<vm-a address>:51822`.
  - vm-b has none, so it connects out and sends a keepalive.
- **The checks:**
  - the interface, the peers and the routes match Cloud's configuration;
  - ping passes both ways;
  - `status` says connected only after a handshake;
  - stopping `run` removes the tunnel;
  - a revoked device's `run` removes it within one round;
  - `disconnect` leaves nothing behind.

### Run it

Needs everything for part 1, and Slice 1's VMs running. **Check the VMs' clocks first.** A VM paused while the Mac slept can be hours slow, and the engine then rightly refuses Cloud's configuration as issued in the future:

```sh
for vm in vm-a vm-b; do multipass exec $vm -- chronyc tracking | grep 'System time'; done
for vm in vm-a vm-b; do multipass exec $vm -- sudo chronyc makestep; done   # only if a clock is off
```

If `makestep` changes nothing (chrony marks its sources `^?`), set each VM's clock from the Mac's: `for vm in vm-a vm-b; do multipass exec $vm -- sudo date -u -s "@$(date +%s)"; done`.

Then, with the API started on a fresh database as in part 1, step 1:

```sh
ROOT=$(sed -n 's/^Development root key (for the engine build): //p' /tmp/smartvpn-dev.log)
(cd "vpn client" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=$ROOT" -o /tmp/smartvpn-engine-linux-arm64 ./cmd/smartvpn-engine)
node lab/slice4/tunnel-e2e.mjs /tmp/smartvpn-dev.log /tmp/smartvpn-engine-linux-arm64 /tmp/smartvpn-tunnel-run
```

It takes about 2 minutes and exits with 0 only if every check passed.

**What it adds to the VMs, and removes again at the end** (also when a check fails):
- the engine in `/opt/smartvpn-s4lab`;
- its keys in `/var/lib/smartvpn-s4lab`;
- interface `svpn1`;
- the transient unit `smartvpn-s4lab-run`;
- one throwaway SSH key line in `~ubuntu/.ssh/authorized_keys`;
- one firewall rule on vm-a, which lets vm-b's address reach UDP 51822.

The key line and the rule are marked `smartvpn-s4lab-temp`. The last check compares both VMs with how they were before. Afterwards, delete the output folder: it holds the throwaway SSH key.

### Results

| Date | Report | Outcome |
|---|---|---|
| 2026-12-25 | [runs 1 to 4](slice4/results/2026-12-25-part2-linux-tunnel-runs.md) | **Run 1: 19 of 24 passed.** vm-a's firewall dropped UDP 51822, and one check expected the wrong HTTP status. **Runs 2 and 3: 26 of 26 passed.** **Run 4**, after the engine's layout change: **26 of 26 passed.** |
| 2026-12-25 | [runs 5 to 7](slice4/results/2026-12-25-part2-linux-tunnel-runs.md#runs-5-to-7-later-the-same-day-25-of-26-then-26-of-26-twice) | After the root tool and D-SVPN-026. **Run 5: 25 of 26.** The ping started before the first handshake, a race in the script, which now waits for the handshake. **Runs 6 and 7: 26 of 26 passed.** The VM clocks were 9.7 hours slow, and chrony would not step them, so they were set from the Mac's clock. |

### Findings

- **A tunnel built from Cloud's signed configuration works on Linux.** Pings passed both ways. `status` said connected only after a handshake. A revoked device lost its tunnel 56 s after the revocation, with `run -every 1m`.
- **An endpoint needs an open port.** Reporting an endpoint to Cloud does not open the host firewall. The engine says so, and `status` showed `waiting-for-handshake` until the port was open. The Windows Client needs a decision on opening its listen port.
- **The VMs' clocks were 26.5 hours slow,** and chrony was correcting that only gradually. Hence the clock check above.

## Phase 1 Slice 4: the offline root-key tool against Cloud (key rotation)

### What it is

A rehearsal of the root key procedure ([offline-root-tool.md §5](../docs/design/offline-root-tool.md#5-procedure-draft-for-review)) against the real Cloud API and the real engine, on this Mac:
- `smartvpn-root` makes a throwaway root;
- Cloud's own `create-signing-key` makes three online keys, K1 to K3;
- the tool signs key sets v1 [K1], v2 [K1, K2, K3 starting in 30 days] and v3 [K2, K3, with K1 withdrawn];
- the script restarts Cloud with each key set, and one device takes its configuration each time;
- at the end, a server with the withdrawn K1 and the old v2 must be refused by the device.

The script starts and stops `LocalDevServer` itself, on a fresh database. It gives Cloud the tool's root public key, an online key file and a key set file, so Cloud's own development signing is not used. No tunnel is built.

### Run it

Needs everything for part 1, with nothing else using ports 8085 and 54329, and no `cloud-api/target/dev-postgres` or `dev-mfa.key` left from another run. The script starts Java itself, so it needs the API's classpath in a file. The API's test run records it in each test report:

```sh
(cd cloud-api && ./mvnw -B -o test)   # compiles the API and its test code, and writes the reports
sed -n 's/.*name="surefire.test.class.path" value="\([^"]*\)".*/\1/p' \
  cloud-api/target/surefire-reports/TEST-com.smartaxus.vpn.cloud.EntryPointTest.xml | head -1 > /tmp/cp.txt
node lab/slice4/keyset-rotation-e2e.mjs cloud-api /tmp/cp.txt "vpn client" /tmp/smartvpn-rotation-run
```

The report exists only after the API's tests have run once, which is why the first line runs them. (`./mvnw dependency:build-classpath` would also give it, but needs Maven's dependency plugin, which is not in the offline Maven repository on this Mac.) The file taken from the test report was checked against the one used for the runs: the same 122 entries, in the same order.

It takes about 2 minutes and exits with 0 only if every check passed. It builds the tool and two engines into the output folder, starts Cloud eight times (twice expecting it to refuse), then stops Cloud and deletes the fresh database and the two-step sign-in key. The tool refuses to run on a networked computer, so the script checks that refusal first and then passes `-allow-online`. The run's private keys (root, online keys, device keys) are throwaway, and the script deletes them at the end.

### Results

| Date | Report | Outcome |
|---|---|---|
| 2026-12-25 | [runs 1 to 4](slice4/results/2026-12-25-keyset-rotation-runs.md) | **Run 1: 4 of 9**, stopped on a script fault (it misread the key ID that Cloud's command prints). **Run 2: 22 of 23**: `LocalDevServer` prints warnings only, so the script could not see Cloud's INFO line for the signing key. **Runs 3 and 4: 23 of 23 passed.** |

### Findings

- **The tool, Cloud and the engine agree.** The device stored the tool's key set byte for byte. It followed Cloud from K1 to K2 with nothing done on the device.
- **A withdrawn key stays withdrawn.** After v3, the device refused K1 even when K1 came with the v2 that listed it, and it kept v3 and its configuration.
- **Cloud's signing line.** The procedure tells the operator to check Cloud's `Signing device configurations with key …` line after a rotation. Run 2 could not see it, because `LocalDevServer` showed warnings only. Since later on 2026-12-25, `LocalDevServer` turns on that one INFO line by itself, so no flag is needed.

## Multipass quirks on this Mac (Multipass 1.17.2, macOS 26.5.2)

- Image downloads broke twice with a checksum mismatch. Workaround: download with `curl -C -` and pass `IMAGE=file://…` (see above).
- Right after a VM starts, the first `multipass exec` can fail with "No route to host". `setup.sh` waits until the VM accepts commands.
- `multipass exec … >/dev/null` never returns once the VM prints output. The scripts capture output in a variable instead (`quiet`).
- After the Mac has slept, a VM's clock can be far behind (26.5 hours on 2026-12-25), and chrony corrects that only gradually. `sudo chronyc makestep` in the VM fixes it at once.
