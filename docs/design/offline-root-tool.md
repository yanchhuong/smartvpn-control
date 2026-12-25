# The offline root-key tool (`smartvpn-root`)

Status: built and tested on 2026-12-25 (section 6). The procedure in section 5 is a **draft for review**: D-SVPN-019 requires a written procedure that at least two people at Smart Axus can follow, and the people, places and passphrase custody it names are still to be decided (section 7).

This is D-SVPN-019's "offline tool": a small program that makes the Smart Axus root key and signs key sets. The code is in [`vpn client/cmd/smartvpn-root/`](<../../vpn client/cmd/smartvpn-root>). It shares the engine's Go module so that it checks key sets with the engine's own code, but it is a separate program. It is not part of `smartvpn-engine`, it is in no installer, and it never runs on a device or a server.

## 1. Why it exists

Every Go Engine has the root's public key built into it ([client-slice-4.md §10.1](client-slice-4.md#101-where-trust-starts)). The root signs one thing only: the **key set**, the versioned list of Smart Axus Cloud's online signing keys. Cloud signs each device configuration with an online key, and sends the key set with it. A device accepts the configuration only if the key set verifies against its built-in root and the configuration verifies against a key in that key set.

So Cloud can change its online keys every 90 days, or withdraw a stolen one, without any engine update. The root itself stays on a computer that is never connected to a network.

## 2. Files

| File | What it holds | Secret? |
|---|---|---|
| `root.key` | The root's private key, in OpenSSH's format, encrypted with the passphrase (bcrypt KDF, 16 rounds, AES-256-CTR, as `ssh-keygen` does). Mode 0600. Standard tools can read it: `ssh-keygen -l -f root.key` shows its fingerprint, and `ssh-keygen -p -f root.key` changes the passphrase | **Yes.** Only on the offline computer and the two removable drives |
| `root.pub` | The root's public key: Base64url without padding of the raw 32-byte Ed25519 key, one line. Mode 0644 | No. It goes into the engine's source and Cloud's settings |
| `keyset.json` | A key set to be signed: `{"version":N,"keys":[{"kid","purpose","publicKey","notBefore","notAfter"}]}`. `show-keyset -as-input` prints the current one in this form, ready to edit | No |
| `keyset.jws` | A signed key set (JWS, EdDSA, type `svpn-keyset+jws`), as agreed with Cloud in [cloud-api-slice-3.md §11](cloud-api-slice-3.md#11-signed-configuration-and-tunnel-addresses-d-svpn-018-d-svpn-019) | No. It is carried to Cloud and sent to every device |

An online key's private half is made on the Cloud server by Cloud's own command (`create-signing-key`) and never leaves it. Only its public key and key ID travel to the offline computer.

## 3. Commands

```
smartvpn-root new-root    -out DIR
smartvpn-root check-root  -root root.key [-pub root.pub]
smartvpn-root sign-keyset -root root.key -in keyset.json -out keyset.jws [-previous keyset-now.jws]
smartvpn-root show-keyset -pub root.pub [-as-input] keyset.jws
```

Exit codes: 0 done, 1 error, 2 wrong usage, 3 refused (the tool says why, and wrote nothing).

The passphrase is read from the terminal without echo, twice for `new-root`. When standard input is not a terminal (tests, scripted rehearsals) it reads one line.

## 4. What the tool checks

**Every command that touches `root.key`:**
- The computer has no network connection: no interface is up with an address other than loopback or link-local. Otherwise it refuses and names the interfaces. `-allow-online` turns the refusal into a warning, for development and tests only. If it cannot list the interfaces, it refuses, with or without `-allow-online`.
- `root.key` is encrypted. An unencrypted key is refused.

**`new-root`:**
- The passphrase has at least 20 characters (for example five or more random words), and both entries match.
- It never replaces an existing `root.key` or `root.pub`.
- It opens the key it has just written with the passphrase before it finishes, so a bad write shows now and not at the next ceremony. If that fails, it removes the file.

**`check-root`:** the passphrase opens the key, the private key matches the public key stored beside it, and, with `-pub`, the key is the root in `root.pub`.

**`sign-keyset`**, all before it asks for the passphrase:
- The input has exactly the expected fields (an unknown or repeated field is refused), a version of 1 or more and 1 to 16 keys.
- Each key's `kid` is the ID of its public key, so a public key copied wrongly to the offline computer is caught. No key is listed twice.
- Each purpose is valid, and at least one key is for `device-config` (Cloud refuses to start without one).
- Dates are whole seconds, `notAfter` is after `notBefore`, no key lasts more than 90 days, and no key has already ended.
- With `-previous`, the current key set verifies with this root, and the new version is higher. It then lists what was added and removed.
- It never replaces an existing output file.

It shows what it is about to sign (each key, its dates and "valid now" or "starts in N days") before it asks for the passphrase. After signing, it checks the result with the engine's own code, and with `-previous` also checks that devices holding the current key set would accept the new one. Only then does it write the file.

**`show-keyset`** verifies a signed key set against `root.pub` and prints it. A key set from another root, or with any byte changed, is refused.

## 5. Procedure (draft for review)

Two people take part in every step that uses `root.key`. One reads each step aloud and checks the screen; the other types.

### 5.1 Before the first time

- **The offline computer.** A spare computer that will never be connected to a network again. Wi-Fi and Bluetooth off or removed, no network cable. The tool checks this each time it runs.
- **The tool.** Build it on a development machine for the offline computer's system, for example `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o smartvpn-root ./cmd/smartvpn-root` in `vpn client/`. Write down its SHA-256 (`shasum -a 256 smartvpn-root`). Carry it on a USB drive, and check the SHA-256 again on the offline computer before running it.
- **Two removable drives** for the root, used for nothing else.

### 5.2 Making the root (once, before the first release)

1. On the offline computer: `smartvpn-root new-root -out root`. Type the passphrase twice. It needs at least 20 characters; five or more random words are easier to type than symbols.
2. Write down the key ID it prints.
3. Copy the `root` folder to both drives. Check each copy: `smartvpn-root check-root -root <drive>/root/root.key -pub <drive>/root/root.pub`.
4. Delete the `root` folder from the offline computer's own disk, so the root exists only on the two drives.
5. Carry `root.pub` (public) to a development machine:
   - add its line to `vpn client/internal/core/trust/roots_release.go`, as `new-root` printed it;
   - give Cloud the public key only: `SMARTVPN_SIGNING_ROOT_PUBLIC_KEY`.
6. Sign the first key set (section 5.3, steps 1 to 4, without `-previous`).
7. Store the two drives in separate locked places.

### 5.3 Every 90 days: a new online key

Cloud logs a warning 14 days before its signing key ends. Start before then.

1. **On the Cloud server:** `create-signing-key --out <new key file>`. It prints the new public key and key ID. Copy those two lines, and nothing else, to a USB drive.
2. **On the offline computer**, with one root drive:
   - `smartvpn-root show-keyset -pub root.pub -as-input keyset-now.jws > next.json`
   - In `next.json`: add 1 to `version`; add the new key with purpose `device-config`, `notBefore` now and `notAfter` at most 90 days later; remove keys that have ended (the tool refuses them anyway).
   - `smartvpn-root sign-keyset -root <drive>/root/root.key -in next.json -out keyset-next.jws -previous keyset-now.jws`
   - Read the summary together: the version, each key and its dates, and the lines `+ added` and `- removed`. Only then type the passphrase.
3. Put the drive back in its locked place. Carry `keyset-next.jws` (public) to the Cloud server.
4. **On the Cloud server:** point `SMARTVPN_SIGNING_KEY_FILE` at the new key and `SMARTVPN_SIGNING_KEY_SET_FILE` at `keyset-next.jws`, and restart the API. Check its log: `Signing device configurations with key <new key ID> ..., key set version <N>`.
5. Keep the old key listed until it ends, so configurations it signed stay valid until they expire. Remove it at the next rotation. Delete the old key's private file from the Cloud server once it has ended.

Cloud sends the key set with every configuration, so devices pick up the new key set at their next fetch. Nothing has to be done on devices.

### 5.4 Emergency: an online key is stolen

1. If the Cloud server itself was taken over, fix that first: a new key made on a compromised server is not safe either.
2. Make a new online key (5.3 step 1).
3. On the offline computer, sign a key set **without** the stolen key, with a higher version and `-previous`. Check that the summary says `- removed <stolen key ID>`.
4. Install it on Cloud with the new key and restart (5.3 step 4).

Each device stops trusting the stolen key when it fetches the new key set: within one round (`run -every`, 1 minute to 1 hour) for a running engine. From then on it refuses any older key set, so the stolen key cannot come back. Until a device has fetched the new key set, it still accepts the stolen key (T-24). The stolen key also stops working when its 90 days end.

### 5.5 Emergency: the root is lost or stolen

- **One drive lost or damaged:** make a new copy from the other drive, check it with `check-root`, and store it in a new locked place.
- **Both drives lost, or the root or its passphrase possibly stolen:** make a new root (5.2), and release a new engine with the new root to every device. Engines with the old root refuse the new key sets, so devices cannot take new configurations until they are updated. This is why the root stays offline.

### 5.6 Once a year

Check both drives with `check-root`, so a failing drive or a forgotten passphrase is found while the other copy still works.

## 6. Verification

On macOS 26.5.2 (arm64), Go 1.27.5, 2026-12-25:

- **Unit tests.** `go test ./cmd/smartvpn-root/`: 8 top-level tests, with 13 refusal cases for bad input, pass. Each refusal case gives no passphrase on standard input, which proves the refusal comes before the passphrase is asked for. The full engine suite: 81 tests pass, against 73 before; none failed. With `-tags release` the tool's tests pass too.
- **Builds.** `gofmt` clean; `go vet` clean for macOS, Linux and `-tags release`. The tool builds for Linux and Windows. `golang.org/x/term` is not linked into `smartvpn-engine`. `golang.org/x/crypto` is, as before, through `wgctrl`.
- **Planted faults.** 23 faults were planted one at a time, the tests run, and the code restored. Every one made at least one test fail:
  1. the key-set entry's `kid` not checked against its key;
  2. `new-root` replacing an existing root;
  3. `sign-keyset` replacing an existing output;
  4. no minimum passphrase length;
  5. the same version accepted with `-previous`;
  6. the network check bypassed;
  7. `root.key` written 0644;
  8. `root.key` written unencrypted;
  9. an unencrypted root key accepted;
  10. bad input signed anyway;
  11. no 90-day limit;
  12. ended keys kept;
  13. a key listed twice accepted;
  14. no `device-config` key required;
  15. another root's `root.pub` accepted;
  16. the private key printed by `check-root`;
  17. the passphrase printed;
  18. fractions of a second accepted;
  19. a `-previous` key set that does not verify accepted;
  20. `issuedAt` not taken from the clock;
  21. a wrong passphrase reported as a plain error;
  22. a failure to list the network interfaces treated as offline;
  23. `-allow-online` also covering that failure.

  Fault 22 first survived: no test covered it. The test was added, and faults 22 and 23 were then caught. Faults 14 and 19 were first planted in a way the compiler rejected, so they were planted again in a way that compiles.
- **Against the real Cloud API:** see section 6.1.

### 6.1 Rehearsal against the real Cloud

[`lab/slice4/keyset-rotation-e2e.mjs`](../../lab/slice4/keyset-rotation-e2e.mjs) rehearses sections 5.2 to 5.4 against the real Cloud API (`LocalDevServer`, fresh database) and the real engine, on the development Mac with `-allow-online`:

- the tool makes a root;
- Cloud's own `create-signing-key` makes three online keys;
- the tool signs key sets v1 [K1], v2 [K1, K2, K3 starting in 30 days] and v3 [K2, K3];
- the script restarts Cloud with each, and a device enrolled with an engine built with the tool's root takes its configuration each time;
- finally a server with the withdrawn K1 and the old v2 is refused by the device.

**Runs 3 and 4 passed 23 of 23.** Run 1 stopped on a script fault, and run 2 passed 22 of 23 because `LocalDevServer` does not print INFO lines; both are explained in the report. They showed:

- the device stores the tool's key set byte for byte;
- rotation needs nothing on the device;
- after v3, the device refuses K1 even with the v2 that listed it, keeps v3 and its configuration, and accepts again once Cloud is back on K2;
- an engine with another root refuses;
- Cloud refuses to start with a key before its start date, or with a key the key set does not list;
- no secret appears in any output or Cloud log.

Report: [2026-12-25-keyset-rotation-runs.md](../../lab/slice4/results/2026-12-25-keyset-rotation-runs.md).

## 7. Not done, and open

- **The people, places and passphrase custody** of section 5: who the two people are, where the two drives are kept, and how the passphrase is kept so that the procedure does not depend on one person. These are for the user to decide before the ceremony.
- **The root key ceremony itself** (section 5.2) and a release root in `roots_release.go`. Until then a release build refuses every configuration from Cloud.
- **The tool on the real offline computer.** It was tested on the development Mac with `-allow-online` only. The network check was seen refusing on that Mac, but has not been seen passing on a computer that really is offline.
- **A running engine picking up a withdrawal by itself.** The rehearsal drove the device with `cloud-config`. `run` makes the same check each round, which the unit tests show, but not yet on a real machine.
- **Typing the passphrase at a terminal.** Every test sends it through a pipe. The terminal path (no echo, typed twice, compared in constant time) has not been run by a person yet.
