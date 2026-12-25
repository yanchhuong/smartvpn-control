# Phase 1 Slice 4: the offline root-key tool, key rotation and withdrawal against the real Cloud API

- Date: 2026-12-25, runs 1 and 2 in the afternoon, runs 3 and 4 from about 18:09, +07
- Host: macOS 26.5.2, arm64. Go 1.27.5, Java 21.0.13.1, Node 22.24.0
- Tool: `vpn client/cmd/smartvpn-root` ([design](../../../docs/design/offline-root-tool.md)), built by the script at the start of each run.
- Engine: `vpn client/cmd/smartvpn-engine`, built by the script at the start of each run, twice:
  - with the root that the tool made in that run (`-ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=…"`);
  - with `LocalDevServer`'s own development root, to show that an engine with another root refuses.
- Online keys: made by Cloud's own operator command, `CloudApiApplication create-signing-key`, three per run (K1, K2, K3).
- API: `cloud-api/` `LocalDevServer` (test code), embedded PostgreSQL, `http://127.0.0.1:8085`, on a fresh database each run. The script started and stopped it, with the tool's root public key, an online key file and a key set file as `smartvpn.signing.*` settings, so its own development signing was not used. Its database was kept across restarts within a run, so the enrolled device stayed enrolled. Every compiled class was checked to be newer than its source before the runs.
- Script: [`lab/slice4/keyset-rotation-e2e.mjs`](../keyset-rotation-e2e.mjs), no dependencies:

  ```
  node lab/slice4/keyset-rotation-e2e.mjs <cloud-api-dir> <classpath-file> <engine-dir> <output-dir>
  ```

- The tool refuses to run on a computer with a network connection (D-SVPN-019), and this Mac has one. The script first checks that refusal, then passes `-allow-online`, which turns it into a warning.
- No tunnel is built: `cloud-config` checks the configuration, stores it and the key set, and shows them.

What the runs show: the root that the tool makes, and the key sets it signs, work with Cloud and the engine as they are, built separately by two sessions. An operator can rotate Cloud's online key and withdraw a stolen one by signing a new key set and restarting Cloud, with nothing done on the device. A device that has seen the withdrawal refuses the withdrawn key, even when it comes with the old key set that listed it.

## What a run does

1. **Root.** `new-root` without `-allow-online` is refused on this Mac. With it, the tool makes `root.key` and `root.pub`, and `check-root` opens the key.
2. **v1 [K1].** Cloud's command makes K1, K2 and K3. The tool signs key set v1, listing K1. Cloud starts with v1 and K1. A device enrolls with the engine that trusts the tool's root, is approved, and takes its configuration.
3. **v2 [K1, K2, K3].** v2 is made from `show-keyset -as-input v1`. It adds K2, valid now, and K3, which starts in 30 days, and is signed with `-previous v1`. Cloud restarts with v2, still signing with K1, and then switches to K2.
4. **v3 [K2, K3].** K1 is treated as stolen. v3 leaves it out and is signed with `-previous v2`. Cloud restarts with v3 and K2.
5. **Replay.** Cloud is started with the withdrawn K1 and the old v2, as someone holding both would do. The device must refuse.
6. **Recovery.** Cloud goes back to K2 and v3, and the device accepts again.
7. **No secret** in any output or Cloud log. **Cleanup:** Cloud and its database stopped, the fresh database and the two-step sign-in key deleted. The run's throwaway private keys (root, online keys, device keys) are deleted from the output folder.

## Run 1: 4 of 9, stopped on a script fault

Cloud's `create-signing-key` prints `Key ID:` followed by several spaces, and the script's pattern allowed one. So it read no key ID, the key set input was refused (correctly: the `kid` was missing), and Cloud could not start. Fixed by accepting any spacing. The tool and Cloud were not changed.

## Run 2: 22 of 23

The one failure was the script's check of Cloud's log line `Signing device configurations with key …`. Cloud started and signed with K1, and the device check right after it passed. But `LocalDevServer` runs with the test classes, whose `logback-test.xml` shows warnings and errors only, so the INFO line was never printed. A deployed Cloud logs at INFO.

The procedure tells the operator to check that log line after a rotation ([offline-root-tool.md §5.3](../../../docs/design/offline-root-tool.md#53-every-90-days-a-new-online-key)). So the script now raises only Cloud's signing logger to INFO (`-Dlogging.level.com.smartaxus.vpn.cloud.signing=INFO`), and checks the line again after the switch to K2.

## Runs 3 and 4: 23 of 23 passed

Run 4 repeated run 3 straight after it, with a new root and new online keys and no code changes. Run 4's results:

| # | Check | Result |
|---|---|---|
| 1 | On this networked Mac, `new-root` refuses without `-allow-online` (exit 3) and names the connected interfaces; nothing is written | PASS |
| 2 | `new-root -allow-online` makes `root.key` (0600, passphrase-encrypted OpenSSH key) and `root.pub` (0644), with a warning | PASS |
| 3 | `check-root` opens the root with the passphrase and matches `root.pub` | PASS |
| 4 | Cloud's `create-signing-key` made three online keys, each in a 0600 file, printing only the public key and key ID | PASS |
| 5 | `sign-keyset` signs v1 [K1], showing what it signs before asking for the passphrase | PASS |
| 6 | `show-keyset` verifies v1 with `root.pub` | PASS |
| 7 | Cloud starts with the tool's root and key set v1, and signs with K1 | PASS |
| 8 | The device (engine built with the tool's root) accepts the configuration: signed by K1, key set version 1 | PASS |
| 9 | The key set the device stored is, byte for byte, the one the tool signed | PASS |
| 10 | An engine built with another root refuses (exit 3: not a root built into this engine) and changes no stored file | PASS |
| 11 | `sign-keyset` signs v2 [K1, K2, K3] with `-previous v1`, listing K2 and K3 as added | PASS |
| 12 | Cloud restarted with v2, still signing with K1: the device accepts and stores v2 | PASS |
| 13 | Cloud refuses to start with K3 before K3's start date | PASS |
| 14 | Cloud switched to K2 (key set v2): its log names K2 and version 2, and the device accepts a configuration signed by K2 | PASS |
| 15 | `sign-keyset` signs v3 [K2, K3] with `-previous v2`, listing K1 as removed | PASS |
| 16 | `sign-keyset` refuses a key set whose version is not higher than the one in use (before asking for the passphrase) | PASS |
| 17 | Cloud restarted with v3: the device accepts and stores v3 | PASS |
| 18 | Cloud refuses to start with the withdrawn K1 and key set v3 (v3 does not list it) | PASS |
| 19 | A server with the withdrawn K1 and the old key set v2 is refused by the device (exit 3: older key set) | PASS |
| 20 | After the refusal the device still holds key set v3 and its last configuration, unchanged | PASS |
| 21 | Cloud back on K2 and v3: the device accepts again | PASS |
| 22 | No secret in any of the 31 outputs and server logs (root passphrase, the three online private keys, device keys, authenticator key, code) | PASS |
| 23 | Cleanup: Cloud and its database stopped, the fresh database and two-step sign-in key deleted | PASS |

Run 4's keys, all throwaway, private halves deleted: root `fcGMOEHcdBDXLf4bqdDfX320Ux7w3Jg6yFBV1hm1u4I`; K1 `FrRJ-U5EwyeUmfPaQTw3nM6k7bIE_79GhHGIZ5K-76M`, K2 `u5io7AdpOApjeHghgtVYe55Yc7rWA7ArVu0mVBxTYJg`, K3 `EAfzm-QSAaXtrmiS-O_vxmcezE0DS6VmZh2Uz7KUKd0`.

### What the operator and the device saw (run 4)

`sign-keyset` for v3, before the passphrase was asked for:

```
To sign with root fcGMOEHcdBDXLf4bqdDfX320Ux7w3Jg6yFBV1hm1u4I:
  version 3, 2 key(s):
    - u5io7AdpOApjeHghgtVYe55Yc7rWA7ArVu0mVBxTYJg  device-config
      2026-12-25T10:09:52Z to 2027-03-24T11:09:52Z (valid now, 88 days left)
    - EAfzm-QSAaXtrmiS-O_vxmcezE0DS6VmZh2Uz7KUKd0  device-config
      2027-01-24T11:09:52Z to 2027-04-14T11:09:52Z (starts in 29 days)
  compared with version 2:
    - removed FrRJ-U5EwyeUmfPaQTw3nM6k7bIE_79GhHGIZ5K-76M (device-config): devices stop trusting it once they have this key set
```

The device, served the withdrawn K1 with key set v2 (check 19):

```
refused: the configuration from Smart Axus Cloud was refused; nothing was changed:
  - the key set is version 2, older than version 3 which this device already has; an old key set could bring back a withdrawn key, so it is refused
```

Cloud, refusing to start (checks 13 and 18):

```
The signing key EAfzm-QSAaXtrmiS-O_vxmcezE0DS6VmZh2Uz7KUKd0 is valid from 2027-01-24T11:09:52Z to 2027-04-14T11:09:52Z, not now (…)
The key set (version 3) does not list the key in …/K1.key for device configurations. …
```

## Findings

- **The tool, Cloud and the engine agree.** A root made by the tool, key sets it signed, and online keys made by Cloud's command work with Cloud and the engine unchanged. The device stored the tool's key set byte for byte, so Cloud passes it on untouched.
- **Rotation needs nothing on the device.** Cloud sends the key set with every configuration, so the device took v2 and v3 at its next `cloud-config`.
- **Withdrawal holds against a replay.** Once the device held v3, a server with the withdrawn K1 and the v2 that listed it was refused, and the device kept v3 and its configuration. It accepted again as soon as Cloud was back on K2 and v3.
- **Both sides refuse an unusable key early.** Cloud would not start with a key before its start date, or with a key the key set does not list. The tool would not sign a key set with a version that is not higher.
- **"Starts in N days" rounds down.** K3, due in 30 days less a few seconds, showed as "starts in 29 days". The exact UTC times are printed beside it, so it was left as it is.
- **`LocalDevServer` logged warnings only** (run 2), so an operator rehearsing with it would not have seen the INFO line the procedure names. Fixed afterwards on the Cloud side: `LocalDevServer` now turns on Cloud's signing logger at INFO unless told otherwise.

## Not shown by these runs

- The tool on a computer that really is offline: every run used `-allow-online` on the development Mac.
- The passphrase typed at a terminal: the script sends it through a pipe.
- A running engine (`run`) picking up a withdrawal by itself: the device here was driven by `cloud-config`. `run` uses the same check each round (unit tests).
- Configurations signed by K1 that a device already holds, after v3: the device here fetched a new configuration each time.
