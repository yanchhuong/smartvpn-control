# The enrollment code is not shown when typed: runs, 2026-12-25

What was checked: `smartvpn-engine enroll` reads a code typed at a terminal with echo off (S4-02, [client-slice-4.md §2](../../../docs/design/client-slice-4.md)). The change is in `vpn client/cmd/smartvpn-engine/cloud.go` (`readCode`, `readHiddenCode`, `codeLine`). It uses `golang.org/x/term`, which was already in the module for the offline root tool.

## Setup

- macOS 26.5.2 on arm64, Go 1.27.5, Python 3.9.6.
- [`hidden-code-check.py`](../hidden-code-check.py) starts the engine in a pseudo-terminal, as a person would, waits for the prompt, types the made-up code `KQ7M-3RTW-9XHP` and reads everything the terminal shows.
- The Cloud address is `http://127.0.0.1:1`, a closed port, so the code is read and checked for format, and then the enrollment stops at "Cloud unreachable". Nothing is sent anywhere. The key folder is a temporary one, deleted afterwards.
- No Cloud API and no VMs were needed.

## Results

| Run | Engine | Result |
|---|---|---|
| 1 | this branch | **5 of 5 passed** |
| baseline | `main` at c365c13, built from a temporary worktree | **3 of 5**: the terminal showed `Enrollment code (from your administrator): KQ7M-3RTW-9XHP`. This was expected, and shows that the check catches a shown code |
| 2 | this branch | **5 of 5 passed** |

The terminal output of run 1, in full:

```
Enrollment code (from your administrator; it is not shown as you type):
created this machine's WireGuard key pair
created this machine's identity key pair
warning: plain HTTP to this machine's loopback address; use this only for development
state: cloud-unreachable
  Can't reach Smart Axus Cloud (Post "http://127.0.0.1:1/api/device/v1/enroll": dial tcp 127.0.0.1:1: connect: connection refused). Check the network connection and the Cloud address, then try again.
```

The checks:

1. The prompt is shown on the terminal.
2. The prompt says the code is not shown.
3. The typed code does not appear on the terminal, in any of the forms `KQ7M-3RTW-9XHP`, `KQ7M3RTW9XHP` or lower case.
4. The code was read and accepted: the run got as far as calling Cloud.
5. `enroll` ended with an error, because Cloud is unreachable (exit 1).

## Also run

- `go test ./...` in `vpn client/`: all packages pass, 82 tests. The pipe path (a code from `< file` or a script) is unchanged and covered by the existing enrollment tests, including the real-Cloud runs in `enroll-e2e.mjs`, which send the code through a pipe.
- `go vet` for darwin, linux and the release tag: clean. `gofmt`: clean.
- `smartvpn-root` still builds for Windows. `smartvpn-engine` still does not build for Windows, because of the key store's Unix permission checks. That is not from this change ([client-slice-4.md §9](../../../docs/design/client-slice-4.md#9-not-built-yet)).

## Not covered

- Linux and Windows terminals. `golang.org/x/term` supports both, but they were not tried. On Windows, the check is part of the Windows Client tests (S4-02, S4-09).
- A code pasted into a terminal that keeps its own paste history. That is outside the engine.
