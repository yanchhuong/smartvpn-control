# Smart VPN Go Engine (`vpn client/`)

The program that runs on each device: `smartvpn-engine`. It is one program with role modules (D-SVPN-011):

- **Client**: built.
- **Connector** and **Relay**: later, in Phases 3 and 4. They will be switched on only by signed, authorized configuration.

The Smart Axus Cloud API is in [`../cloud-api/`](../cloud-api), and the Local Server will be in [`../vpn server/`](<../vpn server>) (Phase 2).

This folder also holds `smartvpn-root`, the offline root-key tool (D-SVPN-019). It never runs on a device or a server: see [The offline root-key tool](#the-offline-root-key-tool-smartvpn-root) below.

## Layout

```
vpn client/
  cmd/smartvpn-engine/      the program: commands, output, exit codes
    main.go                   command list; keygen, pubkey, validate, apply, status, down
    cloud.go                  enroll, cloud-status, cloud-config
    connect.go                connect, disconnect, run, cloud-endpoint
  cmd/smartvpn-root/        the offline root-key tool (not part of the engine, never on a device)
    root.go                   new-root, check-root
    keyset.go                 sign-keyset, show-keyset
  internal/
    core/                   shared by every role; never imports role code
      wgdevice/               the system: WireGuard (wgctrl), addresses and routes (netlink). Linux only
        wgfake/               an in-memory device, for tests
      engine/                 plan, apply and verify a tunnel; remove it
      config/                 strict checks of a tunnel configuration
      status/                 whether each peer is really connected
      secret/                 the key store: private keys that cannot be printed or logged
      jws/                    signed messages (JWS with Ed25519), read strictly
      trust/                  the built-in root key, and Cloud's signing keys checked against it
        trusttest/            a test signing authority, independent of jws/
    client/                 the Client role
      cloud/                  Smart Axus Cloud: enrollment, signed requests, the signed
                              configuration, endpoints, and the tunnel built from it
    roles/                  which roles may run (Client only, for now)
```

**Rule:** code in `internal/core/` never imports a role's code (`internal/client/`, and later `internal/connector/` and `internal/relay/`). Role code builds on core. A test enforces this: [`internal/core/layout_test.go`](internal/core/layout_test.go).

**Where new code goes:**
- Something only the Client role needs goes under `internal/client/`.
- Something every role needs goes under `internal/core/`.
- The Connector and Relay roles get `internal/connector/` and `internal/relay/` when their phases start. They stay in this program, not in separate installers.

Design notes:
- [docs/design/go-engine-slice-2.md](../docs/design/go-engine-slice-2.md): the core, Slice 2;
- [docs/design/client-slice-4.md](../docs/design/client-slice-4.md): the Client role and Cloud, Slice 4.

## Build and test

Go 1.27. From this folder:

```sh
go vet ./... && GOOS=linux go vet ./...   # static checks, for this Mac and for Linux
go test ./...                             # unit tests; they need no root and change nothing on the system
go vet -tags release ./... && go test -tags release ./internal/core/trust/ ./internal/core/jws/ ./cmd/smartvpn-root/   # the release build
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o bin/smartvpn-engine-linux-arm64 ./cmd/smartvpn-engine
```

`bin/` is not tracked.

**The root key.** The engine accepts Cloud's configuration only if it is signed by a key that the root key built into the engine vouches for ([design §10.1](../docs/design/client-slice-4.md#101-where-trust-starts)). A development build is given the development root that the Cloud API's `LocalDevServer` prints at startup:

```sh
go build -ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=<root public key>" -o bin/smartvpn-engine ./cmd/smartvpn-engine
```

Without a root, a build refuses every configuration from Cloud. So does a release build (`-tags release`), until the root key ceremony. The linker path above moved on 2026-12-25 from `internal/trust` to `internal/core/trust`. A build that still uses the old path gets no root and says so.

## Commands

```
keygen, pubkey, validate, apply, status, down     a tunnel from a local configuration file (Slice 2)
enroll, cloud-status, cloud-config, cloud-endpoint  Smart Axus Cloud (Slice 4)
connect, disconnect, run                          the tunnel from Cloud's signed configuration (Slice 4)
```

`smartvpn-engine <command> -h` shows a command's options.
- The tunnel commands run only on Linux so far.
- The Cloud commands also run on macOS.
- Windows waits for a test machine.

To try them, see [lab/README.md](../lab/README.md):
- Slice 2 for the local configuration file;
- Slice 4 for Cloud, on macOS and on the Linux lab VMs.

## The offline root-key tool (`smartvpn-root`)

D-SVPN-019's offline tool. It makes the Smart Axus root key and signs the key sets that list Smart Axus Cloud's online signing keys. Devices trust only the root built into them, so Cloud can change its online keys without an engine update. The steps an operator follows, the checks the tool makes and how it was verified are in [docs/design/offline-root-tool.md](../docs/design/offline-root-tool.md).

```
new-root     -out DIR                                    make root.key (encrypted with a passphrase) and root.pub
check-root   -root root.key [-pub root.pub]              open the root with the passphrase, and compare it with root.pub
sign-keyset  -root root.key -in keyset.json -out keyset.jws [-previous keyset-now.jws]
show-keyset  -pub root.pub [-as-input] keyset.jws        verify a key set; -as-input prints it as the next version's starting point
```

- It runs only on a computer with no network connection. It refuses otherwise, and lists the connected interfaces. `-allow-online` is for development and tests only.
- It never replaces a file: not a root key, not a signed key set.
- It checks a key set before asking for the passphrase. It also checks the signed result with the engine's own code before writing it.
- It uses two Go libraries, `golang.org/x/crypto` (the OpenSSH key format) and `golang.org/x/term` (passphrase without echo). `golang.org/x/crypto` was already linked into `smartvpn-engine` through `wgctrl`. `golang.org/x/term` is linked into it too since 2026-12-25: `enroll` uses it so a typed enrollment code is not shown on screen.

Build it for the offline computer, for example Linux on amd64:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/smartvpn-root-linux-amd64 ./cmd/smartvpn-root
```

