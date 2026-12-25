# Smart VPN

Smart VPN by Smart Axus is a secure private network management platform. Companies use it to connect their computers, offices and approved partners over encrypted WireGuard tunnels. They manage that network from their own Smart VPN Local Server, while Smart Axus Cloud handles identity, enrollment, licensing and connection coordination.

## Status

**Phase 1: connectivity foundation, in progress.** Slice 1 (WireGuard between two lab VMs) and Slice 2 (a Go Engine proof of concept that manages WireGuard on Linux) passed all their checks on 2026-12-23. Slice 3 is done (2026-12-24): the Smart Axus Cloud registration API passes its automated tests (123 on 2026-12-25, after signed configuration, tunnel addresses and console roles were added), and its admin web console passes its 63 unit tests and passed an end-to-end run in Chrome against the real API (34 of 34 checks, 2026-12-25, after it was restyled to the UI sample). Slice 4 (the Windows Client) is in progress: part 1 is done (2026-12-24). The Go Engine now enrolls with Smart Axus Cloud, waits for approval and fetches its configuration. It was tested on macOS against the real API, where two runs passed 25 of 25 checks. Since 2026-12-25 Cloud signs the configuration and gives each device a tunnel address (D-SVPN-018, D-SVPN-019). The engine checks that signature against a root key built into it, and its new `connect`, `disconnect` and `run` commands build the tunnel from the configuration. Two runs against the real API passed 34 of 34 checks on macOS. On the two Linux lab VMs, the engine built a WireGuard tunnel from Cloud's signed configuration and traffic passed through it (26 of 26 checks, two runs). The Windows parts need a Windows x64 test machine. A few Phase 0 items are still open. See [docs/roadmap.md](docs/roadmap.md) for progress.

## Documents

| Document | What it covers |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Packaging, Go Engine roles, planes, diagram, identity, enrollment, data ownership, outage behavior, proposed repository layout |
| [docs/decisions.md](docs/decisions.md) | Approved decisions, proposals awaiting approval, and open decisions |
| [docs/threat-model.md](docs/threat-model.md) | What we protect, from whom, how, and which phase verifies each mitigation |
| [docs/roadmap.md](docs/roadmap.md) | Phases, slices, exit criteria and current status |
| [docs/acceptance/phase-1.md](docs/acceptance/phase-1.md) | Testable acceptance criteria for Phase 1 |
| [docs/dev-environment.md](docs/dev-environment.md) | Tools needed per phase, what is installed, and setup options |
| [docs/smart-shield-reuse.md](docs/smart-shield-reuse.md) | What can be reused from Smart Shield, and what must not be |
| [docs/design/go-engine-slice-2.md](docs/design/go-engine-slice-2.md) | How the Go Engine proof of concept works, and the designs for blocking traffic while the tunnel is down and for authorizing Connector and Relay |
| [docs/design/cloud-api-slice-3.md](docs/design/cloud-api-slice-3.md) | How the Cloud registration API works, its request and response contract, what was verified and what is not built yet |
| [docs/design/client-slice-4.md](docs/design/client-slice-4.md) | How the Go Engine enrolls with Smart Axus Cloud, checks its signed configuration and builds the tunnel from it: commands, keys, states, checks, and what Slice 4 still needs |
| [cloud-api/README.md](cloud-api/README.md) | Building, testing and running the Cloud API; operator commands; what a real deployment needs |
| [web-dashboard/README.md](web-dashboard/README.md) | The administrators' web console: pages, running it, security rules, what a real deployment needs |
| [lab/README.md](lab/README.md) | Test labs, how to run them, results and findings |

## Building and testing

The Go Engine is in [vpn client/](<vpn client/>) (Go 1.27). It is one program with role modules: Client now, Connector and Relay later (D-SVPN-011). Its code is split into `internal/core/`, which every role shares, and `internal/client/`, the Client role. From that folder:

```sh
go vet ./... && GOOS=linux go vet ./...   # static checks, for this Mac and for Linux
go test ./...                             # unit tests; they need no root and change nothing on the system
```

See [vpn client/README.md](<vpn client/README.md>) for:
- the layout;
- the release build;
- the development root key the engine needs to accept Cloud's configuration (`-ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=…"`).

The tunnel commands (`apply`, `status`, `down`, and `connect`, `disconnect` and `run`, which build the tunnel from Cloud's configuration) only run on Linux so far. To try them on the lab VMs, see [lab/README.md](lab/README.md). The Cloud commands (`enroll`, `cloud-status`, `cloud-config`, `cloud-endpoint`) also run on macOS; to try them against a local Cloud API, see [lab/README.md, Slice 4](lab/README.md#phase-1-slice-4-part-1-engine-enrollment).

The Smart Axus Cloud API is in [cloud-api/](cloud-api/) (Java 21, Spring Boot 4.2). From that folder:

```sh
./mvnw -B test      # all tests; they start their own PostgreSQL 17, no Docker needed
```

See [cloud-api/README.md](cloud-api/README.md) for running it.

The admin web console is in [web-dashboard/](web-dashboard/) (Node 22, React 19). From that folder:

```sh
npm install          # first time only
npm test             # unit tests; the API is faked
npm run build        # typecheck, then the production files in dist/
```

See [web-dashboard/README.md](web-dashboard/README.md) for running it against a local Cloud API.

## Working with Claude

The `smart-vpn-builder` Claude skill lives in [.claude/skills/smart-vpn-builder/](.claude/skills/smart-vpn-builder/SKILL.md). It holds standing rules only; the design and plans live in `docs/`. Claude Code loads it automatically when you work in this folder.

## Relationship to Smart Shield

Smart Shield is a separate Smart Axus product. Smart VPN may reuse reviewed patterns and code from it, but the two products do not share runtime services, databases, permissions or the Smart Shield security engine. See [docs/smart-shield-reuse.md](docs/smart-shield-reuse.md).
