# Development and Test Environment

Status: Waiting on user, 2026-12-23. This records what is installed today, what each Phase 1 slice needs, and a recommended setup. Installed so far, with the user's approval: Multipass (Slice 1), Go (Slice 2) and Java 21 (Slice 3).

## 1. What this Mac has today

Checked on 2026-12-23:

| Item | Found |
|---|---|
| Machine | macOS 26.5.2, Apple Silicon (arm64), 16 GB RAM, about 396 GB free disk |
| Homebrew | 7.0.22 |
| Node.js / npm | 22.24.0 (through nvm) |
| Go | Not installed at first. **Go 1.27.5 (Homebrew) installed 2026-12-23** for Slice 2 |
| Java JDK | Not installed at first. **Eclipse Temurin 21.0.13 installed by the user 2026-12-23** for Slice 3 |
| Maven / Gradle | Not installed system-wide, and not needed: `cloud-api/mvnw` uses Maven 3.9.16 from `~/.m2`. Slice 3 was built offline from the library cache already on this Mac; one plugin needed to package the runnable jar is not in that cache, so the first `./mvnw package` needs Internet access |
| Docker engine | Not installed |
| PostgreSQL client | Not installed. The Cloud API's tests start their own PostgreSQL 17 (no Docker, no install) |
| WireGuard tools | Not installed (not needed on the Mac for Phase 1; they go inside the Linux VMs) |
| VM software | None found at first. **Multipass 1.17.2 installed 2026-12-23** for the Slice 1 lab (see `lab/README.md` for its quirks on this Mac) |

Smart Shield's repository is on this Mac, but its Go and Java toolchains are not. It is probably built on another machine, likely a Windows PC because the agent's build scripts are PowerShell. Please confirm.

## 2. What each slice needs

| Slice | Needs | Can run on this Mac? |
|---|---|---|
| 1 — WireGuard lab | Two Linux VMs on an isolated virtual network. WireGuard inside the VMs. | Yes, with free VM software |
| 2 — Go WireGuard manager | Go toolchain. A Linux machine to run it (the Slice 1 VMs). | Yes: build on the Mac for Linux, run in the VMs |
| 3 — Cloud registration API | Java 21 JDK, Maven (wrapper), PostgreSQL 17 (embedded for tests, or in a container) | Yes |
| 4 — Windows Client | A Windows 10 and a Windows 11 x64 machine (physical or VM), Go, WiX for the installer | **No.** Windows on Apple Silicon is the ARM edition, and customers run x64. An x64 Windows test machine is needed. |

Matching Smart Shield's versions where the role is the same keeps the two familiar: Go 1.27.x, Java 21, Spring Boot 4.2, PostgreSQL 17, React 19, Vite 8, TypeScript 7, Tailwind 4, Node 22.

## 3. Recommended setup (free tools only)

| Need | Recommendation | Why | Licence |
|---|---|---|---|
| Linux VMs | **Multipass** (by Canonical) | Two commands start an Ubuntu VM. VMs share an isolated network with each other and the Mac, which is enough for the Slice 1 lab. | Free, open source |
| Go | Homebrew `go` | Standard toolchain | Free, open source |
| Java 21 | Homebrew cask `temurin@21` (Eclipse Temurin) | Installed system-wide, so macOS and IDEs find it without extra setup. Asks for your Mac password once. | Free, open source |
| Containers (PostgreSQL, later Docker images) | **Colima** with the Docker command-line tools | Runs Docker containers without Docker Desktop | Free, open source |

Avoided unless you approve, because they have commercial licence terms:

- **Docker Desktop:** free only for small businesses (under 250 employees *and* under USD 10 million annual revenue), personal use, education and non-commercial open source. Check Docker's current terms before using it at work.
- **OrbStack:** paid for commercial use.
- **Parallels:** paid.
- **Cloud VPS machines** (for internet-facing tests later): paid hosting, and they need an account with a provider.

## 4. Commands (not run yet)

Slice 1 only needs the first line. The rest can wait until the slice that needs them.

```sh
brew install --cask multipass          # Slice 1: Linux VMs
brew install go                        # Slice 2
brew install --cask temurin@21         # Slice 3 (asks for your Mac password)
brew install colima docker docker-compose   # Slice 3, only if containers are needed
```

Slice 1 lab VMs, once Multipass is installed (current Ubuntu LTS, small enough to run both at once on 16 GB):

```sh
multipass launch --name vm-a --cpus 1 --memory 1G --disk 5G
multipass launch --name vm-b --cpus 1 --memory 1G --disk 5G
```

## 5. Questions for the user

1. ~~May these free tools be installed on this Mac with Homebrew, starting with Multipass for Slice 1?~~ Answered one tool at a time: Multipass and Go approved and installed on 2026-12-23. Java 21 approved and installed for Slice 3. Colima was not needed (the tests start their own PostgreSQL); it will be asked about when containers are needed.
2. Is there a Windows x64 PC (or x64 VM host) available for Slice 4 testing, for example the one used to build Smart Shield?
3. Is any paid tool or hosting (Docker Desktop, cloud VPS) already licensed or preferred at Smart Axus?
