# Smart VPN Architecture Baseline

Status: Phase 0 baseline, updated 2026-12-23 for the packaging model (D-SVPN-011, D-SVPN-012). This describes the approved design. Little of it is implemented yet. Items marked **Open** are undecided; see [decisions.md](decisions.md). This is the only copy: the `smart-vpn-builder` skill points here.

## 1. Packaging and service model

Smart VPN is **one product with role-based capabilities**, not a collection of separate customer applications. Keep the customer installation experience simple while preserving clear internal security boundaries.

### Customer-facing deployment units

| Deployment unit | Runs where | Purpose | Required? |
|---|---|---|---|
| **Smart Axus Cloud platform** | Smart Axus-managed cloud infrastructure | Global tenant identity, enrollment authority, licensing, coordination, updates and optional Relay hosting | Required for cloud registration and coordination |
| **Smart VPN Local Server package** | Customer-controlled server or always-on PC/VM | Local dashboard, API and database; company network and device management | Recommended for company-managed networks; optional for simple peer use cases if explicitly supported |
| **Smart VPN Client installer** | Each employee Windows PC | Device identity, WireGuard connection and policy-controlled network access | Required on each endpoint that connects |

**Optional infrastructure capability:** Smart VPN Relay runs in Smart Axus Cloud or on a dedicated authorized relay node. Customers do not install it on every PC, and it is not enabled by default on a Local Server.

The word *service* can mean a deployable product unit, an operating-system service/process, or a logical capability. Keep them apart:

- There are three primary customer-facing deployment units: Cloud, Local Server package and Client installer.
- Relay is an optional infrastructure deployment/capability.
- A package may contain several internal processes (for example Local Server API and PostgreSQL). That does not mean the customer needs several unrelated products or installers (D-SVPN-012).
- Security-sensitive or privileged modules may run in isolated processes/services internally when necessary. Hide that operational complexity from ordinary users.

## 2. Smart VPN Go Engine and its roles

Client, Connector and Relay share one Go codebase: the Smart VPN Go Engine. Which roles are active depends on authorized role assignment and configuration, not on which application was installed.

**From the start of Phase 3 (D-SVPN-021):** the Client and the gateway become two programs over one shared Go core. The Client program stays in `vpn client/`, and the gateway program, which holds the Connector, goes in `vpn server/gateway/`. The Client installer never contains the gateway program. Until then the engine is one program, as this section describes.

| Role | Active where | What it does | Default |
|---|---|---|---|
| **Client** | Every Client installation | Endpoint VPN connectivity: identity, enrollment, WireGuard tunnel, authorized routes and DNS, policy, reconnect, status and diagnostics | On in a normal Client installation |
| **Connector** | Only a host explicitly assigned and approved as a LAN gateway: a Local Server host or another managed host. Linux first; Windows Server after OS-specific routing validation (roadmap Phase 3). | WireGuard gateway peer, approved subnet routing, route advertisement and withdrawal, IP forwarding and firewall integration, LAN reachability and route health checks | **Off** on employee PCs and on a newly installed Local Server, until an administrator configures and authorizes a route |
| **Relay** | Smart Axus Cloud, or a dedicated authorized relay node | Forwarding encrypted WireGuard packets when a direct path fails | **Off** everywhere except authorized relay infrastructure |

Rules that hold whatever the packaging:

- Roles keep distinct permissions and trust boundaries. One installer does not mean one unrestricted process.
- Isolate privileged functions in separate internal processes/services when security or reliability requires it, managed through the same installer and product lifecycle.
- Never ask ordinary employees to install separate Client, Connector and Relay applications.
- Local Server management permissions stay separate from Connector routing and forwarding privileges, even on the same host.

**Open:** whether the Local Server host runs the Connector module in the same process or in an isolated privileged process/service. From Phase 3 this is answered by D-SVPN-021: the Connector is in the gateway program, which runs as its own process with its own privileges, apart from the Local Server API.

## 3. Smart Axus Cloud platform

Central multi-tenant control plane operated by Smart Axus (Java + Spring Boot, PostgreSQL, React):

- Tenant and global user identity.
- Local Server and Client enrollment authority, approval and revocation.
- License and subscription management.
- Registration of public keys/certificates and device/server identities.
- Global status and connection coordination.
- Approved partner relationship coordination.
- Software/update metadata and authorized distribution.
- Cloud audit and synchronization endpoints.
- Optional Relay hosting and coordination.

Cloud is **not the default VPN data path**. Prefer direct encrypted WireGuard paths; use Relay only when direct connectivity cannot be established and policy permits it. Cloud cannot reach a customer LAN without a Connector or another authorized path. Internally the platform may consist of several backend services; keep that separate from customer packaging.

## 4. Smart VPN Local Server package

A customer-deployed management package for the organization's own environment. It may run on an always-on Windows PC, Windows Server, Linux server or VM, subject to the supported OS matrix (**Open**). It contains or deploys:

- Local web dashboard (React).
- Local management API (Java + Spring Boot).
- Local database (PostgreSQL).
- Local device, network, user and policy management within its authority.
- Local commands/configuration and audit buffering.
- Cloud synchronization.
- The Go Engine, when the machine also has a networking role.

It is one customer-facing deployment, even if its API, database and Go Engine run as separate containers or OS processes. Prefer a supported deployment bundle (for example Docker Compose on supported server OSes) and a simple health/status view. Its management interface listens on the LAN or loopback by default, never the public Internet.

Installing the Local Server does not make it a router. The Connector role stays off until an administrator configures and authorizes a network route.

## 5. Smart VPN Client installer

One unified Windows installer for supported Windows 10/11 endpoints. It installs the Go Engine and the required WireGuard components using a supported, secure packaging approach (**Open**: installer and WireGuard packaging). In a normal installation only the Client role is active. Remote administration of the PC is not part of it; any management channel needs its own, separate authorization.

## 6. Relay capability

Optional fallback infrastructure, normally operated by Smart Axus Cloud or on a dedicated managed node. A customer may operate a private relay later if there is a justified requirement.

- Accepts authenticated, authorized sessions only.
- Forwards encrypted WireGuard packets without decrypting, inspecting or modifying customer payload.
- Applies rate, quota, capacity, abuse and connection controls.
- Reports relay health separately from actual VPN tunnel health.
- Is never activated automatically on a Client or Local Server.

## 7. Planes and logical responsibilities

Keep these distinct even when packaged together:

- **Control plane:** identity, enrollment, authorization, peer discovery, public key exchange, route policy, configuration distribution, licensing and audit. Runs over TLS between the Go Engine, Local Server and Cloud.
- **Local management plane:** Local Server dashboard, API, database and local operational management.
- **Data plane:** encrypted WireGuard packets between authorized Clients and Connectors. Direct when possible; Relay only as fallback (D-SVPN-007).
- **Connector capability:** routes approved traffic between VPN peers and a customer LAN.
- **Relay capability:** fallback forwarding of encrypted packets.

## 8. Diagram

Solid lines are control-plane connections. The thick line is WireGuard data-plane traffic. Dotted lines are the relay fallback.

```mermaid
flowchart LR
  subgraph SA["Smart Axus Cloud platform"]
    Cloud["Cloud services"]
    Relay["Go Engine: Relay role (fallback only)"]
  end
  subgraph TA["Tenant A environment"]
    Admin["Tenant administrator (browser)"]
    LS["Local Server package"]
    Conn["Go Engine: Connector role (authorized gateway host)"]
    LAN[("Office LAN")]
  end
  subgraph RE["Remote employee PC"]
    Client["Client installer: Go Engine, Client role"]
  end
  Admin -->|"HTTPS, LAN only by default"| LS
  LS -->|"TLS sync, signed configuration"| Cloud
  Client -->|"TLS enrollment, coordination"| Cloud
  Client -->|"TLS local policy"| LS
  Conn -->|"TLS configuration"| LS
  Client ==>|"WireGuard"| Conn
  Client -.->|"WireGuard via relay"| Relay
  Relay -.-> Conn
  Conn --- LAN
```

The Connector may run on the Local Server host or on another managed host; its role and privileges stay separate either way. Trust boundaries and the threats at each are listed in [threat-model.md](threat-model.md).

## 9. Connectivity models

| Model | What it means | First arrives |
|---|---|---|
| PC-to-PC | Two enrolled devices have an authorized WireGuard peer relationship. Cloud coordinates identity and configuration; traffic goes direct when possible, with Relay fallback only when permitted. | Phase 1 (lab peers), then real devices |
| Remote access | An employee's Client connects to a company Connector and receives only approved routes and resources. | Phase 1 (Client-to-peer); Phase 3 (LAN resources through a Connector) |
| Site-to-site | Each LAN has an always-on host running the Go Engine with the Connector role enabled, for example HQ `192.168.10.0/24` and Branch `192.168.20.0/24`. Forwarding, firewall, return route or SNAT, MTU, DNS and non-overlapping CIDRs must all be confirmed. A Local Server host may also be the Connector, but the roles stay logically distinct. | Phase 3 |
| Tenant-to-tenant | One tenant requests access to selected resources in another. The receiving tenant must approve, both sides apply explicit policies, and a tenant can never grant itself access inside another tenant. | Phase 4 |

## 10. Identity model

| ID | Identifies |
|---|---|
| `TENANT_ID` | An organization |
| `SERVER_ID` | A logical registered Local Server instance |
| `DEVICE_ID` | An enrolled endpoint |
| `CONNECTOR_ID` | An authorized network gateway; may be associated with a `SERVER_ID` or another managed host |
| `RELAY_ID` | An optional relay infrastructure node |
| `CONNECTION_ID` | An approved VPN relationship |

These are stable logical identifiers. Hardware serials, MAC addresses and IP addresses may be recorded as optional inventory attributes, never as a security identity or trust anchor.

**Decided (D-SVPN-016):** each device has two key pairs, both generated and kept on the device: an Ed25519 identity key that signs its enrollment and its later requests, and its WireGuard key. Cloud registers both public keys; how it checks them is in [design/cloud-api-slice-3.md §5](design/cloud-api-slice-3.md#5-device-identity-and-requests-d-svpn-016). **Still open:** how each private key is stored on Windows (Slice 4), and key rotation.

## 11. Enrollment

### Local Server

1. Tenant admin generates a one-time, short-lived code in Cloud.
2. Local Server generates its identity and key pair locally.
3. Server submits the code and its public identity to Cloud.
4. Cloud validates tenant, expiry and single-use status.
5. Server appears as pending.
6. Tenant admin approves.
7. Cloud issues signed registration credentials.
8. Server syncs initial tenant configuration.

### Client

1. User or admin obtains an invitation or short-lived enrollment code.
2. Client generates its identity and key material locally.
3. Client submits an enrollment request.
4. An administrator approves according to tenant policy.
5. Client receives signed credentials and allowed configuration.
6. Client establishes only approved tunnels and routes.

**Decided for the MVP (D-SVPN-022):** Cloud tenant administrators approve devices and Local Servers in the Cloud console, and tenants without a Local Server are managed from Cloud. A Local Server registers with its own key and a one-time server code (D-SVPN-024). Approval by Local Server administrators, or a per-tenant choice, may come after the MVP.

## 12. Data ownership

| Owned by Smart Axus Cloud | Owned by Local Server |
|---|---|
| Global tenant identity | Tenant's local dashboard |
| License authority | Local operational state |
| Server/client enrollment authority | Local policy administration within its authority |
| Global partner relationship coordination | Local device visibility |
| Update metadata | Local commands |
| Cloud connection coordination | Local audit buffer |
| | Local Connector configuration |

Synchronization uses explicit domain events and configuration objects, never blind database replication. Every synchronized object needs: a stable event ID, a version and timestamp, idempotent processing, retry with backoff, an explicit conflict rule, revocation precedence (a stale update can never undo a revocation), signed or authorized configuration, and an audit record.

**Decided for the MVP (D-SVPN-025):** Cloud owns devices and connections and sends them as a signed, paged snapshot whose version rises only when they change. The Local Server owns its audit records and sends them as events with stable IDs. Phase 3 objects are designed in its plan.

## 13. Behavior during an Internet outage

Should keep working locally, where the LAN and existing tunnel state permit:

- local dashboard and cached device inventory;
- local policy administration within bounded cached authority;
- local device communication and already-authorized tunnels;
- local audit buffering.

May be unavailable:

- new Cloud identity creation and fresh Cloud enrollment;
- cloud software update fetch;
- cloud-mediated coordination of new remote connections;
- Internet-based remote access if the company's Internet is down.

Offline authorization is bounded, with explicit revocation and sync rules. Not every remote connection survives an outage. **Decided for the MVP (D-SVPN-026):** 72 hours, for device configurations and for the Local Server's snapshot.

## 14. Repository layout (proposed)

`.claude/`, `docs/`, `lab/`, `vpn client/`, `vpn server/` (empty until Phase 2), `cloud-api/` and `web-dashboard/` exist today. The user renamed `go/` to `vpn client/` and chose `vpn server/` for the Local Server on 2026-12-25. The rest is a proposal, to be confirmed when the first code for each part is written. Folder names mirror Smart Shield where the role is the same.

```
smart-vpn/
  .claude/skills/smart-vpn-builder/   Claude skill: standing rules (exists)
  docs/                               design documents (exists)
  lab/                                test labs and recorded results (exists: Slices 1 to 3, and Slice 4 so far)
  vpn client/                         Smart VPN Go Engine: one codebase, Client/Connector/Relay role modules (exists: Slices 2 and 4).
                                      internal/core/ is shared by every role; internal/client/ is the Client role (see vpn client/README.md)
                                      cmd/smartvpn-root/ is the offline root-key tool (D-SVPN-019); it is never on a device or server
  cloud-api/                          Smart Axus Cloud platform (Spring Boot)
  vpn server/                         Smart VPN Local Server package (Phase 2); from Phase 3 also the gateway program in
                                      vpn server/gateway/, built on the shared Go core (D-SVPN-021)
  web-dashboard/                      React dashboards (exists: the Smart Axus Cloud admin console, Slice 3)
  deployment/                         Local Server bundle, Cloud deployment, Windows installer
```

Still to decide: whether the Go Engine is one OS process or splits privileged functions into a separate internal service on Windows (D-SVPN-012). Decided: the Local Server dashboard is its own project in `vpn server/dashboard/`, apart from the Cloud console (D-SVPN-029).
