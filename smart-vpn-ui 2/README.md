# Smart VPN UI prototype

React 19, TypeScript, Vite, Tailwind CSS 4 and React Router. One shared design, three separate interfaces. Everything runs on sample data in memory.

## Run

Needs Node 22 or newer.

```bash
npm install
npm run dev
```

| Address | Interface |
|---|---|
| `/` | All three, sharing one set of sample data |
| `/cloud.html` | Smart Axus Cloud admin console |
| `/server.html` | Smart VPN Local Server dashboard |
| `/client.html` | Smart VPN Client |

`npm run build` writes `dist/`. `npm run build:preview` writes one self-contained file.

## Follow one device through all three

1. Cloud admin: create an enrollment code and copy it.
2. Client: enter the code. The device waits for approval.
3. Cloud admin: compare the identity key ID and approve.
4. Cloud admin, Connections: allow the device and `hq-file-server`.
5. Client: it is connected. Revoke it in Cloud admin and look again.

The dark pill at the bottom switches interfaces. Its Options hold prototype controls, such as an Internet outage or a missing route.

## Structure

| Path | Purpose |
|---|---|
| `src/shared/` | Design tokens and shared parts |
| `src/cloud/`, `src/server/`, `src/client/` | One folder per interface |
| `src/sample/` | Sample data and prototype controls. Replace `world.tsx` with real API calls |

## Based on

- Cloud: the console API in `docs/design/cloud-api-slice-3.md`, section 6. That document lists no fields for connections and audit events and no values for code status, so those shapes are assumptions.
- Client states: `docs/design/go-engine-slice-2.md`, section 6.
- Local Server: `docs/architecture.md`, sections 4, 11, 12 and 13. No API exists yet, so its screens are a proposal.

## Needs data the documents do not define yet

- Local Server list, city and last contact in Cloud, and approving a server there (planned for Phase 2).
- "Contact with Cloud" over time, and refused requests counted by reason and day.
- Gateway traffic over time and server load in the Local Server. The Go Engine reports byte counts, not history.
- Traffic over time in the Client.

## Shown one way here, still open in the design

- Who approves client enrollment. Here: the Cloud administrator, as in Slice 3.
- Who authorizes a Local Server as LAN gateway, and where. Here: a prototype control.
- The tunnel address plan. Here: `10.201.0.0/24` from the lab, used only for the overlap check.
- Whether company addresses stay blocked after Disconnect. The client makes no promise about this.
- How Windows shows the client: a desktop shell around this UI, or native.
- Local Server sign-in, access rules and offline limits.
