# Smart VPN web console (Smart Axus Cloud)

The administrators' screen for Smart Axus Cloud: sign in, approve or reject the devices that enroll, revoke them, create enrollment codes, allow two devices to connect, read the audit log, and (for owners) manage who may use the console. It is the minimal admin interface of Phase 1 Slice 3 (S3-09). It only calls the Cloud API's console endpoints ([contract](../docs/design/cloud-api-slice-3.md#6-api-contract)) and holds no logic of its own that decides anything.

React 19, React Router 8, TypeScript 7, Tailwind CSS 4, Vite 8, Vitest 5. The same versions as Smart Shield's dashboard; some of its parts were copied and adapted ([what and from where](../docs/smart-shield-reuse.md#10-what-the-slice-3-console-copied)).

**Design.** The layout and look follow the Cloud screen of the user's UI sample, `smart-vpn-ui 2/` (D-SVPN-017). The sample is a guide, not a specification. A column or panel is shown only when the requirement documents call for it and the API has the data, so some of the sample's Cloud panels are not here: the world map, traffic charts and the activity heat map. The Servers page follows the sample's Local Servers page, without its map, for Phase 2 slice 2.1. The colours, radii and shadows are the sample's, kept as CSS variables in [src/index.css](src/index.css), with a light and a dark theme.

Three more packages, pinned to exact versions, are free and bundled into the console's own files:

| Package | Version | Licence | Used for |
|---|---|---|---|
| `lucide-react` | 1.96.0 | ISC | Icons |
| `@fontsource-variable/geist` | 5.3.1 | OFL-1.1 | The Geist font |
| `@fontsource-variable/geist-mono` | 5.3.1 | OFL-1.1 | The Geist Mono font, for key IDs and codes |

None of them calls another site, so the Content Security Policy still allows fonts only from the console's own address.

## Pages

Four roles (D-SVPN-020, [design](../docs/design/cloud-console-roles.md)): an **Owner** does everything, including managing console users; an **Administrator** manages devices, Local Servers, codes and connections; an **Auditor** reads everything, including the audit log, and changes nothing; a **Viewer** reads devices, Local Servers, codes and connections only. In the table, the Owner sees what the Administrator sees, plus the Users actions; the Auditor sees what the Viewer sees, plus the audit log and the user list.

| Page | Administrator | Viewer |
|---|---|---|
| Sign in | Email and password, then the code from an authenticator app. No sign-up: an owner adds console users; an operator makes a tenant's first owner | Same |
| First sign-in | Replace the temporary password, then set up the authenticator app (QR code or key). Nothing else is shown until both are done, because the API allows nothing else | Same |
| Overview | Devices by status; approved devices and how many enrolled in 14 days; the share in contact with Cloud in the last hour; who may connect to whom; a to-do list of devices waiting for approval, with an Approve button; active enrollment codes. Everything comes from the device, connection and code lists | Same, without Approve or Create enrollment code |
| Devices | Tabs and a filter by name, key ID or tunnel address, kept in the address; a table with paging and sorting, including each device's tunnel address (D-SVPN-018), sorted as addresses. Each row has a menu: view details, then approve or reject a pending device, or revoke an approved one. Each decision asks first. Approval shows the device's identity key ID, and its button stays off until the administrator ticks that they compared it with the device. Details open in a side panel: both public keys, the tunnel address, where the device can be reached (its endpoint, or that it only connects out), who decided and when, last contact with Cloud, and which devices it may connect to | Reads only |
| Servers (Local Servers) | The Smart VPN Local Servers that registered with a server code (Phase 2 slice 2.1, [contract](../docs/design/local-server-phase-2.md#41-slice-21-contract)). Tabs and a filter by name or key ID, kept in the address; a table with each server's name and short key ID, status, when it registered, and its last contact with Cloud; a notice when servers wait for approval. Each row has a menu: view details, then approve or reject a waiting server, or revoke an approved one. Each decision asks first and says it cannot be undone; revoking says the server stops getting anything from Cloud at once and that a replacement registers with a new server code. Approval shows the server's identity key ID, and its button stays off until the administrator ticks that they compared it with the one the Local Server shows. Details open in a side panel: the full key ID with a copy button, the server ID, when it registered, who decided or revoked and when, and last contact with Cloud. Only the ID of the server's public key is shown: the Local Server keeps its private key. With no servers yet, the page says how to add one and offers a button that opens a server code | Reads only (Auditor and Viewer alike) |
| Codes (enrollment codes) | Create a code in a side panel, for a device (the default) or a Local Server. The code is shown once, with its time left; the panel says when it was used. It also says where the code is entered: in the Smart VPN Client for a device, on the Local Server's setup screen for a server. The table lists the records and what each is for, never the codes. An unused code can be revoked | Reads the records only |
| Connections | Who may connect to whom, then a table of allowed and removed connections. An allowed pair where neither device has an endpoint is marked as having no way to reach each other (D-SVPN-018). Allow two approved devices to be each other's peer in a side panel; remove a connection | Reads only |
| Users (console users) | The list: each user's role, status, two-step sign-in, and when and by whom they were added. **Owner only:** add a user with a role (no role is preselected); the temporary password is shown once and never stored. Each row's menu changes the role, resets sign-in, or disables or enables the user, and asks first. The own row has no actions | Auditor: the list only. Viewer: not shown (the API refuses it) |
| Audit log | Who did what, newest first, a page at a time. Console users are shown by email and roles in words | Auditor: same. Viewer: not shown (the API refuses it) |
| My account | Role and what it allows, two-step sign-in state, when the session ends, change password | Same |

The header has a search over the devices already loaded (Ctrl+K or ⌘K), a bell that leads to the devices waiting for approval, the account menu, and the theme button. On a narrow screen the menu opens from a menu button.

Hiding a button is for clarity only. The API checks the tenant and the permission of every request; the console's role list ([permissions/can.ts](src/permissions/can.ts)) only mirrors it.

## Run it for development

Two terminals:

```sh
# 1. The Cloud API on this computer, with its own database (see cloud-api/README.md, "Run locally").
cd cloud-api
SMARTVPN_DEV_ADMIN_EMAIL=you@example.test ./mvnw spring-boot:test-run -Dspring-boot.run.main-class=com.smartaxus.vpn.cloud.LocalDevServer

# 2. The console, on http://localhost:5173
cd web-dashboard
npm install     # first time only
npm run dev
```

The first command prints a temporary password once. Sign in with it at http://localhost:5173. The dev server forwards `/api` to `http://127.0.0.1:8085` (set `VITE_API_TARGET` in `.env.development.local` to change it), so the browser sees one address and the cookies work.

## Build and test

```sh
npm run typecheck   # TypeScript, strict
npm test            # unit tests (Vitest, jsdom); no network, the API is faked
npm run build       # typecheck, then the production files in dist/
npx vite preview    # serves dist/ on http://localhost:4173, forwarding /api like the dev server
```

The end-to-end run in real Chrome against the real API is in [lab/README.md](../lab/README.md#phase-1-slice-3-the-admin-web-console).

## Security rules this code keeps

- **No secret is kept by the browser.** The session is an `HttpOnly` cookie the code cannot read. Nothing is written to `sessionStorage`. The only thing ever written to `localStorage` is the theme (`theme`: `light` or `dark`), and only after the user presses the theme button; until then the console follows the system setting. A new enrollment code and the authenticator key live only in the dialog that shows them, and are gone when it closes. A test signs in, sets up two-step sign-in and creates a code, then searches storage, cookies, the address and the browser console for every one of those values ([NoSecretsStored.test.tsx](src/NoSecretsStored.test.tsx)).
- **CSRF:** every changing request carries the `X-XSRF-TOKEN` header from the `XSRF-TOKEN` cookie; a refused token is fetched again once.
- **Nothing from the API becomes markup.** All text goes through React, which escapes it. The QR code is drawn as an SVG path, not HTML.
- **Content Security Policy** in the built page: scripts, styles, fonts and requests only from the console's own address; no inline scripts, no frames, no other site.
- **IDs are encoded** into request paths, so an ID can never change which endpoint is called.
- **Every decision asks first.** Approve, reject, revoke and remove open a confirmation; none of them is sent by one click. Approval also needs a tick confirming the key ID was compared with the one the device shows.
- **No claim beyond what Cloud knows.** "Allowed" connections and "last contact with Cloud" say plainly that they do not show whether a tunnel is up (T-22).

## Before any real deployment

1. **Serve the console and the API from one HTTPS address**, with the console's files at `/` and the API at `/api` behind the same reverse proxy. The cookies are `SameSite=Strict` and `Secure`; on another address or over plain HTTP sign-in will not work.
2. **Send `Content-Security-Policy: frame-ancestors 'none'`** (or `X-Frame-Options: DENY`) from that proxy for the console's pages, so no other site can show the console inside a frame. A `<meta>` tag cannot set this.
3. **Send `Cache-Control: no-store`** for `index.html`, so a browser always loads the current version; the files under `/assets/` have content hashes in their names and may be cached.

None of these is automated yet; they come with the deployment setup.

## Layout

| Folder | What it holds |
|---|---|
| `src/api` | The API client (`client.ts`) and the API's response types (`types.ts`) |
| `src/auth` | Who is signed in, sign-in and sign-out |
| `src/pages` | One file per page, each with its tests |
| `src/components` | The UI kit (`ui.tsx`: buttons, badges, panels, dialogs, row menus), the frame and menu (`Frame.tsx`), the table (`DataTable.tsx`), the overview's parts, search, the connection graph, device and Local Server decisions, QR code, form fields |
| `src/permissions` | What each role is shown |
| `src/lib` | Loading data (the device list is shared by the frame and the pages and refreshed every 15 seconds), filters kept in the address, formatting dates and IDs |
| `src/test` | Test set-up and the fake Cloud API |
