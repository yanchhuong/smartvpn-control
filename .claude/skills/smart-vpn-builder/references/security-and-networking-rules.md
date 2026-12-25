# Security and Networking Rules

## Trust boundaries and packaging
- Cloud, Local Server management plane, Client endpoint, Connector gateway role and Relay infrastructure role are distinct trust boundaries, even when packaged together.
- A unified installer or shared Go codebase does not mean every module shares unrestricted privileges.
- Keep the customer installation experience simple: one Local Server package and one unified Windows Client installer. Do not require ordinary customers to install separate Client, Connector and Relay applications.
- Connector and Relay are optional Go Engine capabilities activated only for authorized roles. Connector is off by default on Client and Local Server hosts. Relay is off by default everywhere except authorized relay infrastructure.
- Separate internal OS services/processes only when required for privilege isolation, reliability or platform constraints; manage them through the same product installer and lifecycle.
- A successful login does not automatically authorize all network routes.
- A valid VPN tunnel does not grant OS administration rights.
- Tenant membership does not imply partner-tenant access.

## Identity and enrollment
- Use tenant-bound, one-time, short-lived enrollment codes.
- Require approval according to tenant policy.
- Generate private keys on the device/server.
- Register public keys only.
- Store private keys using OS-supported protected storage.
- Provide rotation, revocation and secure re-enrollment.
- Do not use a MAC address, IP address or hardware serial as a security identity.
- Do not log enrollment secrets or bearer tokens.

## WireGuard
- Use WireGuard as the VPN data plane.
- Do not invent cryptography.
- Keep AllowedIPs narrow and policy-derived.
- Treat AllowedIPs as routing and peer authorization inputs; validate both.
- Do not advertise `0.0.0.0/0` or `::/0` by default.
- Full-tunnel behavior must be an explicit, reviewed user/admin choice.
- Verify tunnel state and route installation before showing Connected.
- Handle key rotation and peer removal safely.

## Connector and routing
- Connector is a privileged gateway role in the Go Engine, not a separate required customer application.
- Require explicit administrator enablement and authorization before Connector starts forwarding traffic.
- Do not assume Local Server installation automatically enables LAN routing.
- Separate Local Server management permissions from Connector route/forwarding privileges.
- Before enabling a route: validate tenant and policy ownership; detect overlapping CIDRs; validate destination and prefix length; confirm Connector authorization; confirm forwarding/firewall requirements; establish return route or explicit SNAT; validate DNS behavior; record who approved the route.
- Limit route scope and destination access by least privilege.
- Never silently rewrite customer routes or disable a firewall.

## Relay
- Relay is optional infrastructure, normally hosted by Smart Axus Cloud or a dedicated authorized node.
- Do not install or activate Relay on every Client or Local Server by default.
- Relay only authenticated sessions.
- Forward encrypted WireGuard packets; do not decrypt customer traffic.
- Enforce resource limits and abuse controls.
- Avoid treating relay reachability as proof that the VPN tunnel is healthy.
- Prefer direct connectivity when possible; use Relay only as authorized fallback.

## Tenant isolation
- Scope every tenant-owned query and mutation.
- Enforce authorization server-side.
- Test IDOR and cross-tenant object access.
- Partner relationships must be explicit and revocable.
- Both sides must approve their own access policy.
- Audit all cross-tenant requests, approvals, changes and revocations.

## Local/cloud sync
- Use event IDs and idempotent handlers.
- Version configuration.
- Use retry/backoff.
- Define authoritative owner for each field.
- Revocations must not be undone by stale sync.
- Validate signatures/authorization before applying remote configuration.
- Buffer local audit events safely during outages.
- Do not use blind database replication.

## Command channel
- Authenticate sender and target.
- Authorize command by tenant, role, device and action.
- Use unique command IDs, expiry and replay protection.
- Protect command integrity cryptographically.
- Audit request, approval, delivery, execution and result.
- Require additional confirmation for destructive or high-impact actions.

## Privacy
- Collect only information required for networking, security and support.
- Do not add browsing-history collection or employee surveillance by default.
- Explain device inventory and telemetry fields.
- Avoid uploading full local process/file inventories unless separately justified and approved.
- Never upload secrets or private keys.

## Reliability
- Handle service restarts and partial failures.
- Avoid false Connected states.
- Distinguish Cloud unavailable, Local Server unavailable, peer unreachable, relay active and tunnel down.
- Define bounded offline behavior.
- Keep diagnostics useful without leaking secrets.
- Test the install, upgrade, repair and uninstall lifecycle for each supported deployment package.
