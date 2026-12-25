# Working with Claude Opus on Smart VPN

## Start-of-session prompt

Read the Smart VPN Builder skill and all relevant reference files. Inspect the repository and its CLAUDE.md/README before making changes. Preserve the approved Local-First architecture, simple packaging model and roadmap: Cloud platform + Local Server package + unified Windows Client installer; Connector and Relay are optional Go Engine capabilities, not separate ordinary customer installers. First report the current implementation state and identify the next unfinished roadmap slice. Do not create or modify files until you have shown me the plan for this task.

## Implementation prompt

Implement the next approved Smart VPN roadmap slice. First inspect existing code and tests. Do not duplicate existing functionality or alter unrelated work. State acceptance criteria, affected components, API/data contracts, security checks and a small implementation plan. Then implement the slice, run relevant tests/builds, inspect the diff, update documentation and decision log if needed. Report only tests actually run and their observed results.

## Architecture review prompt

Review the current Smart VPN repository against the Smart VPN Builder architecture and security references. Check that customer-facing packaging remains simple and that Connector/Relay are role-activated capabilities rather than unnecessary separate customer applications. Do not change files. Identify:
- implemented correctly;
- partially implemented;
- missing;
- unsafe or architecturally inconsistent;
- duplicated or unnecessary;
- next recommended vertical slice.

Prioritize critical security and data-plane correctness issues over UI polish.

## Debugging prompt

Reproduce the issue before changing code. Trace the full path across UI, API, database, Go service, WireGuard, OS routing and firewall as relevant. Identify the root cause with evidence. Make the smallest safe fix and add a regression test. Do not mask errors or report success based only on an API response if the actual tunnel/route is not working.

## Release readiness prompt

Perform a release review for the current Smart VPN slice. Verify clean build, tests, unified installer/service lifecycle, Local Server package lifecycle, Connector role activation/deactivation, optional Relay deployment, enrollment/revocation, tenant isolation, key handling, route restrictions, offline behavior, logs, upgrade and rollback. Separate verified results from untested assumptions. Do not claim production or banking readiness without independent security assessment.
