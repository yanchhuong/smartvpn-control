# Smart VPN — Claude Code Project Instructions

Use the `smart-vpn-builder` skill for all work in this repository. It lives here, in `.claude/skills/smart-vpn-builder/`, and holds the standing architecture, security and workflow rules. This file adds what is specific to this repository.

## Sources of truth

- `docs/` holds the only copy of the architecture, decisions and roadmap. The skill points to it instead of keeping its own copies, so never add design copies to the skill.
- `docs/decisions.md` is the decision register. Record new decisions here. If a decision changes one of the skill's standing rules, tell the user so the skill can be updated in the same change.
- `docs/architecture.md`, `docs/threat-model.md` and `docs/roadmap.md` describe the current design and plan. Read the relevant ones before changing components, flows, security controls or plans.
- The repository documents describe this project's current state; the skill describes standing rules. If they disagree, stop and ask the user which is right.
- A decision with status **Proposed** is not approved. Do not build on it as if it were settled.

## Current phase

Phase 1, with a few Phase 0 items still open (see `docs/roadmap.md`). Before starting a task:

1. Read `docs/roadmap.md` and find the next unfinished item.
2. Check `docs/decisions.md` for related approved, proposed and open decisions.
3. Inspect existing code and tests before proposing changes.

Do not mark a roadmap item done until its acceptance criteria have been verified and the evidence is recorded.

## Git

- Check `git status` before modifying files. Never overwrite uncommitted user changes.
- Do not commit, push or deploy without the user's approval.
- Use feature branches for significant work.

## Smart Shield

`~/Projects/Smart-Shield-Security` is a separate product and repository. Use it as a reference only. Copy code from it only after checking `docs/smart-shield-reuse.md`, and never import it as a dependency or call its services.

## Reporting

Use the response format in the skill (section 13). Report only tests that were actually run, with their observed results.
