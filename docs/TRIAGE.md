# rootpass: issues, priorities and the roadmap

The roadmap is the [GitHub issues](https://github.com/rootcard/rootpass/issues) and their milestones; there is no
roadmap file. Decisions stay in [DECISIONS.md](DECISIONS.md) and the spec; which client has which feature is in
[FEATURES.md](FEATURES.md), whose missing rows link their issues.

**Vulnerabilities are never public issues.** Report them privately as [SECURITY.md](../SECURITY.md) says.

## Labels

Every triaged issue has one type, one priority, at least one area and a milestone.

| Group | Labels |
|---|---|
| Type | `bug`, `enhancement`, `task`, `documentation`, `question` |
| Priority | `P0-critical`, `P1-high`, `P2-normal`, `P3-low` |
| Area | `area:spec`, `area:core`, `area:extension`, `area:android`, `area:server`, `area:ci`, `area:release` |
| Flags | `security` (hardening or a public, non-exploitable weakness), `decision` (needs a design decision first), `owner` (needs the owner's hands: accounts, devices, stores, keys) |
| Status | `triage` (new), `needs-info`, `blocked`, plus `duplicate`, `invalid`, `wontfix` when closing |

## Milestones

| Milestone | Holds |
|---|---|
| `v1` | Everything the external review covers: the daily features at Proton Pass level, kit flows, hardening; sharing between identities (owner, 2026-12-22) |
| `External review` | The review itself (phase 7) and what must happen before the first real use |
| `v1.1` | The native desktop client (#52) |
| `v2` | Secure links, attachments, passkeys, CLI and SSH agent |

## Priority

Security comes first, then the order of the roadmap, then how many people a change helps and how much it costs.

| Priority | When |
|---|---|
| `P0-critical` | A vulnerability, data loss, a corrupted store or a broken unlock in a published build. Fixed before anything else, with a regression vector (AGENTS.md rule 6) |
| `P1-high` | Blocks the external review, a security weakness or a missing security rule, or a bug in a daily flow (unlock, fill, sync) without a workaround |
| `P2-normal` | In v1 scope, or a bug with a workaround |
| `P3-low` | v2 or later, or a nice to have |

Rules that keep the order honest:

1. A feature request never moves ahead of the external review gate: a request for a v2 feature goes to `v2` and
   `P3-low` unless the owner decides otherwise, however many people ask for it.
2. A bug report in a security rule's area is checked against the spec first: if the code breaks a rule it is at least
   `P1-high`; if the rule itself is wrong, the issue also gets `area:spec`.
3. A `decision` issue is settled before its work starts; the owner has asked agents to decide themselves with security
   first and to write the reason in the issue, the spec (SPEC §17) and DECISIONS.md.
4. Inside one priority, work in milestone order (`v1`, `External review`, `v1.1`, `v2`), then the oldest first.

## The work queue

The next item to work on is the open issue without `blocked`, `owner`, `needs-info` or an unsettled `decision`, with
the highest priority, in the earliest milestone, oldest first.

## Review of issues and pull requests

A scheduled review (every weekday morning) does this:

1. Triage every issue labelled `triage` or without a priority: type, priority, area, milestone; ask for details with
   `needs-info`; close duplicates. Comments end with the Claude Code footer.
2. Look again at `needs-info` issues older than 14 days (close if there is no answer) and at `blocked` ones.
3. Check every open pull request: CI state, review comments, whether it links an issue. Pull requests by agents are
   merged when CI is green (the owner's rule during the startup phase); pull requests from others are reviewed, never
   merged without the owner.
4. Report the top of the work queue and anything that needs the owner.

## When work is done

The commit or pull request that finishes an issue closes it (`Closes #n`) and names the rule ids. A review finding that
is not fixed at once becomes an issue with `security` and goes into THREAT_MODEL.md.
