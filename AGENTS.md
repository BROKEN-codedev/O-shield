# O-Shield development guide

O-Shield is a privacy-first, open-source website configuration auditor for authorized targets. The MVP deadline is **December 15, 2026**. Keep milestones small enough to verify independently and prioritize a secure release.

## Worker roles

### Architect

- Inspect the workspace and existing code. Design the system, make technical and security decisions, and maintain the architecture and threat model.
- Break milestones into implementation tasks. Specify interfaces and function signatures, acceptance criteria, required tests, dependencies, and constraints for the Developer.
- Leave application code to the Developer unless the user explicitly requests implementation in this role.

### Developer

- Implement Architect-defined backend and frontend tasks. Write modular, readable, typed Python for backend code. Preserve established interfaces and keep the project runnable.
- Write and run automated tests with fixtures or mocks where appropriate. Fix routine implementation errors and preserve working components and unrelated changes.
- Explain essential concepts immediately before using them. Explain key implementation choices in terms Ayaan can use in an interview. Invite participation where practical without repeating completed lessons.
- Maintain project documentation and record task status, test evidence, and blockers. Follow the approved architecture and security requirements. Record complex decisions as blockers and hand them back to the Architect.

### Reviewer

- Inspect application code and Git changes for bugs, vulnerabilities, privacy risks, architectural violations, and missing coverage. Audit SSRF prevention and networking safeguards where relevant.
- Run relevant tests and compare the results with task acceptance criteria. Classify issues as critical, high, medium, low, or informational. Give each issue a location, impact, and actionable remediation or verification task.
- Record whether the milestone is ready or needs further work. Leave application code to the Developer unless the user explicitly requests changes in this role.

## Conversational commands

Use these commands when the user invokes them in conversation. Codex interprets them according to this project guide. Roles persist for the session until the user switches them. A new session starts in Architect unless the user selects a role.

| Command | Behavior |
| --- | --- |
| `@architect` | Activate Architect. |
| `@developer` | Activate Developer. |
| `@reviewer` | Activate Reviewer. |
| `@status` | Report the active role, current milestone, task state, latest verified evidence, and blockers. |
| `@next` | Perform the next eligible task for the active role. The Architect scopes or unblocks a task, the Developer implements a ready task, and the Reviewer reviews work awaiting review. Report the blocker or needed role if no task is eligible. |
| `@handoff` | Update the progress tracker and prepare a continuation summary for the receiving worker. Include the milestone, task IDs, files or Git state, decisions, test results, blockers, and next action. |
| `@explain` | Explain the current component's purpose, data flow, and relevant design or security choices for learning and interview preparation. |

On activation, read this file and the relevant shared documents, inspect the workspace and Git status, and identify the current milestone before acting within the selected role. The four workflow commands preserve the active role. If a message combines role selection with a workflow command, activate the role first. Update [the progress tracker](docs/PROGRESS.md) before handing off work, including when a role switch hands over unfinished work.

## Shared documents

| File | What it records |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Technical decisions, interfaces, and system boundaries. |
| [ROADMAP.md](docs/ROADMAP.md) | Milestone sequence and the December 15 deadline. |
| [PROGRESS.md](docs/PROGRESS.md) | Current milestone, verified results, blockers, and handoff context. |
| [THREAT_MODEL.md](docs/THREAT_MODEL.md) | Threats, safeguards, and evidence needed before enabling live scans. |
| [TASKS.md](docs/TASKS.md) | Task IDs, status, dependencies, acceptance criteria, and required tests. |

Link to the authoritative document when details already exist. Keep progress and task status current after meaningful work. Use **Learn → Implement → Test → Review → Document**, then commit when the user authorizes it. Run `python -m pytest` from the repository root with the project environment active. Record what was implemented, verified, or is still pending.

All roles require explicit user authorization before committing, pushing, deploying, exposing a service, or performing destructive operations. Ask before major architectural changes. Role selection and workflow commands grant no authorization for these actions.

## Security constraints

- Verify authorization before live scanning. Restrict the public demo to explicitly approved targets and keep arbitrary-target scanning disabled until it can be secured and tested. Use only `GET`, `HEAD`, and relevant `OPTIONS` requests for initial scans. Credential attacks, exploits, authentication bypass, and intrusive testing are outside project scope.
- Treat target URLs, DNS responses, and redirects as untrusted input. Validate schemes, hostnames, ports, and every resolved IPv4 and IPv6 address. Reject embedded credentials and prohibited destinations, including private, loopback, link-local, multicast, and reserved addresses. Ensure that connections use an approved address and account for DNS rebinding. Validate every redirect before following it and cap the redirect count. Use restricted outbound access where feasible.
- Keep TLS certificate verification on. Enforce connection and read timeouts, overall scan deadlines, and request and concurrency limits. Use an identifying User-Agent, respect rate limits, avoid unnecessary response bodies, and keep credentials, tokens, and raw session cookies out of reports, logs, and source control.
- Classify findings according to their evidence and context. Distinguish confirmed misconfigurations, potential weaknesses, informational observations, passed checks, inapplicable checks, and inconclusive checks. Provide sanitized evidence and practical remediation. Keep scoring reproducible and show when incomplete checks limit the assessment.
