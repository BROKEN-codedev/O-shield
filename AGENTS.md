# O-Shield development guide

O-Shield is a privacy-first, open-source website configuration auditor for authorized targets. The MVP deadline is December 15, 2026. Prioritize a secure, working release and keep each milestone small enough to verify independently.

## Project workflow

- Read [the progress tracker](docs/PROGRESS.md), inspect the relevant files and Git status, and resume from the last verified milestone. Preserve working components and unrelated changes.
- Follow **Learn → Implement → Test → Review → Document → Commit**. Briefly explain the concept needed for the next change before coding. Explain important design choices and unfamiliar syntax so Ayaan can describe the implementation himself. Bring him into the code where practical and implement directly when it saves time.
- Keep the application runnable. Use clear Python with type hints and keep network access, check logic, and presentation separate. Test analysis with simulated responses. Run `python -m pytest` from the repository root with the project environment active.
- Update `docs/PROGRESS.md` after each meaningful milestone. Record the phase, completed and pending work, any unverified functionality, blockers, architecture and security decisions, test results, and the next step. Suggest a milestone commit message and follow the user's instructions on committing.
- Ask before destructive changes or major architectural changes. GitHub pushes, external deployment, and exposing services require explicit authorization.

## Security constraints

- Verify authorization before live scanning. Restrict the public demo to explicitly approved targets and keep arbitrary-target scanning disabled until it can be secured and tested. Use only `GET`, `HEAD`, and relevant `OPTIONS` requests for initial scans. Credential attacks, exploits, authentication bypass, and intrusive testing are outside project scope.
- Treat target URLs, DNS responses, and redirects as untrusted input. Validate schemes, hostnames, ports, and every resolved IPv4 and IPv6 address. Reject embedded credentials and prohibited destinations, including private, loopback, link-local, multicast, and reserved addresses. Ensure that connections use an approved address and account for DNS rebinding. Validate every redirect before following it and cap the redirect count. Use restricted outbound access where feasible.
- Keep TLS certificate verification on. Enforce connection and read timeouts, overall scan deadlines, and request and concurrency limits. Use an identifying User-Agent, respect rate limits, avoid unnecessary response bodies, and keep credentials, tokens, and raw session cookies out of reports, logs, and source control.
- Classify findings according to their evidence and context. Distinguish confirmed misconfigurations, potential weaknesses, informational observations, passed checks, inapplicable checks, and inconclusive checks. Provide sanitized evidence and practical remediation. Keep scoring reproducible and show when incomplete checks limit the assessment.
