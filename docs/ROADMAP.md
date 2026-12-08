# O-Shield roadmap

The MVP deadline is December 15, 2026. This schedule gives each milestone a target date. Check the [progress tracker](PROGRESS.md) for verified results and the [task queue](TASKS.md) for implementation and review work.

| Date | Milestone | Target outcome |
| --- | --- | --- |
| Dec 6 | Core header analysis | Completed the project foundation and offline analysis of six security headers. |
| Dec 7 | Remaining security checks | Analyze HTTPS and redirects, TLS certificates, cookies, and CORS from fixtures. |
| Dec 8 | Scan engine integration | Design and verify approved-target transport safeguards. Integrate analyses, scoring, remediation, and structured reports. |
| Dec 9 | Backend and CLI | Add FastAPI endpoints and CLI commands for scan orchestration, error handling, JSON reports, and rescans. |
| Dec 10–11 | Frontend | Build the dashboard for approved-target selection, findings, scores, remediation, and report export. |
| Dec 12 | Testing and security review | Verify target restrictions, request handling, and failure paths against the [threat model](THREAT_MODEL.md). Assess milestone readiness. |
| Dec 13 | Deployment preparation | Prepare Docker, CI, dependency checks, production configuration, and health checks. Deploy a restricted demo only with user authorization and verified safeguards. |
| Dec 14 | Open-source release preparation | Finalize the README, license, contribution guide, security policy, and architecture materials. Prepare the GitHub release and portfolio materials. |
| Dec 15 | Final submission | Verify the authorized release environment if available, address release blockers, and prepare the portfolio and Mozilla Fellowship submission. |

Live scanning requires verified transport safeguards and explicit target authorization. Keep arbitrary-target scanning disabled in the public demo. If live scanning is blocked at the deadline, demonstrate verified checks with labeled fixtures. Commits, pushes, deployment, and destructive operations require user authorization.
