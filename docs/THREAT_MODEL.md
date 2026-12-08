# O-Shield threat model

## Current boundary

The API accepts only IDs from the built-in fixture catalog. The CLI also accepts bounded JSON observations from local files. The analyzer selects the metadata needed for its checks and returns structured findings with fixed evidence text. Reports exclude raw headers, request fields, and source file paths. The dashboard serves local assets. The scanner operates offline and the API has no route that connects to audit targets. See [Architecture](ARCHITECTURE.md) for component boundaries and [Progress](PROGRESS.md) for verification.

The fixture API requires `application/json` on its scan and comparison routes and limits actual body reads to 4 KiB and five seconds. A shared rolling budget applies to 30 POST attempts per minute per worker. Other media types are rejected before consuming that budget. The default CLI and container entry points also limit server concurrency.

## Planned live scanning boundaries

| Boundary | Threat | Required control |
| --- | --- | --- |
| Scan request to target selection | Unauthorized or out-of-scope scanning | Verify authorization before any live request. Restrict the public demo to explicitly approved targets. Allow only `GET`, `HEAD`, and relevant `OPTIONS`. |
| Target selection to connection | Server-side request forgery (SSRF) through untrusted URLs, DNS, or redirects | Validate the scheme, host, and port. Reject embedded credentials. Validate every resolved IPv4 and IPv6 address against prohibited ranges, including internal addresses and cloud metadata endpoints. Connect only to a validated address and preserve hostname verification for HTTPS. Reapply authorization and destination checks on every redirect before connecting. Cap redirects and restrict outbound network access where feasible. |
| Connection to response | Unverified peers, excess traffic, or resource exhaustion | Keep certificate verification enabled. Apply connection and read timeouts, an overall deadline, and request and concurrency limits. Respect rate limits, identify the scanner through its User-Agent, and avoid fetching unnecessary response bodies. |
| Response to findings, logs, and reports | Secret disclosure, injection, or misleading conclusions | Extract only the metadata needed by a check. Keep raw cookies, credentials, and tokens out of reports, logs, and storage. Sanitize diagnostic and report fields and render untrusted data as text. Mark checks inconclusive when evidence is unavailable or insufficient. |

Destination controls should reject disallowed or unresolved destinations before the transport can connect. Selecting a vetted address for the connection closes the gap between validation and a later DNS lookup. [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

Log review should cover errors and rejected requests as well as successful scans. [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

## Evidence before enabling live scans

- Record the approved target scope and the configuration that enforces it. Keep arbitrary-target scanning disabled for the public demo.
- Verify through controlled tests that disallowed addresses, unexpected DNS changes, and redirects outside the approved scope cannot create outbound connections. Verify TLS validation, deadlines, and request limits.
- Verify that logs, errors, and report output omit sensitive fixture values. Review outbound restrictions for the intended deployment and record the review result in [Progress](PROGRESS.md).
- Before a public API deployment, verify request size, rate, and concurrency limits at the deployment boundary. Process-local limits are independent across replicas.
