# O-Shield

O-Shield is an offline website security configuration auditor. Use the dashboard to explore three built-in scenarios or use the CLI to analyze metadata you captured from a system you are authorized to audit. Checks cover HTTP security headers, HTTPS availability, first-hop redirects, TLS, cookies, and CORS.

## v0.2.2 release candidate

Use `compare-batch` to review changes and gaps in evidence across named pairs of local captures. Each endpoint has separate before and after coverage. A failed pair leaves the remaining comparisons available. [Batch inputs, reports and exit codes](#compare-a-batch-of-local-captures)

## What’s new in v0.2.1

- **Response headers.** Document checks require a concrete HTML or XHTML media type. The analyzer uses the first X-Content-Type-Options value, the last recognized Referrer-Policy token in a supported list, and the last supported Permissions-Policy entry for a repeated feature. Identical framing declarations agree. Ambiguously combined HSTS fields and complex CSP interactions remain inconclusive.
- **HTTPS and redirects.** A recorded same-host HTTPS first hop can pass independently of HTTPS reachability. A plain HTTP error alone leaves upgrade behavior inconclusive.
- **TLS.** Certificate verification, expiry, and negotiation use their own recorded evidence. The cipher check recognizes complete suite names and leaves unsupported version and cipher combinations inconclusive.
- **Cookies.** Valued `Secure` and `HttpOnly` flags are inconclusive for the bare-flag checks. Identical recognized `SameSite` values agree and conflicting values remain inconclusive. The informational `SameSite=None` result requires bare `Secure` on a recorded HTTPS response.
- **CORS.** A wildcard with the credentials flag is informational because the request's credentials mode matters. Recognized HTTP(S) forms with a path, query, fragment, or noncanonical port receive a format finding. One captured response gives no evidence about the full allowlist or preflight behavior.

All 16 finding IDs and JSON report schema `1.0` are preserved. The dashboard and API use bundled fixtures only. The CLI analyzes saved observations offline. Actual browser enforcement, later redirect hops, application-wide policy, and the server's full TLS capabilities require more evidence. For comparable scores, analyze both captures with the same O-Shield version. [Check inventory and standards](docs/ARCHITECTURE.md#offline-check-inventory)

## What’s new in v0.2.0

- Compare two local JSON captures with `o-shield compare-files`. The CLI requires the earlier capture first and accepts equal observation times. The analysis runs entirely offline.
- Comparisons distinguish fixes and regressions from changes in which checks have enough evidence to be assessed. Reports carry a schema version and the recorded observation times, and comparisons show the score and check coverage for each side.
- The local dashboard and API Explorer use built-in fixtures only. Stalled requests time out after 10 seconds and can be retried with the keyboard. The dashboard preserves the last successful report after a failed scan and shows when to retry after rate limiting.
- GitHub Actions runs Playwright checks for the fixture dashboard, report downloads, and timeout recovery on both pages alongside the Python suite and isolated container smoke test.

## Install and run locally

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
o-shield serve
```

Open [the local dashboard](http://127.0.0.1:8000) or [interactive API documentation](http://127.0.0.1:8000/docs). The dashboard can rerun a fixture, compare it with the hardened fixture, and export the report as JSON. If a scan fails, any retained report and its download are labeled as the last successful result.

## CLI

```sh
o-shield list
o-shield scan needs-attention
o-shield scan incomplete --json
o-shield compare needs-attention hardened --json
o-shield scan-file observation.json --json
python -m pytest -q
```

For `scan-file`, combine observations for the same site in one JSON file. Read `http_status` and `redirect_*` from the initial plain HTTP request. Use `response_scheme` to identify the response that supplied `headers`, and record TLS fields from the HTTPS connection. Omit any measurements you did not capture. Preserve header order and repeated fields, and include a timezone offset or `Z` on timestamps. Keep the original captures private.

```json
{
  "checked_at": "2026-12-08T12:00:00Z",
  "https_outcome": "verified_response",
  "http_status": 308,
  "redirect_scheme": "https",
  "redirect_same_host": true,
  "response_scheme": "https",
  "headers": [
    ["Content-Type", "text/html; charset=utf-8"],
    ["X-Content-Type-Options", "nosniff"]
  ],
  "tls_verified": true,
  "certificate_expires_at": "2027-03-08T12:00:00Z",
  "tls_version": "TLSv1.3",
  "cipher": "TLS_AES_128_GCM_SHA256"
}
```

`https_outcome` accepts `verified_response`, `tls_verification_failed`, `network_error`, or `not_attempted`. The other required field is `checked_at`. A definite HTTPS outcome supplies the certificate verification result if `tls_verified` is omitted. Set `response_scheme` to `http` or `https` when known. Omission and `null` both mean unknown, even when a separate HTTPS observation succeeded. HSTS and any otherwise passing Secure-cookie result are inconclusive without the scheme. Independent checks such as HttpOnly and the supplied TLS results still run. Use `null` or omit `headers` when metadata was unavailable. Use `[]` for an observed response without headers.

### Compare two local captures

Use captures of the same endpoint under comparable conditions, such as the same method, authentication state, and redirect handling. Pass the earlier capture first. `AFTER` must have been captured at or after `BEFORE`, accounting for UTC offsets. Equal capture times are accepted. A reversed pair exits with an error and produces no report.

Run these examples from the repository checkout. The source distribution and wheel omit the synthetic capture files.

```sh
o-shield compare-files examples/before.json examples/after.json
o-shield compare-files examples/before.json examples/after.json --json
```

The [before](examples/before.json) and [after](examples/after.json) files contain synthetic observations. The after capture adds `nosniff`, so that finding is fixed. It also records the response scheme for the first time, so the HSTS finding is newly assessed. Each side has its own score and assessed/applicable count. Replace the paths with your own local captures. Both files are analyzed on your machine with the same 64 KiB per-file limit as `scan-file`. The API and dashboard accept fixture IDs only.

A `fixed` finding means an individual check improved from an issue to a pass between the supplied observations. The comparison relies on you to confirm that both captures came from the same endpoint. Assessing the security of the whole site requires a separate review.

### Compare a batch of local captures

Save a UTF-8 JSON manifest with one `endpoints` array. Each entry has exactly three string fields.

```json
{
  "endpoints": [
    {"label": "booking-login", "before": "captures/login-before.json", "after": "captures/login-after.json"},
    {"label": "booking-api", "before": "captures/api-before.json", "after": "captures/api-after.json"}
  ]
}
```

```sh
o-shield compare-batch manifest.json
o-shield compare-batch manifest.json --json --fail-on-regression
```

- Use 1–32 pairs and a manifest of at most 64 KiB. Labels are unique ignoring ASCII case. Each contains 1–64 ASCII letters, digits, hyphens, or underscores and starts with a letter or digit. Labels appear in reports, so use public aliases.
- Use regular files on the local filesystem for the manifest and captures. A symbolic link to a regular file is accepted. Each capture keeps the existing observation format and 64 KiB limit. Capture path strings are 1–1024 printable characters, must contain a non-whitespace character, and must be local paths. Explicit network-share paths are rejected for the manifest and captures, and capture fields reject `scheme://` URLs. The CLI uses the host filesystem, so keep the files and their symlink targets on local storage. Relative capture paths resolve from the directory of the supplied manifest path. Absolute local paths are accepted.
- O-Shield validates the whole manifest, including duplicate keys and labels, before reading any captures. Pairing by label expresses the operator's intent. Verify that both files describe the same endpoint under comparable conditions. Use the earlier capture first. Timestamp offsets are accounted for, and equal instants are valid.
- Text output prioritizes endpoints with regressions and gaps in evidence. It shows coverage on both sides, exact finding changes, and after-capture checks that remain inconclusive. It distinguishes recorded evidence from suggested next steps. A `fixed` entry records a change in the supplied observations. It can show the prior finding’s remediation as a “Keep it” step. A `newly_assessed` entry means more evidence became available. If the before finding was missing or inconclusive, the report includes a capture-consistency tip.
- With `--json`, stdout contains one batch object with `schema_version: "1.0"`, `run_status` (`complete` or `incomplete`), `totals`, and `endpoints` in manifest order. Totals count endpoints and finding changes by kind. Each endpoint has a `status` of `compared` or `not_compared`, plus `reason`, `before`, `after`, and `changes`. A compared side carries `observed_at`, `coverage` (`assessed`, `applicable`, `percent`), and the existing sanitized findings. Change IDs and kinds match `compare-files`. Diagnostics go to stderr. Reports and errors omit local paths, raw headers, and raw cookie values.

A failed pair has null before and after data, empty changes, and one reason ID. The reason describes the first failure encountered in before-then-after order. The IDs are `missing_file`, `unreadable_file`, `nonregular_file`, `file_too_large`, `invalid_capture`, and `reversed_capture_order`. An incomplete batch still emits a report, even when no pair could be compared. Coverage and finding totals have no aggregate site score.

| Exit code | Meaning |
| --- | --- |
| `0` | Every pair was compared. Regressions are included in the report. |
| `1` | At least one pair could not be compared. Takes precedence over code `3`. |
| `2` | CLI invocation or manifest error. No comparisons or report. |
| `3` | Every pair was compared, at least one finding regressed, and `--fail-on-regression` was set. |

### Report JSON and comparisons

JSON exports have `schema_version: "1.0"`. Each scan report includes `observed_at`, an ISO 8601 timestamp derived from the recorded `checked_at`. The comparison envelope and both nested reports carry the schema version. The nested reports retain separate capture times and scores. Reports contain sanitized findings and generic local-capture labels. Input paths and raw header and cookie values stay out of the output and error messages.

Comparisons match findings by stable ID and display changed statuses. `passed`, `potential_weakness`, and `misconfiguration` are assessed results. An issue becoming a pass is `fixed`, and a pass becoming an issue is `regressed`. Crossing into or out of assessed results is `newly_assessed` or `no_longer_assessed`. Other transitions remain visible as `other`. Compare the assessed/applicable counts alongside score changes because the amount of evidence can change between captures.

Earlier exports lacked a schema version and capture time. A comparison change now includes `kind`, and either status can be `null` when that check was absent from a report. Consumers expecting the previous shape should accept the new fields and nullable statuses.

## API and container

| Endpoint | Operation |
| --- | --- |
| `GET /api/health` | Check local service health. |
| `GET /api/scenarios` | List the bundled scenarios. |
| `POST /api/scans` | Analyze the fixture selected by `scenario_id`. |
| `POST /api/comparisons` | Compare the fixtures selected by `before_id` and `after_id`. |

The two POST endpoints require JSON. Each server worker allows 30 fixture requests per rolling minute across both endpoints. Requests have a 4 KiB body limit and a five-second read deadline. A rate-limited response includes a `Retry-After` header.

```sh
docker build -t o-shield .
docker run --rm -p 127.0.0.1:8000:8000 o-shield
```

The container command publishes the dashboard on the Docker host's loopback interface. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

## Browser tests

```sh
python -m pip install -e '.[test,browser]'
python -m playwright install chromium
python -m pytest -q browser_tests
```

Set `OSHIELD_BROWSER_EXECUTABLE` to the path of an installed Chrome or Chromium executable to use it in place of Playwright's Chromium. The browser suite runs a temporary loopback fixture server. The CI browser job runs alongside the Python matrix and Docker smoke check.

## Scope and scoring

The score is the rounded percentage of applicable checks that passed. Coverage is the percentage of applicable checks with a definite outcome. Informational and inapplicable checks are excluded from both calculations. Inconclusive checks lower coverage and limit the score. A report with zero assessed checks has no numeric score. Check severity and remediation are reported separately.

Findings describe supplied observations. A redirect result covers the first hop. A TLS version describes the negotiated connection. Cookie checks assess the declared attributes of all observed `Set-Cookie` fields, including removal fields. The demo and CLI run without network access to audit targets. See the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [progress tracker](docs/PROGRESS.md).

## License

O-Shield is licensed under the [Apache License 2.0](LICENSE).
