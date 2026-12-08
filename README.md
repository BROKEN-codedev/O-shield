# O-Shield

O-Shield is an offline website security configuration auditor. Use the dashboard to explore three built-in scenarios or use the CLI to analyze metadata you captured from a system you are authorized to audit. Checks cover HTTP security headers, HTTPS availability, first-hop redirects, TLS, cookies, and CORS.

## Install and run locally

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
o-shield serve
```

Open [the local dashboard](http://127.0.0.1:8000) or [interactive API documentation](http://127.0.0.1:8000/docs). The dashboard can rerun a fixture, compare it with the hardened fixture, and export the report as JSON.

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

`https_outcome` accepts `verified_response`, `tls_verification_failed`, `network_error`, or `not_attempted`. The other required field is `checked_at`. A definite HTTPS outcome supplies the certificate verification result if `tls_verified` is omitted. Optional `response_scheme` defaults to `https`. Use `null` or omit `headers` when metadata was unavailable. Use `[]` for an observed response without headers.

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

## Scope and scoring

The score is the rounded percentage of applicable checks that passed. Coverage is the percentage of applicable checks with a definite outcome. Informational and inapplicable checks are excluded from both calculations. Inconclusive checks lower coverage and limit the score. A report with zero assessed checks has no numeric score. Check severity and remediation are reported separately.

Findings describe supplied observations. A redirect result covers the first hop. A TLS version describes the negotiated connection. Cookie checks assess the declared attributes of all observed `Set-Cookie` fields, including removal fields. The demo and CLI run without network access to audit targets. See the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [progress tracker](docs/PROGRESS.md).

## License

O-Shield is licensed under the [Apache License 2.0](LICENSE).
