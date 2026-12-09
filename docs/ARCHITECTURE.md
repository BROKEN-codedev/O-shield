# O-Shield architecture

O-Shield follows a modular monolith design. Response analysis, network acquisition, report assembly, and user interfaces have separate responsibilities within one project.

## File layout

| Path | Responsibility |
| --- | --- |
| `scanner/models.py`, `headers.py`, `https.py` | Existing finding model and HTTP response checks. |
| `scanner/tls.py`, `cookies.py`, `cors.py` | Offline checks for supplied TLS, cookie, and CORS observations. |
| `scanner/validators.py`, `network.py` | Exact fixture selection and the transport-independent observation model. |
| `scanner/fixtures.py`, `observations.py` | Bundled fixture catalog and CLI-only import of bounded local JSON. |
| `scanner/scoring.py`, `engine.py` | Score calculation and scan orchestration. |
| `api/main.py`, `api/schemas.py`, `api/routes/` | FastAPI entry point, schemas, and route handlers. |
| `cli.py`, `frontend/` | Command-line entry point and dashboard assets. |
| `tests/`, `docs/` | Component tests and project documentation. |
| `.env.example`, `.github/workflows/` | Local configuration examples and CI directory. |

`Dockerfile` packages the offline dashboard and runs the installed package as a non-root user. `.github/workflows/ci.yml` defines the test matrix and isolated container check. The package includes the [Apache 2.0 license](../LICENSE). See the [roadmap](ROADMAP.md) for sequencing and [progress](PROGRESS.md) for verification.

## Verified implementation

The header analyzer consumes metadata from a single response. Its entry point is `scanner.headers.analyze_headers(headers, *, scheme) -> list[Finding]`. It takes a header mapping or an ordered iterable of header pairs and an observed `http` or `https` scheme. The analyzer matches names case-insensitively and returns six findings in stable order. Ordered pairs preserve repeated fields for checks where order matters. A future HTTPX adapter can supply `response.headers.multi_items()`. [Header analyzer](../scanner/headers.py)

`scanner.models.Finding` is an immutable dataclass. Its status says what the check established, and its severity says how significant the result is. The current checks produce fixed evidence messages, remediation when applicable, and reference URLs. Simulated responses drive the tests without network access. [Finding model](../scanner/models.py) · [Verification record](PROGRESS.md)

### Header check boundaries

- CSP, framing, and Permissions-Policy checks apply to HTML and XHTML. Missing or ambiguous media type makes these checks inconclusive. A pass applies to the observed response and the specific check.
- For HSTS, the analyzer checks the first field over HTTPS. A positive `max-age` passes the baseline, and zero records policy removal as a potential weakness. Plain HTTP makes the check inapplicable. An unknown response scheme makes it inconclusive, as it does for any otherwise passing Secure-cookie result. The scheme stays independent of the initial HTTP redirect and HTTPS availability observations. [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1)
- CSP analysis covers common script-source values. Advanced source lists and interactions between multiple script policies can be inconclusive. The framing check prioritizes an enforced `frame-ancestors` policy over legacy `X-Frame-Options`. [CSP Level 3](https://www.w3.org/TR/CSP3/#frame-ancestors-and-frame-options)
- Permissions-Policy analysis covers `*`, `()`, and `(self)` for camera, microphone, and geolocation. Broader syntax requires manual review. [Permissions Policy specification](https://www.w3.org/TR/permissions-policy-1/)

### HTTPS and redirect checks

`scanner.https.analyze_https` takes a supplied HTTPS outcome and plain HTTP response metadata. It returns two independent findings. The HTTPS check assesses whether a verified connection returned a response. The redirect check assesses the scheme and host of the first redirect destination. Both checks operate on supplied observations. [HTTPS analyzer](../scanner/https.py) · [Verification record](PROGRESS.md)

## Component boundaries

| Component | Responsibility |
| --- | --- |
| Future live target policy and transport | Enforce target authorization and destination restrictions, validate every redirect, and collect only the response and TLS metadata the checks need. |
| Security checks | Assess supplied observations and return findings. Keep header, HTTPS and redirect, TLS, cookie, and CORS analysis independently testable with fixtures. |
| Scan orchestration and reports | Run approved checks, preserve partial failures, and assemble structured reports and reproducible scores that account for incomplete checks. |
| API, CLI, and dashboard | Provide entry points to shared scan orchestration and present its results. The dashboard uses the API. |

The offline MVP implements the analysis, orchestration, reports, and interfaces in this table. FastAPI serves fixture reports and the dashboard. The CLI shares the same analyzer and can import local JSON. The application has no persistence layer. Any future live transport must meet the [threat model](THREAT_MODEL.md). [Milestone order](ROADMAP.md) · [Implementation tasks](TASKS.md)

The engine produces versioned reports with the recorded observation time. Both fixture comparisons and CLI comparisons of local files use the same stable-ID comparison. A change in evidence availability has a separate classification from an issue moving to or from a pass. The API routes keep the fixture catalog as their only source. [Export format and transitions](../README.md#report-json-and-comparisons)
