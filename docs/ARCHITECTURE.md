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

The header analyzer consumes metadata from a single response. Its entry point is `scanner.headers.analyze_headers(headers, *, scheme) -> list[Finding]`. It takes a header mapping or an ordered iterable of header pairs and a response scheme of `http`, `https`, or `None` for unknown. The analyzer matches names case-insensitively and returns six findings in stable order. Ordered pairs preserve repeated fields for checks where order matters. [Header analyzer](../scanner/headers.py)

`scanner.models.Finding` is an immutable dataclass. Its status says what the check established, and its severity says how significant the result is. The current checks produce fixed evidence messages, remediation when applicable, and reference URLs. Simulated responses drive the tests without network access. [Finding model](../scanner/models.py) · [Verification record](PROGRESS.md)

### Header check boundaries

- CSP, framing, and Permissions-Policy checks apply to HTML and XHTML. Missing or ambiguous media type makes these checks inconclusive. A pass applies to the observed response and the specific check.
- For HSTS, the analyzer checks the first field over HTTPS. A positive `max-age` passes the baseline, and zero records a potential weakness. Apparent combinations without preserved field boundaries are inconclusive. Plain HTTP makes the check inapplicable. An unknown response scheme makes it inconclusive, as it does for any otherwise passing Secure-cookie result. The scheme stays independent of the initial HTTP redirect and HTTPS availability observations. [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1)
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

## Offline check inventory

Each check assesses the saved observation shown below. The sources describe the protocol or browser rule. O-Shield applies its own baseline where a standard permits multiple choices, such as the certificate renewal window. Preserve response field order and duplicates. Missing evidence leaves dependent conclusions inconclusive. A captured empty header list records field absence, and independent evidence can still determine applicability.

| Finding ID | Evidence and scope | Primary source |
| --- | --- | --- |
| `content-security-policy` | Declared script sources and their fallbacks on an HTML or XHTML response. Report-only fields provide context. The capture lacks script contents and runtime context. | [CSP 3](https://www.w3.org/TR/CSP3/#directives) |
| `strict-transport-security` | The first HSTS field on a response with a known HTTPS scheme. Plain HTTP is inapplicable. Host eligibility, browser state and preload are outside the observation. | [RFC 6797 §8.1](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1) |
| `x-frame-options` | Enforced CSP `frame-ancestors` and legacy X-Frame-Options on HTML or XHTML. Actual ancestor origins are unavailable. | [CSP 3](https://www.w3.org/TR/CSP3/#frame-ancestors) · [HTML](https://html.spec.whatwg.org/multipage/speculative-loading.html#the-x-frame-options-header) · [RFC 7034](https://www.rfc-editor.org/rfc/rfc7034.html#section-2) |
| `x-content-type-options` | Declared `nosniff` on the supplied response. Request destination and media type accuracy need separate evidence. | [Fetch](https://fetch.spec.whatwg.org/#x-content-type-options-header) |
| `referrer-policy` | Recognized policy in the ordered field list. Browser defaults and document-level overrides need separate evidence. | [Referrer Policy](https://www.w3.org/TR/referrer-policy/#parse-referrer-policy-from-header) |
| `permissions-policy` | Supported declarations for camera, microphone, and geolocation on HTML or XHTML. The observation lacks inherited and frame-specific policy. | [Permissions Policy](https://www.w3.org/TR/permissions-policy/#permissions-policy-http-header-field) |
| `https-availability` | Recorded HTTPS attempt outcome. A certificate-verified response establishes reachability for that observation independently of the plain HTTP response. | [RFC 9110 §4.3.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.3.4) |
| `http-to-https-redirect` | Initial plain HTTP status and, when supplied, the resolved first hop's scheme and host match. The rest of the chain and target ownership need separate evidence. | [RFC 9110 §15.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4) |
| `tls-certificate-verification` | Recorded certificate verification result. A definite HTTPS outcome supplies this result when the explicit field is absent. The observer's trust configuration is outside the capture. | [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) · [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html) |
| `tls-certificate-expiry` | Timezone-aware certificate expiry and check time. The 30-day renewal window is an O-Shield baseline. | [RFC 5280 §4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5) |
| `tls-negotiated-version` | One recorded protocol version. The server's other supported versions remain unmeasured. | [RFC 9325 §3.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.1) |
| `tls-negotiated-cipher` | One negotiated version and cipher pair compared with the supported baseline. The server's other suites and preferences remain unmeasured. | [RFC 9325 §4](https://www.rfc-editor.org/rfc/rfc9325.html#section-4) |
| `cookie-secure` | Bare Secure flags on separate parseable Set-Cookie fields and the scheme of that response. Cookie sensitivity and browser storage are outside the capture. | [RFC 6265 §4.1.2.5](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.2.5) · [6265bis draft](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.6.5) |
| `cookie-httponly` | Bare HttpOnly flags on separate parseable Set-Cookie fields. Whether the application needs script access is unknown. | [RFC 6265 §4.1.2.6](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.2.6) · [6265bis draft](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.6.6) |
| `cookie-samesite` | Explicit SameSite value per parseable Set-Cookie field, including the Secure flag and response scheme for `None`. Cookie acceptance, browser defaults and site context need more evidence. | [6265bis draft §5.6.7 and §5.7](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-5.6.7) |
| `cors-policy` | Allowed-origin and credentials declarations on one response. Request origin, credentials mode, preflight behavior and the full allowlist are outside the capture. | [Fetch §3.3](https://fetch.spec.whatwg.org/#http-cors-protocol) |
