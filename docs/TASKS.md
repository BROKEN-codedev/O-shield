# O-Shield tasks

The Architect prepares tasks, the Developer implements them, and the Reviewer records readiness and any remediation. Use `ready`, `in progress`, `in review`, `blocked`, and `verified` for active work. `Queued` means the interface or a dependency still needs attention. See the [roadmap](ROADMAP.md) for dates and [progress](PROGRESS.md) for test evidence.

| Task | State | Scope |
| --- | --- | --- |
| `M1-01` | Verified | Project foundation and six offline header checks. |
| `M2-01` | Verified | Classify supplied HTTPS and HTTP-to-HTTPS redirect observations. |
| `M2-02` | Verified | Classify supplied certificate verification, expiry, and negotiated TLS details. |
| `M2-03` | Verified | Assess cookie attributes with redacted reports. |
| `M2-04` | Verified | Assess CORS headers from one supplied response. |
| `M3-01` | Verified | Run offline checks, import local observations, score findings, and compare fixtures. |
| `M4-01` | Verified | Serve the loopback API, CLI, dashboard, and API Explorer. |
| `M5-01` | Verified | Prepare and verify the local release candidate, including request limits and the container. |
| `M5-02` | Blocked | Authorize live targets and verify the planned transport safeguards before live scanning. |
| `M5-03` | In progress | Publish the source to the existing Apache 2.0 repository and verify hosted CI. |
| `v0.2.1` | In review | Correct evidence handling across the 16 existing offline checks and verify synthetic regressions. |
| `v0.2.2` | In review | Compare batches of saved local capture pairs with per-endpoint evidence and coverage. |

## M2-01 · HTTPS availability and redirects

Create a pure analyzer in `scanner/https.py` that consumes observations and returns `Finding` objects. Use the existing `Finding`, `AssessmentStatus`, and `Severity` types. The transport will supply observations in a later milestone. See the [architecture](ARCHITECTURE.md) and [threat model](THREAT_MODEL.md).

```python
class HttpsOutcome(StrEnum):
    VERIFIED_RESPONSE = "verified_response"
    TLS_VERIFICATION_FAILED = "tls_verification_failed"
    NETWORK_ERROR = "network_error"
    NOT_ATTEMPTED = "not_attempted"


def analyze_https(
    *,
    https_outcome: HttpsOutcome,
    http_status: int | None,
    redirect_scheme: Literal["http", "https"] | None = None,
    redirect_same_host: bool | None = None,
) -> list[Finding]: ...
```

- Return `https-availability` followed by `http-to-https-redirect`. The first passes when a TLS-verified HTTPS connection returned a response, including an HTTP error response. The remaining HTTPS outcomes are inconclusive and explain whether the observation was missing, failed certificate verification, or encountered a network error.
- Use HTTP status codes `301`, `302`, `303`, `307`, and `308` to identify the first redirect. Treat a known same-host HTTPS destination as passing this first-hop check and a known plain HTTP destination as a potential weakness. A successful plain HTTP response also records a potential weakness. Cross-host HTTPS, missing or unclassified destinations, and statuses that establish neither a supported redirect nor a successful response remain inconclusive.
- Limit the assessment to the observed response and first hop. The fixture provides the scheme and host comparison for that hop, including after resolution of a relative location by the future transport. Use fixed evidence and keep URLs and raw error messages out of findings. Leave URL parsing, redirect following, and target authorization to the transport.
- Add `tests/test_https.py` with fixtures for all four HTTPS outcomes, all five redirect statuses, plain HTTP and cross-host destinations, missing and invalid status, missing destination metadata, and a non-redirect response. Verify separate finding IDs, first-hop scope, and JSON serialization. Run the full suite before moving the task to review.
