# O-Shield progress

## December 6, 2026 · Milestone 1

**Phase** — Project foundation and offline HTTP security header analysis. The release deadline is December 15, 2026.

The project folder was empty at intake. The project brief records a successful simulated header-presence exercise. This milestone starts from that exercise and adds value and context checks in a new local Git repository.

### Completed and verified

- Created the local Python package, project virtual environment, Pytest configuration, and [development guide](../AGENTS.md). The analyzer has no runtime package dependencies.
- Implemented `scanner.headers.analyze_headers(headers, *, scheme)` for CSP, HSTS, frame protection, MIME sniffing protection, referrer policy, and permissions policy. It accepts a mapping or ordered header pairs and returns six findings in a stable order.
- Created an immutable finding model with a stable check ID, category, description, status, severity, sanitized evidence, remediation where applicable, and a reference. Status describes what the check established. Severity describes the significance of the result.
- Verified `65` tests on Python `3.14.6` and Pytest `9.2.0`. Tests cover usable values, malformed and repeated values, HTML and non-HTML context, insecure HTTP, policy precedence, and redaction. Editable installation and `python -m pip check` succeeded. The package declares Python 3.11 or later.

### Architecture and security decisions

- Header analysis works from one response's metadata. Network acquisition will be a separate component. Future HTTPX callers should pass `response.headers.multi_items()` to preserve repeats and their order.
- CSP, framing, and Permissions-Policy checks cover HTML and XHTML. A missing or ambiguous media type makes those checks inconclusive. A `passed` status applies to the specific header baseline on the observed response.
- HSTS checks the first field on an HTTPS response for a positive `max-age`. A zero value records an explicit policy removal. Lifetime adequacy, preload coverage, certificate validity, and host eligibility are outside this check. [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1)
- CSP checks common script-source values. It leaves advanced source lists and interactions between multiple script policies inconclusive. The framing check accounts for enforcing `frame-ancestors` before evaluating legacy X-Frame-Options. [CSP Level 3](https://www.w3.org/TR/CSP3/#frame-ancestors-and-frame-options)
- Permissions-Policy checks whether camera, microphone, and geolocation use `*`, `()`, or `(self)`. Broader syntax needs manual review. [Permissions-Policy specification](https://www.w3.org/TR/permissions-policy-1/)
- Evidence uses fixed messages. Reports omit raw headers, including cookie values, nonces, credentials, and URLs embedded in policy directives. Header omissions are reported according to context and carry no claim of exploitability.

### Unverified and pending

- The implemented analyzer is verified against simulated responses on Python 3.14.6. Other declared Python versions and browser behavior across real sites are unverified.
- HTTPS and redirect analysis, TLS, cookies, and CORS are next. Target controls, live networking, orchestration, scoring, API, CLI, dashboard, and release work are pending.
- Live scans require authorized targets and a transport enforcing approved destinations, validated redirects, request limits, deadlines, and TLS verification. No approved live target has been recorded. Offline development can proceed with simulated responses.

### Next implementation step

Start the December 7 milestone with fixture-based HTTPS and redirect classification, followed by TLS, cookie, and CORS analysis. Keep findings separate from the future transport so the checks remain testable offline.

### Reproduce the milestone locally

From the repository root, use the existing `.venv` or create one with `python3 -m venv .venv`.

```sh
source .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest -q
```

```sh
python - <<'PY'
from scanner.headers import analyze_headers

headers = {
    "Content-Type": "text/html",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
}
for finding in analyze_headers(headers, scheme="https"):
    print(finding.id, finding.status, finding.severity)
PY
```

The fixture yields `passed` for the CSP and framing baselines and reports the other four header findings separately.
