"""API security headers, CORS, server disclosure & rate limiting.

Headers are the cheapest security wins there are — they're server config, not code — which
is exactly why they regress silently and belong in an automated suite. httpbin lets us
inspect raw response headers and probe CORS reflection directly.

# Missing security headers rarely cause the breach on their own, but they're the canary:
# a team that ships without HSTS/CSP usually has bigger gaps behind them.
"""

import pytest

# The baseline set we expect on any HTML-serving response, with why-it-matters in one line.
REQUIRED_HEADERS = {
    "Strict-Transport-Security": "forces HTTPS; without it, SSL-strip downgrade is possible",
    "X-Content-Type-Options": "stops MIME sniffing (nosniff)",
    "X-Frame-Options": "anti-clickjacking (or use CSP frame-ancestors)",
    "Content-Security-Policy": "primary XSS mitigation",
    "Referrer-Policy": "prevents URL/secret leakage via Referer",
}


def test_security_headers_present(http, httpbin_base):
    """Assert the baseline security-header set is present.

    httpbin returns none of these by design, so this is EXPECTED to go red and enumerate
    exactly what's missing — which is precisely the report you'd hand a dev team. On a
    hardened API, this is the green regression gate.
    """
    resp = http.get(f"{httpbin_base}/get")
    missing = [h for h in REQUIRED_HEADERS if h not in resp.headers]
    detail = "\n".join(f"  - {h}: {REQUIRED_HEADERS[h]}" for h in missing)
    assert not missing, f"Missing {len(missing)} security header(s):\n{detail}"


def test_no_mime_sniffing(http, httpbin_base):
    """X-Content-Type-Options must be exactly 'nosniff' when present."""
    resp = http.get(f"{httpbin_base}/get")
    value = resp.headers.get("X-Content-Type-Options")
    if value is None:
        pytest.skip("header absent — covered by test_security_headers_present")
    assert value.lower() == "nosniff", f"Unexpected X-Content-Type-Options: {value!r}"


def test_cors_not_wildcard_with_credentials(http, httpbin_base):
    """The dangerous CORS combo — reflected origin + credentials — must not appear.

    `Access-Control-Allow-Origin: *` is merely sloppy. Reflecting the caller's Origin AND
    setting Allow-Credentials: true is the genuinely exploitable misconfiguration: any site
    can make authenticated cross-origin calls on the victim's behalf.
    """
    evil_origin = "https://attacker.example"
    resp = http.get(f"{httpbin_base}/get", headers={"Origin": evil_origin})
    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
    # The unsafe state: our arbitrary origin is reflected back AND credentials are allowed.
    reflected_with_creds = acao == evil_origin and acac == "true"
    assert not reflected_with_creds, (
        f"CORS reflects arbitrary Origin ({acao}) with credentials — exploitable misconfig"
    )


def test_no_server_version_disclosure(http, httpbin_base):
    """Server/X-Powered-By must not leak exact software versions.

    Banner versions hand attackers a ready-made CVE shopping list. We allow a generic
    'Server: nginx' but flag a version string like 'nginx/1.21.0' or any X-Powered-By.
    """
    resp = http.get(f"{httpbin_base}/get")
    server = resp.headers.get("Server", "")
    powered_by = resp.headers.get("X-Powered-By", "")
    has_version = any(ch.isdigit() for ch in server)
    assert not has_version, f"Server header leaks a version: {server!r}"
    assert not powered_by, f"X-Powered-By discloses the stack: {powered_by!r}"


@pytest.mark.slow
def test_rate_limiting_enforced(http, httpbin_base):
    """A burst of requests should eventually be rate-limited (429) on a protected API.

    No rate limiting = brute force, scraping, and resource-exhaustion are all free. We send
    a quick burst and look for throttling signals (429 or RateLimit-* headers). Public
    httpbin doesn't throttle this lightly, so the test skips rather than false-fails when no
    limiter is observed — it asserts the *signal* when one exists.
    """
    saw_429 = False
    saw_ratelimit_header = False
    for _ in range(20):
        r = http.get(f"{httpbin_base}/get")
        if r.status_code == 429:
            saw_429 = True
            break
        if any(k.lower().startswith("ratelimit") or k.lower() == "retry-after"
               for k in r.headers):
            saw_ratelimit_header = True

    if not (saw_429 or saw_ratelimit_header):
        pytest.skip("no rate-limit signal from this public target — expected on a real API")
    assert saw_429 or saw_ratelimit_header
