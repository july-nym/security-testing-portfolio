"""A03:2021 — Injection (SQLi, XSS, command injection).

Injection is where ZAP's active scanner earns its keep — it's pattern-based and mechanical,
exactly the kind of thing automation finds better than a human clicking around. So the
heavyweight checks here delegate to a ZAP active scan (marked `zap`, skipped if the daemon
isn't up), while a couple of lightweight reflected-XSS probes run with plain requests for
fast feedback.

⚠️  The ZAP-backed tests run an ACTIVE scan and must only ever hit the local target.
"""

import pytest

# A small, well-worn reflected-XSS payload set. Not exhaustive — ZAP covers breadth; these
# are smoke tests that give a red bar in seconds without spinning up a scan.
XSS_PROBES = [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "javascript:alert(document.domain)",
]


@pytest.mark.parametrize("payload", XSS_PROBES)
def test_reflected_xss_search_not_echoed_raw(http, target_url, payload):
    """The search endpoint must not reflect our payload back un-encoded.

    Juice Shop's product search (#/search?q=) is the textbook reflected-XSS sink. We check
    the raw API response doesn't contain our payload verbatim — verbatim reflection of an
    unescaped <script> is the signature of a reflected XSS.
    """
    resp = http.get(f"{target_url}/rest/products/search", params={"q": payload}, timeout=15)
    # If the exact payload comes back inside an HTML-ish context unescaped, that's the bug.
    assert payload not in resp.text, (
        "Search reflected the raw XSS payload back unescaped — reflected XSS"
    )


def test_sql_injection_login_bypass(http, target_url):
    """Classic auth-bypass SQLi: ' OR 1=1-- in the login form.

    The famous Juice Shop admin-login bypass. A correctly parameterised query treats this
    as a (failing) literal username; a vulnerable string-concatenated query authenticates.
    A 200 + auth token here is the failure.
    """
    resp = http.post(
        f"{target_url}/rest/user/login",
        json={"email": "' OR 1=1--", "password": "anything"},
        timeout=15,
    )
    body = resp.text.lower()
    bypassed = resp.status_code == 200 and ("authentication" in body and "token" in body)
    assert not bypassed, "SQL injection auth bypass succeeded on login — A03"


@pytest.mark.zap
def test_active_scan_no_injection_findings(zap, target_url):
    """Delegate breadth to ZAP: run an active scan, fail on any injection-class finding.

    This is the real coverage for A03. ZAP's active scanner fuzzes parameters with SQLi/
    XSS/command-injection payloads across every discovered endpoint — far more than we'd
    hand-write. We then filter its alerts to the injection CWE families.
    """
    zap.new_session("a03-injection")
    zap.access_target(target_url)
    zap.spider(target_url)
    zap.active_scan(target_url)
    zap.wait_for_passive_scan()

    # CWE families: 89 SQLi, 79 XSS, 78 OS command injection.
    injection_cwes = {"89", "79", "78"}
    hits = [f for f in zap.findings(base_url=target_url) if f.cwe_id in injection_cwes]
    detail = "\n".join(f"  - [{f.risk}] {f.name} (CWE-{f.cwe_id}) {f.url}" for f in hits)
    # Against vulnerable-by-design Juice Shop this is EXPECTED to fail — that red bar is
    # the demonstration. Against a real app under test, this is the regression gate.
    assert not hits, f"ZAP found {len(hits)} injection finding(s):\n{detail}"


@pytest.mark.skip(reason="command injection needs an endpoint that shells out; n/a on Juice Shop")
def test_command_injection():
    """Documented gap: Juice Shop has no clean OS-command-injection sink to target here.

    Kept as a placeholder so the A03 module reflects the full category. On a target with a
    shell-exec feature (e.g. a ping/lookup tool) this would fuzz with `; id` / `| id`.
    """
    raise NotImplementedError
