"""A02:2021 — Cryptographic Failures (formerly "Sensitive Data Exposure").

This category is less about broken AES and more about *data in the wrong place over the
wrong channel*: secrets in URLs, plaintext HTTP, missing transport security, cookies that
aren't marked Secure. All of that is observable without attacking anything, so it's a
natural fit for automated regression checks.
"""

import pytest
import requests


def test_no_sensitive_data_in_url_params(http, target_url):
    """Auth material must travel in headers/body, never the query string.

    URLs leak everywhere — proxy logs, browser history, Referer headers, server access
    logs. A token in a query param is a token written to a dozen logs in plaintext.
    """
    # Probe the login flow; assert the app doesn't echo credentials into a redirect URL.
    resp = http.post(
        f"{target_url}/rest/user/login",
        json={"email": "test@juice.sh", "password": "wrong-on-purpose"},
        allow_redirects=False,
        timeout=15,
    )
    location = resp.headers.get("Location", "")
    leaked = [k for k in ("password", "token", "passwd", "secret") if k in location.lower()]
    assert not leaked, f"Sensitive value leaked into redirect URL: {leaked}"


def test_https_enforced_on_public_target():
    """The public target must redirect HTTP → HTTPS (HSTS-style enforcement).

    Runs against the public Juice Shop specifically: the local Docker target is plain HTTP
    by design, so transport enforcement is only meaningful against the deployed instance.
    """
    try:
        resp = requests.get("http://juice-shop.herokuapp.com", allow_redirects=False,
                            timeout=15)
    except requests.RequestException:
        pytest.skip("public target unreachable")
    # Want a redirect to https, or HSTS present. A plain 200 over http is the failure.
    redirected = resp.is_redirect and resp.headers.get("Location", "").startswith("https")
    hsts = "Strict-Transport-Security" in resp.headers
    assert redirected or hsts, "Plain HTTP served without HTTPS enforcement or HSTS"


def test_session_cookie_secure_flags(http, target_url):
    """Session cookies must carry HttpOnly and (on HTTPS) Secure.

    Missing HttpOnly = a single XSS reads your session. Missing Secure = the cookie rides
    along on any accidental HTTP request. These are one-line server config fixes, which is
    exactly why they should never regress silently.
    """
    resp = http.get(target_url, timeout=15)
    set_cookies = resp.headers.get("Set-Cookie", "")
    if not set_cookies:
        pytest.skip("no cookies set on landing page for this target")

    lowered = set_cookies.lower()
    # HttpOnly is non-negotiable for a session cookie. Secure depends on the scheme — we
    # only assert it when the target is actually served over HTTPS.
    assert "httponly" in lowered, "Session cookie missing HttpOnly flag"
    if target_url.startswith("https"):
        assert "secure" in lowered, "Session cookie missing Secure flag over HTTPS"


@pytest.mark.skip(reason="weak-cipher detection needs a TLS scanner (sslyze), not requests")
def test_weak_cipher_suites():
    """Detect weak/deprecated TLS cipher suites.

    Left as a documented gap: `requests` can't introspect the negotiated cipher set
    properly. The right tool is sslyze or testssl.sh wired into the pipeline — noted in
    SECURITY_TESTING_STRATEGY.md as a follow-up rather than faked here.
    """
    raise NotImplementedError
