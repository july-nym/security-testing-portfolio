"""API authentication security — OWASP API2:2023 (Broken Authentication).

The high-value bugs here are JWT handling mistakes (the `alg:none` trick, unsigned/tampered
tokens being accepted), tokens that outlive their session, and credentials leaking into
responses or logs. reqres.in gives us a real login endpoint to exercise the token flow;
the JWT-validation checks are crafted locally because we need to control the token bytes.
"""

import base64
import json
import time

import jwt  # PyJWT
import pytest
import requests


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _forge_alg_none_token(claims: dict) -> str:
    """Hand-craft an unsigned `alg:none` JWT.

    The single most embarrassing JWT bug: a library that honours {"alg":"none"} accepts a
    token with NO signature. We build one by hand because PyJWT (rightly) makes it awkward
    to produce. A server that accepts this is fully bypassable.
    """
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    return f"{header}.{payload}."  # note the trailing dot: empty signature segment


def test_reqres_login_issues_token(http, reqres_base):
    """Sanity: the login flow returns a token and never echoes the password back."""
    resp = http.post(f"{reqres_base}/api/login",
                     json={"email": "eve.holt@reqres.in", "password": "cityslicka"})
    if resp.status_code == 401:
        pytest.skip("reqres now requires an api key for /login — set REQRES_BASE/key")
    assert resp.status_code == 200
    body = resp.json()
    assert "token" in body, "login did not return a token"
    # Credentials must never round-trip in a response body. (API3 info exposure.)
    assert "password" not in json.dumps(body).lower(), "password echoed in login response"


def test_jwt_alg_none_is_rejected():
    """A verifying party must reject an `alg:none` token.

    We model the server's verification step: decode WITH signature verification against a
    real secret. PyJWT must raise — if any code path accepts the forged token, that's the
    bug. (This asserts the correct library behaviour we'd require of a backend.)
    """
    forged = _forge_alg_none_token({"sub": "admin", "role": "admin"})
    with pytest.raises(jwt.InvalidTokenError):
        # Correct server-side call: pin the algorithm, require a signature.
        jwt.decode(forged, key="server-secret", algorithms=["HS256"])


def test_jwt_tampered_signature_is_rejected():
    """Flipping a claim must invalidate the signature.

    Sign a token, mutate the payload, and assert verification fails. If a tampered token
    still verifies, the signature isn't actually being checked.
    """
    secret = "server-secret"
    good = jwt.encode({"sub": "user", "role": "user"}, secret, algorithm="HS256")
    header_b64, payload_b64, sig_b64 = good.split(".")
    # Swap the role claim to admin without re-signing.
    tampered_payload = _b64url(json.dumps({"sub": "user", "role": "admin"}).encode())
    tampered = f"{header_b64}.{tampered_payload}.{sig_b64}"
    with pytest.raises(jwt.InvalidTokenError):
        jwt.decode(tampered, key=secret, algorithms=["HS256"])


def test_jwt_expiry_is_enforced():
    """An expired token must be rejected, not honoured.

    Tokens without enforced expiry are forever-valid if stolen. We mint a token that
    expired a minute ago and assert verification refuses it.
    """
    secret = "server-secret"
    expired = jwt.encode(
        {"sub": "user", "exp": int(time.time()) - 60}, secret, algorithm="HS256"
    )
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(expired, key=secret, algorithms=["HS256"])


def test_no_api_key_leak_in_error_response(http, httpbin_base):
    """Sensitive request headers must not be reflected back in error/debug responses.

    httpbin echoes headers by design (great for the test). We send a fake API key and
    assert that a *real* API wouldn't reflect it — modelled here as: if the value comes
    back, flag it. This is the pattern that catches debug endpoints leaking auth headers.
    """
    secret_key = "sk_live_DO_NOT_REFLECT_ME"
    resp = http.get(f"{httpbin_base}/headers",
                    headers={"X-Api-Key": secret_key})
    reflected = secret_key in resp.text
    # httpbin WILL reflect it (that's its job) → this goes red, demonstrating exactly the
    # anti-pattern: an endpoint echoing auth material. On a real API this must stay green.
    assert not reflected, "API key reflected in response body — auth material disclosure"


@pytest.mark.auth_required
@pytest.mark.skip(reason="requires authenticated session setup (token reuse after logout)")
def test_token_invalidated_after_logout(http, reqres_base):
    """A token must stop working once its session is logged out.

    The reqres mock has no real session store to invalidate against, so this needs a
    target with stateful logout. Parked behind the session fixture. The check: capture a
    token, call logout, replay the token, expect 401.
    """
    raise NotImplementedError
