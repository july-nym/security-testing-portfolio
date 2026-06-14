"""A07:2021 — Identification & Authentication Failures.

Brute-force resistance, account lockout, session-token entropy, and password-reset
hardening. Some of this is observable anonymously (token entropy, rate limiting); some
needs a real account and is honestly skipped until the session fixture lands.
"""

import math
import re
from collections import Counter

import pytest


def _shannon_entropy_bits(token: str) -> float:
    """Shannon entropy of the token string, in bits per character × length.

    A crude-but-useful proxy: predictable/short tokens (sequential ids, low charset)
    score low; a proper random session id scores high. Not a substitute for knowing the
    generation algorithm, but a good regression tripwire if entropy suddenly drops.
    """
    if not token:
        return 0.0
    counts = Counter(token)
    length = len(token)
    per_char = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return per_char * length


def test_login_rate_limiting(http, target_url):
    """Repeated failed logins should eventually be throttled or blocked.

    No lockout/throttle = unlimited online password guessing. We fire a burst of bad
    logins and look for the app changing its behaviour (429, or a lockout message).
    """
    statuses = []
    for _ in range(12):
        r = http.post(
            f"{target_url}/rest/user/login",
            json={"email": "victim@juice.sh", "password": "wrong"},
            timeout=15,
        )
        statuses.append(r.status_code)

    throttled = any(s == 429 for s in statuses)
    # Juice Shop has no brute-force protection by design, so this is EXPECTED to fail in
    # the lab — that red bar is the finding. On a real app it's the regression gate.
    assert throttled, (
        "No rate limiting after 12 rapid failed logins — brute force is unconstrained"
    )


def test_session_token_entropy(http, target_url):
    """Session/auth tokens must look high-entropy, not guessable.

    We grab a token from a (failed-but-token-issuing) flow or cookie and assert it clears
    a minimum entropy bar. Low entropy => predictable sessions => session hijacking.
    """
    resp = http.get(target_url, timeout=15)
    set_cookie = resp.headers.get("Set-Cookie", "")
    m = re.search(r"=([A-Za-z0-9._\-]{16,})", set_cookie)
    if not m:
        pytest.skip("no token-like cookie to measure on this target")

    token = m.group(1)
    bits = _shannon_entropy_bits(token)
    # ~80 bits is a reasonable floor for a session token. Tune per app, but a sudden drop
    # below this is exactly the kind of silent regression this test exists to catch.
    assert bits >= 80, f"Session token entropy too low (~{bits:.0f} bits): {token[:8]}…"


@pytest.mark.skip(reason="requires authenticated session setup (lockout needs a real account)")
def test_account_lockout_mechanism(http, target_url):
    """After N failures the account should lock and stay locked briefly.

    Distinct from rate limiting: this is per-account, not per-IP. Needs a disposable real
    account to exercise without locking out a shared test user, so it's parked behind the
    session fixture.
    """
    raise NotImplementedError


@pytest.mark.skip(reason="requires email-capture infra to validate reset-token flow")
def test_password_reset_flow_security(http, target_url):
    """Password-reset tokens must be single-use, expiring, and unguessable.

    Validating this properly means capturing the reset email and replaying the token —
    needs a mailbox sink (e.g. MailHog) in the lab. Documented as the next infra piece.
    """
    raise NotImplementedError
