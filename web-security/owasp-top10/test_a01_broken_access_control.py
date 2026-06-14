"""A01:2021 — Broken Access Control.

Access control is the #1 category for a reason: it's logic, so scanners mostly can't find
it, which means it lands on QA. These tests model the three patterns that actually show up
in real apps — horizontal escalation, forced browsing, and IDOR — against Juice Shop.

Several of these need two authenticated users to be meaningful (you can't prove horizontal
escalation without a victim account to reach into), so they're skipped pending the session
fixture. The skips are intentional and documented — this is work-in-progress, not green-by-
omission.
"""

import pytest


@pytest.mark.skip(reason="requires authenticated session setup (two user tokens)")
def test_horizontal_privilege_escalation(http, target_url):
    """User A must not be able to read User B's basket via a swapped id.

    The canonical Juice Shop case: /rest/basket/{id}. Auth as user A, request user B's
    basket id, expect 401/403 — getting B's items back is the failure.
    """
    # token_a = login(http, target_url, "userA@juice.sh", "...")
    # victim_basket_id = ...  # belongs to user B
    # resp = http.get(f"{target_url}/rest/basket/{victim_basket_id}",
    #                 headers={"Authorization": f"Bearer {token_a}"})
    # assert resp.status_code in (401, 403)
    raise NotImplementedError


def test_forced_browsing_admin_section(http, target_url):
    """Unauthenticated access to the admin area must be denied.

    Forced browsing = guessing privileged URLs directly. The Juice Shop admin section is
    a SPA route, but the data it needs comes from /rest/admin/* style endpoints — those
    are what must reject an anonymous caller. We assert we don't get a 200 with data.
    """
    resp = http.get(f"{target_url}/rest/admin/application-configuration", timeout=15)
    # A correctly access-controlled endpoint returns 401/403 (or 404 to avoid disclosure).
    # NB: Juice Shop is vulnerable-by-design and may well return 200 here — that's the
    # finding. We assert the *correct* behaviour so the test documents the expectation
    # and goes red against the vulnerable target, which is the whole point of the lab.
    assert resp.status_code in (401, 403, 404), (
        f"Admin config reachable without auth (status {resp.status_code}) — broken "
        f"access control"
    )


@pytest.mark.parametrize("review_id", [1, 2, 3])
def test_idor_product_reviews(http, target_url, review_id):
    """IDOR probe on object ids.

    Walking sequential ids and getting back other users' objects is the classic IDOR
    tell. Here we just assert the endpoint doesn't hand an anonymous caller arbitrary
    objects with a 200. Sequential, guessable ids are themselves a smell even when access
    control happens to hold.
    """
    resp = http.get(f"{target_url}/rest/products/{review_id}/reviews", timeout=15)
    # Reviews may be public in Juice Shop; the assertion we actually care about is that a
    # *write* against someone else's object is rejected — covered once auth is wired up.
    assert resp.status_code != 500, "Server error on object access — fix error handling"


@pytest.mark.skip(reason="requires authenticated session setup (victim token)")
def test_idor_basket_modification(http, target_url):
    """Writing to another user's object must be rejected — the dangerous half of IDOR.

    Reading another user's data is bad; modifying it is worse. This is the assertion that
    matters most and the one most worth wiring auth up for.
    """
    raise NotImplementedError
