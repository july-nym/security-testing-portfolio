"""API authorization security — OWASP API1 (BOLA) & API5 (BFLA).

# BOLA is consistently the most underrated API vulnerability — it's #1 on the OWASP API
# list for a reason, and almost no scanner finds it because it's pure business logic. If a
# QA org tests one API security thing well, it should be this.

BOLA  = Broken Object Level Authorization — can user A reach user B's *object*?
BFLA  = Broken Function Level Authorization — can a normal user hit an *admin function*?
Plus mass assignment and parameter-tampering privilege escalation.

reqres.in exposes a /users/{id} object collection that's perfect for modelling the BOLA
access pattern, even though the mock itself enforces nothing.
"""

import pytest


@pytest.mark.parametrize("object_id", [1, 2, 23])
def test_bola_object_access_pattern(http, reqres_base, object_id):
    """Model the BOLA probe: sequential, guessable object ids.

    The core BOLA smell is integer object ids you can simply increment. We assert objects
    aren't served with a 200 to an unauthenticated caller. Against the reqres mock (no
    authz at all) the documented expectation is that a real API behind this contract would
    require auth — so this is written as the secure-behaviour assertion.
    """
    resp = http.get(f"{reqres_base}/api/users/{object_id}")
    if resp.status_code == 404:
        pytest.skip(f"object {object_id} not present on mock")
    # The assertion a real API must satisfy: object access requires authorization.
    # reqres returns 200 to anyone → red bar = textbook BOLA demonstration.
    assert resp.status_code in (401, 403), (
        f"User object {object_id} served without authorization (status "
        f"{resp.status_code}) — Broken Object Level Authorization"
    )


def test_bola_uses_unguessable_identifiers(http, reqres_base):
    """Even with authz, sequential ids are a defence-in-depth failure.

    Object ids should be UUIDs/opaque, not 1,2,3. We fetch a couple of objects and assert
    their ids aren't trivially sequential integers. (Belt-and-braces alongside real authz.)
    """
    ids = []
    for i in (1, 2):
        r = http.get(f"{reqres_base}/api/users/{i}")
        if r.status_code == 200:
            ids.append(r.json().get("data", {}).get("id"))
    if len(ids) < 2:
        pytest.skip("not enough objects to assess id scheme")
    sequential = all(isinstance(x, int) for x in ids) and ids == sorted(ids)
    assert not sequential, (
        f"Object ids are sequential integers {ids} — enumerable; prefer opaque UUIDs"
    )


def test_bfla_admin_function_denied_to_anonymous(http, reqres_base):
    """A function-level admin action must reject an unprivileged caller.

    BFLA is about *verbs/functions*, not objects: can anyone call the admin-only endpoint?
    We model a privileged DELETE and assert it isn't simply accepted from an anon caller.
    """
    resp = http.delete(f"{reqres_base}/api/users/2")
    # A real API gates DELETE behind admin authz → expect 401/403. reqres returns 204 to
    # anyone, demonstrating BFLA.
    assert resp.status_code in (401, 403), (
        f"Privileged DELETE accepted from anonymous caller (status {resp.status_code}) "
        f"— Broken Function Level Authorization"
    )


def test_mass_assignment_unexpected_field_ignored(http, reqres_base):
    """The server must not blindly bind client-supplied privileged fields.

    Mass assignment: client POSTs {"name": "...", "isAdmin": true} and a naive ORM binds
    every field, including the one the client should never control. We send a privileged
    field and assert it isn't reflected as accepted state.
    """
    resp = http.post(f"{reqres_base}/api/users",
                     json={"name": "tester", "job": "qa", "role": "admin", "isAdmin": True})
    if resp.status_code not in (200, 201):
        pytest.skip("create endpoint unavailable on mock")
    echoed = resp.json()
    # The privileged fields must not be accepted/echoed as authoritative state. reqres
    # echoes everything you send → red bar, demonstrating the mass-assignment risk.
    assert not echoed.get("isAdmin") and echoed.get("role") != "admin", (
        "Server bound client-supplied privileged field (isAdmin/role) — mass assignment"
    )


@pytest.mark.auth_required
@pytest.mark.skip(reason="requires two real user sessions to prove cross-tenant escalation")
def test_horizontal_privilege_escalation_parameter_tampering(http, reqres_base):
    """Privilege escalation via parameter tampering across two real accounts.

    The definitive BOLA proof — auth as user A, swap the id/tenant param to user B, expect
    403. Needs two provisioned accounts with real tokens, so it's parked behind the
    session fixture rather than faked against the mock.
    """
    raise NotImplementedError
