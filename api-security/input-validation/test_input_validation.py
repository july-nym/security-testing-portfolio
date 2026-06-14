"""API input validation — OWASP API4 (Unrestricted Resource Consumption) & robustness.

An API's input boundary is where a lot of bad days start: oversized bodies that exhaust
memory, content-type confusion that routes data into the wrong parser, malformed JSON that
trips an unhandled exception into a stack trace. None of these are exotic — they're the
fuzzing basics every API should survive. httpbin gives us a clean echo target to probe the
HTTP-layer behaviour.
"""

import json

import pytest


def test_oversized_payload_is_bounded(http, httpbin_base):
    """A very large body should be rejected (413) or handled, never crash the server.

    No body-size limit = a single request can pin memory/CPU. We send ~5 MB and assert the
    server responds sanely rather than 5xx-ing. (httpbin accepts large bodies; on a real
    API we'd expect a 413 once a sensible cap is configured.)
    """
    big = "A" * (5 * 1024 * 1024)  # 5 MB
    resp = http.post(f"{httpbin_base}/post", data=big,
                     headers={"Content-Type": "text/plain"})
    assert resp.status_code < 500, (
        f"Oversized payload caused a server error ({resp.status_code}) — add a body cap"
    )


@pytest.mark.parametrize("payload", [
    "robert'); DROP TABLE users;--",   # SQL-ish
    "${jndi:ldap://x/a}",              # Log4Shell-style lookup
    "../../../../etc/passwd",          # path traversal
    "\x00\x01\x02null-byte",           # control/null bytes
])
def test_special_characters_handled_safely(http, httpbin_base, payload):
    """Special-character payloads must be handled without a 5xx.

    We're not asserting the value is rejected (echo APIs legitimately accept arbitrary
    strings) — we're asserting the server doesn't fall over or hand back internals when
    fed hostile characters. A 5xx here means an unhandled parser/encoding path.
    """
    resp = http.post(f"{httpbin_base}/post", json={"q": payload})
    assert resp.status_code < 500, f"Special chars triggered server error: {payload!r}"
    # And no stack-trace markers leaked back.
    assert "Traceback" not in resp.text and "Exception" not in resp.text


def test_content_type_confusion(http, httpbin_base):
    """A JSON body labelled as a different content-type shouldn't be silently mis-parsed.

    Content-type confusion is how data sneaks past validators that only inspect one parser.
    We send JSON bytes under Content-Type: text/plain and assert the server doesn't treat
    it as trusted structured data. (httpbin keeps them separate, which is the correct
    behaviour we're documenting.)
    """
    resp = http.post(f"{httpbin_base}/post",
                     data=json.dumps({"role": "admin"}),
                     headers={"Content-Type": "text/plain"})
    parsed = resp.json()
    # httpbin should surface it as raw data, NOT as a parsed json object.
    assert parsed.get("json") in (None, {}), (
        "Body parsed as JSON despite text/plain content-type — content-type confusion"
    )


def test_malformed_json_returns_clean_error(http, httpbin_base):
    """Broken JSON must yield a clean 4xx, not a 5xx with internals.

    Malformed input is the most basic fuzz case; failing it means an unhandled exception is
    one curly brace away in production.
    """
    resp = http.post(f"{httpbin_base}/post",
                     data="{ \"unterminated\": ",
                     headers={"Content-Type": "application/json"})
    # httpbin tolerates it (200, json=null). A strict API should 400. Either way: never 5xx.
    assert resp.status_code < 500, "Malformed JSON caused a server error"


@pytest.mark.parametrize("value", [
    2**63,            # past signed 64-bit
    -2**63 - 1,
    1e308 * 10,       # inf-ish float
])
def test_numeric_overflow_handled(http, httpbin_base, value):
    """Extreme numeric values must not corrupt state or crash.

    Integer/float overflow can flip flags, bypass bounds checks, or wedge a parser. We
    push values past common 64-bit limits and assert the server stays responsive.
    """
    # json can't encode inf, so stringify the pathological float case.
    body = {"amount": value if value != float("inf") else str(value)}
    try:
        resp = http.post(f"{httpbin_base}/post", json=body)
    except (ValueError, OverflowError):
        pytest.skip("client-side json refused to encode the overflow value (acceptable)")
    assert resp.status_code < 500, f"Numeric overflow value crashed the server: {value}"
