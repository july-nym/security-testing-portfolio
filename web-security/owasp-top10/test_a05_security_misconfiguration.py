"""A05:2021 — Security Misconfiguration.

The "death by a thousand small defaults" category: leftover HTTP methods, verbose stack
traces, directory listing, default creds. None of it is clever, all of it is common, and
all of it is cheap to regression-test — which makes it ideal QA territory.
"""

import pytest

# Methods that should generally be disabled on a modern app. TRACE enables Cross-Site
# Tracing; OPTIONS leaking the full method list is reconnaissance gold for an attacker.
RISKY_METHODS = ["TRACE", "TRACK"]


@pytest.mark.parametrize("method", RISKY_METHODS)
def test_dangerous_http_methods_disabled(http, target_url, method):
    """TRACE/TRACK must not be enabled.

    A 405/501 is the pass. A 200 to TRACE means Cross-Site Tracing is on the table.
    """
    resp = http.request(method, target_url, timeout=15)
    assert resp.status_code in (405, 501, 403, 404), (
        f"{method} appears enabled (status {resp.status_code}) — disable it"
    )


def test_no_verbose_error_on_malformed_input(http, target_url):
    """Malformed input must not return a stack trace.

    Verbose errors hand an attacker your framework, versions, file paths, and sometimes
    SQL. We send deliberately broken JSON and assert the response body doesn't leak
    internal markers.
    """
    resp = http.post(
        f"{target_url}/rest/user/login",
        data="{ this is not valid json ",
        headers={"Content-Type": "application/json"},
        timeout=15,
    )
    leak_markers = ("at Object.", "node_modules", "Traceback", "SQLITE_", "/app/",
                    "sequelize", ".js:")
    body = resp.text
    found = [m for m in leak_markers if m in body]
    assert not found, f"Verbose error leaks internals: {found}"


def test_no_directory_listing(http, target_url):
    """Static dirs must not expose an index listing.

    Directory listing turns an asset folder into a free site map. "Index of /ftp" is the
    classic Juice Shop tell.
    """
    resp = http.get(f"{target_url}/ftp/", timeout=15)
    body = resp.text.lower()
    listing = "index of" in body or ("<title>" in body and "ftp" in body and "<a href" in body)
    # Juice Shop intentionally exposes /ftp — so this documents the expectation and goes
    # red against the lab. On a real target it's a genuine regression gate.
    assert not listing, "Directory listing exposed at /ftp/ — disable autoindex"


@pytest.mark.skip(reason="default-credential check needs a per-target credential matrix")
def test_no_default_credentials(http, target_url):
    """Default/leftover credentials must not authenticate.

    Skipped pending a maintained credential matrix (admin/admin, admin/password, etc.) per
    target. Hard-coding a guess list inline ages badly; better to drive it from a fixture
    file that's reviewed. Noted as work-in-progress.
    """
    raise NotImplementedError
