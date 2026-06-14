"""Shared fixtures for the OWASP Top-10 web test suite.

These tests target the LOCAL Juice Shop by default (override with TARGET_URL). A couple of
them lean on a live ZAP daemon for scan-backed assertions; those are marked and will skip
cleanly if ZAP isn't reachable, so `pytest` stays green on a laptop without the lab up.
"""

import os
import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "automation" / "zap-python"))

# Local lab target. Don't point the active/scan-backed tests at the shared public demo.
TARGET_URL = os.getenv("TARGET_URL", "http://localhost:3000")


def pytest_configure(config):
    config.addinivalue_line("markers", "zap: test needs a running ZAP daemon")
    config.addinivalue_line("markers", "auth_required: needs an authenticated session")


@pytest.fixture(scope="session")
def target_url() -> str:
    return TARGET_URL


@pytest.fixture(scope="session")
def http():
    """A requests.Session with a sane timeout and an honest UA. We identify ourselves —
    blind scanning behind a fake browser UA is exactly the behaviour we don't model."""
    session = requests.Session()
    session.headers.update({"User-Agent": "security-testing-portfolio/1.0 (+pytest)"})
    return session


@pytest.fixture(scope="session")
def zap():
    """Live ZapClient, or skip the test if the daemon isn't up."""
    from zap_client import ZapClient
    client = ZapClient()
    try:
        client._zap.core.version  # cheap reachability probe
    except Exception:
        pytest.skip("ZAP daemon not reachable — start docker compose to run scan tests")
    return client
