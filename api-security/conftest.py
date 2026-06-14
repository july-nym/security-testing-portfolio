"""Shared fixtures for the API security suite.

Targets are public mock APIs — reqres.in (auth/users) and httpbin.org (raw HTTP echo) —
so these tests run anywhere with no local lab. They're written against the *contract* an
API should honour, which means a few will go red against these intentionally-permissive
mocks; that red bar documents the expected secure behaviour.
"""

import os

import pytest
import requests

# reqres.in occasionally gates write endpoints behind a free api key header. Kept here so
# the whole suite reads from one place if it needs adding.
REQRES_BASE = os.getenv("REQRES_BASE", "https://reqres.in")
HTTPBIN_BASE = os.getenv("HTTPBIN_BASE", "https://httpbin.org")


def pytest_configure(config):
    config.addinivalue_line("markers", "auth_required: needs a real authenticated session")
    config.addinivalue_line("markers", "slow: hits the network repeatedly (rate-limit tests)")


@pytest.fixture(scope="session")
def reqres_base() -> str:
    return REQRES_BASE


@pytest.fixture(scope="session")
def httpbin_base() -> str:
    return HTTPBIN_BASE


@pytest.fixture(scope="session")
def http():
    session = requests.Session()
    session.headers.update({"User-Agent": "security-testing-portfolio/1.0 (+pytest)"})
    # A short timeout everywhere — a hung security test is a useless security test.
    session.request = _with_default_timeout(session.request, 15)
    return session


def _with_default_timeout(request_fn, timeout):
    def wrapped(method, url, **kwargs):
        kwargs.setdefault("timeout", timeout)
        return request_fn(method, url, **kwargs)
    return wrapped
