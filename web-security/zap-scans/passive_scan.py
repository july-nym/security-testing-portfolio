#!/usr/bin/env python3
"""Passive-only ZAP scan — safe for staging / shared environments.

No attack payloads, ever. This just makes ZAP observe traffic and reports on what it can
infer passively: security headers, cookie flags, and information disclosure. Because it's
non-intrusive it's the one scan you can safely run against a staging environment someone
else also depends on.

Usage:
    python passive_scan.py --target https://juice-shop.herokuapp.com
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "automation" / "zap-python"))
from zap_client import ZapClient  # noqa: E402

REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"

# Passive checks we care most about, grouped for a readable summary. ZAP alert names map
# loosely to these buckets via substring match — good enough for a triage summary.
HEADER_ALERTS = (
    "Strict-Transport-Security", "Content Security Policy", "X-Content-Type-Options",
    "Anti-clickjacking", "X-Frame-Options",
)
COOKIE_ALERTS = ("Cookie No HttpOnly", "Cookie Without Secure", "Cookie without SameSite")
DISCLOSURE_ALERTS = (
    "Information Disclosure", "Server Leaks", "Timestamp Disclosure",
    "Private IP Disclosure",
)


def _bucket(name: str) -> str:
    for needle in HEADER_ALERTS:
        if needle.lower() in name.lower():
            return "security-headers"
    for needle in COOKIE_ALERTS:
        if needle.lower() in name.lower():
            return "cookie-flags"
    for needle in DISCLOSURE_ALERTS:
        if needle.lower() in name.lower():
            return "info-disclosure"
    return "other"


def run_passive(target: str) -> int:
    zap = ZapClient()
    print(f"[passive] target={target}  (no active payloads sent)")

    zap.new_session("passive")
    zap.access_target(target)
    # Spider so passive scanning sees more than just the landing page, but no active scan.
    zap.spider(target)
    zap.wait_for_passive_scan()

    reports = zap.write_reports(REPORTS_DIR, stem="passive")
    print(f"[passive] reports: {reports['html']}  {reports['json']}")

    buckets: dict[str, list] = {
        "security-headers": [], "cookie-flags": [], "info-disclosure": [], "other": [],
    }
    for f in zap.findings(base_url=target):
        buckets[_bucket(f.name)].append(f)

    for bucket in ("security-headers", "cookie-flags", "info-disclosure"):
        print(f"\n[passive] {bucket} ({len(buckets[bucket])}):")
        for f in buckets[bucket]:
            print(f"  - [{f.risk}] {f.name}  {f.url}")

    # Passive scan is informational by design — it reports, it doesn't gate. The PR gate
    # lives in baseline_scan.py. Always exit 0 so this is safe to run anywhere.
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ZAP passive-only scan")
    parser.add_argument("--target", default="https://juice-shop.herokuapp.com")
    args = parser.parse_args()
    return run_passive(args.target)


if __name__ == "__main__":
    raise SystemExit(main())
