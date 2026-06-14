#!/usr/bin/env python3
"""OWASP ZAP full active scan automation.

Spider + Ajax spider for full coverage, then a full active scan, with progress monitoring
and risk-level filtering of the results.

⚠️  Active scanning sends real attack payloads. Run this ONLY against a target you own —
the local Docker Juice Shop. There is a guard below that refuses non-local targets unless
you pass --i-own-this-target, because "oops I active-scanned the shared demo" is a mistake
you only want to make impossible, not merely unlikely.

Usage:
    python active_scan.py --target http://localhost:3000
"""

import argparse
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "automation" / "zap-python"))
from zap_client import ZapClient, ScanPolicy  # noqa: E402

REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
POLICY_PATH = (
    Path(__file__).resolve().parents[2]
    / "automation" / "zap-python" / "scan_config" / "full_scan.yaml"
)

LOCAL_HOSTS = {"localhost", "127.0.0.1", "juice-shop", "dvwa"}


def _is_local(target: str) -> bool:
    return urlparse(target).hostname in LOCAL_HOSTS


def run_active(target: str, policy: ScanPolicy, risk_filter: str) -> int:
    zap = ZapClient()
    print(f"[active] target={target}  threshold={policy.alert_threshold}")

    zap.new_session("active")
    zap.access_target(target)

    if policy.spider:
        zap.spider(target)
    if policy.ajax_spider:
        # Without this, a SPA like Juice Shop exposes almost no attack surface to the
        # active scanner because the routes are never discovered.
        zap.ajax_spider(target)

    zap.active_scan(target)
    zap.wait_for_passive_scan()

    reports = zap.write_reports(REPORTS_DIR, stem="active")
    print(f"[active] reports: {reports['html']}  {reports['json']}")

    # Results filtering by risk level — for the weekly report we usually only surface
    # the actionable tail (Medium+) and drop the informational noise.
    findings = zap.findings_at_or_above(risk_filter, base_url=target)
    summary = zap.categorize(findings)
    print(f"[active] findings (>= {risk_filter}): {summary}")
    for f in findings:
        print(f"  - [{f.risk}/{f.confidence}] {f.name}  param={f.param}  {f.url}")

    blocking = zap.findings_at_or_above(policy.alert_threshold, base_url=target)
    blocking = [f for f in blocking if f.cwe_id not in policy.ignored_alert_ids]
    if blocking:
        print(f"\n[active] {len(blocking)} finding(s) at/above {policy.alert_threshold}")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ZAP full active scan")
    parser.add_argument("--target", default="http://localhost:3000")
    parser.add_argument("--risk-filter", default="Low",
                        help="Lowest risk level to display in the run summary")
    parser.add_argument("--i-own-this-target", action="store_true",
                        help="Required to active-scan a non-local target")
    args = parser.parse_args()

    if not _is_local(args.target) and not args.i_own_this_target:
        print("REFUSING: active scan against a non-local target without "
              "--i-own-this-target. Active scanning is intrusive and may be illegal "
              "against systems you don't own.", file=sys.stderr)
        return 2

    policy = ScanPolicy.from_yaml(POLICY_PATH)
    return run_active(args.target, policy, args.risk_filter)


if __name__ == "__main__":
    raise SystemExit(main())
