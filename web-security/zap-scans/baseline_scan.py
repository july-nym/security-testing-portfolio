#!/usr/bin/env python3
"""OWASP ZAP baseline (passive) scan automation.

This is the scan that runs on every PR. It spiders the target, lets the passive scanner
drain, writes HTML + JSON reports, and exits non-zero if anything at/above the configured
alert_threshold is found — which is what makes it a CI gate rather than just a report.

Usage:
    export ZAP_API_KEY=changeme-portfolio-key
    python baseline_scan.py --target http://localhost:3000

Default target is the LOCAL Juice Shop. The public herokuapp instance is fine to point at
for a passive baseline (passive can't hurt it), but prefer local for reproducibility.
"""

import argparse
import sys
from pathlib import Path

# Make the shared client importable regardless of where this is invoked from.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "automation" / "zap-python"))
from zap_client import ZapClient, ScanPolicy  # noqa: E402

REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
POLICY_PATH = (
    Path(__file__).resolve().parents[2]
    / "automation" / "zap-python" / "scan_config" / "baseline.yaml"
)


def run_baseline(target: str, policy: ScanPolicy) -> int:
    zap = ZapClient()
    print(f"[baseline] target={target}  threshold={policy.alert_threshold}")

    zap.new_session("baseline")
    zap.access_target(target)

    if policy.spider:
        zap.spider(target)
    # Passive baseline deliberately skips the ajax spider — see baseline.yaml.

    zap.wait_for_passive_scan()

    reports = zap.write_reports(REPORTS_DIR, stem="baseline")
    print(f"[baseline] reports: {reports['html']}  {reports['json']}")

    summary = zap.categorize(zap.findings(base_url=target))
    print(f"[baseline] findings: {summary}")

    blocking = zap.findings_at_or_above(policy.alert_threshold, base_url=target)
    # Suppress alerts we've explicitly triaged and accepted.
    blocking = [f for f in blocking if f.cwe_id not in policy.ignored_alert_ids]

    if blocking:
        print(f"\n[baseline] GATE FAILED — {len(blocking)} finding(s) "
              f"at/above {policy.alert_threshold}:")
        for f in blocking:
            print(f"  - [{f.risk}] {f.name}  ({f.url})")
        return 1

    print(f"\n[baseline] GATE PASSED — nothing at/above {policy.alert_threshold}.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ZAP passive baseline scan")
    parser.add_argument("--target", default="http://localhost:3000",
                        help="URL to scan (default: local Juice Shop)")
    parser.add_argument("--threshold", default=None,
                        help="Override alert_threshold from baseline.yaml")
    args = parser.parse_args()

    policy = ScanPolicy.from_yaml(POLICY_PATH)
    if args.threshold:
        # Per-environment override: e.g. tighten to Medium in a hardened staging env.
        policy.alert_threshold = args.threshold

    return run_baseline(args.target, policy)


if __name__ == "__main__":
    raise SystemExit(main())
