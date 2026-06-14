"""Reusable OWASP ZAP API wrapper.

Everything that talks to ZAP in this repo goes through ZapClient. The point is that
scan scripts stay declarative ("run a baseline, give me the HIGH findings") and the
ZAP-specific plumbing (polling spider %, mapping risk strings to an ordering, writing
reports) lives in one place.

Design notes:
  - We treat ZAP as a long-running daemon (see docker-compose.yml), not something we
    spawn per scan. Spinning ZAP up/down per run is slow and loses passive-scan state.
  - Risk is normalised to an integer ordering so callers can do threshold comparisons
    without string-matching "High"/"Medium" everywhere.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml
from zapv2 import ZAPv2

# ZAP reports risk as text; we need an ordering for threshold comparisons.
# Informational is deliberately 0 so it never trips a gate.
RISK_ORDER = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
}

# How long we'll wait for a spider/scan before giving up. A stuck scan in CI should
# fail loudly, not hang the pipeline for an hour.
SCAN_TIMEOUT_SECONDS = 60 * 20
POLL_INTERVAL_SECONDS = 5


@dataclass
class Finding:
    """A single ZAP alert, normalised down to what we actually report on."""

    name: str
    risk: str
    confidence: str
    url: str
    param: str = ""
    cwe_id: str = ""
    solution: str = ""

    @property
    def finding_severity(self) -> int:
        """Integer ordering for threshold logic. Unknown risk => treat as Medium.

        Defaulting unknown to Medium (not Low) is deliberate: an alert we can't classify
        is more dangerous to silently ignore than to over-report.
        """
        return RISK_ORDER.get(self.risk, RISK_ORDER["Medium"])


@dataclass
class ScanPolicy:
    """Parsed scan_config/*.yaml. Keeps env-specific decisions out of code."""

    name: str
    mode: str  # "passive" | "active"
    alert_threshold: str  # risk level at or above which we fail
    spider: bool = True
    ajax_spider: bool = False
    ignored_alert_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_yaml(cls, path: str | Path) -> "ScanPolicy":
        data = yaml.safe_load(Path(path).read_text())
        return cls(
            name=data["name"],
            mode=data["mode"],
            alert_threshold=data.get("alert_threshold", "High"),
            spider=data.get("spider", True),
            ajax_spider=data.get("ajax_spider", False),
            ignored_alert_ids=[str(i) for i in data.get("ignored_alert_ids", [])],
        )


class ZapClient:
    """Thin, opinionated wrapper around the official ZAPv2 client."""

    def __init__(self, proxy: str | None = None, api_key: str | None = None):
        # Default to the local daemon from docker-compose. API key is read from env so
        # it never gets hard-coded into a committed script.
        proxy = proxy or os.getenv("ZAP_PROXY", "http://localhost:8090")
        self.api_key = api_key or os.getenv("ZAP_API_KEY", "")
        self._zap = ZAPv2(
            apikey=self.api_key,
            proxies={"http": proxy, "https": proxy},
        )

    # -- session -----------------------------------------------------------------

    def new_session(self, name: str = "portfolio-scan") -> None:
        """Start a clean session so findings from a previous run don't leak in."""
        self._zap.core.new_session(name=name, overwrite=True)

    def access_target(self, target: str) -> None:
        """Seed ZAP with the target URL and let passive scanning warm up.

        ZAP only passively scans traffic it has seen, so we have to actually request the
        target before any passive alerts exist.
        """
        self._zap.urlopen(target)
        time.sleep(2)  # give the passive scanner a moment to process the response

    # -- spidering ---------------------------------------------------------------

    def spider(self, target: str) -> None:
        scan_id = self._zap.spider.scan(target)
        self._poll(lambda: int(self._zap.spider.status(scan_id)), label="spider")

    def ajax_spider(self, target: str) -> None:
        """Ajax spider — needed for SPA targets like Juice Shop where a normal spider
        misses most routes because they're rendered client-side."""
        self._zap.ajaxSpider.scan(target)
        deadline = time.time() + SCAN_TIMEOUT_SECONDS
        while self._zap.ajaxSpider.status == "running":
            if time.time() > deadline:
                raise TimeoutError("Ajax spider exceeded timeout")
            time.sleep(POLL_INTERVAL_SECONDS)

    # -- active scan -------------------------------------------------------------

    def active_scan(self, target: str, scan_policy_name: str | None = None) -> None:
        """Run a full active scan. This sends real attack payloads — never point it at
        a target you don't own. Guarded again at the call sites, but worth repeating."""
        scan_id = self._zap.ascan.scan(target, scanpolicyname=scan_policy_name)
        if not str(scan_id).isdigit():
            # ZAP returns an error string instead of a scan id on misconfig.
            raise RuntimeError(f"Active scan failed to start: {scan_id}")
        self._poll(lambda: int(self._zap.ascan.status(scan_id)), label="active scan")

    def wait_for_passive_scan(self) -> None:
        """Block until ZAP's passive scan queue is drained."""
        deadline = time.time() + SCAN_TIMEOUT_SECONDS
        while int(self._zap.pscan.records_to_scan) > 0:
            if time.time() > deadline:
                raise TimeoutError("Passive scan queue did not drain in time")
            time.sleep(POLL_INTERVAL_SECONDS)

    # -- results -----------------------------------------------------------------

    def findings(self, base_url: str | None = None) -> list[Finding]:
        """All alerts as normalised Findings, sorted most-severe first."""
        raw = self._zap.core.alerts(baseurl=base_url)
        results = [
            Finding(
                name=a.get("alert", a.get("name", "unknown")),
                risk=a.get("risk", "Informational"),
                confidence=a.get("confidence", ""),
                url=a.get("url", ""),
                param=a.get("param", ""),
                cwe_id=a.get("cweid", ""),
                solution=a.get("solution", ""),
            )
            for a in raw
        ]
        return sorted(results, key=lambda f: f.finding_severity, reverse=True)

    def findings_at_or_above(
        self, alert_threshold: str, base_url: str | None = None
    ) -> list[Finding]:
        """Findings that meet/exceed the gating threshold. This is what fails a build."""
        cutoff = RISK_ORDER.get(alert_threshold, RISK_ORDER["High"])
        return [f for f in self.findings(base_url) if f.finding_severity >= cutoff]

    @staticmethod
    def categorize(findings: Iterable[Finding]) -> dict[str, int]:
        """Roll findings up into a {risk: count} summary for PR comments / logs."""
        summary = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for f in findings:
            summary[f.risk] = summary.get(f.risk, 0) + 1
        return summary

    # -- reporting ---------------------------------------------------------------

    def write_reports(self, out_dir: str | Path, stem: str = "scan") -> dict[str, Path]:
        """Write both HTML (for humans) and JSON (for tooling/diffing) reports."""
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        html_path = out_dir / f"{stem}.html"
        json_path = out_dir / f"{stem}.json"

        html_path.write_bytes(self._zap.core.htmlreport().encode("utf-8"))
        json_path.write_text(
            json.dumps([f.__dict__ for f in self.findings()], indent=2)
        )
        return {"html": html_path, "json": json_path}

    # -- internals ---------------------------------------------------------------

    def _poll(self, status_fn, label: str) -> None:
        """Generic 0..100 progress poller used by spider and active scan."""
        deadline = time.time() + SCAN_TIMEOUT_SECONDS
        while (pct := status_fn()) < 100:
            if time.time() > deadline:
                raise TimeoutError(f"{label} exceeded {SCAN_TIMEOUT_SECONDS}s timeout")
            print(f"  [{label}] {pct}%")
            time.sleep(POLL_INTERVAL_SECONDS)
        print(f"  [{label}] complete")
