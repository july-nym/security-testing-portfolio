# Security Testing Portfolio

A practical, automation-first security testing suite built around **OWASP ZAP**, the
**OWASP Top 10 (2021)**, and API security testing. It demonstrates how security testing
is integrated into a QA process and a CI/CD pipeline — not run as a one-off audit.

> Built as a portfolio piece for QA Lead / Senior QA Engineer roles. The focus is on
> *process and repeatability*: every test here is something you can wire into a pipeline
> and run on every pull request, not a screenshot from a manual session.

---

## ⚖️ Scope & Legal Disclaimer

**Everything in this repository targets intentionally vulnerable, publicly-authorized
applications.** No testing is performed against systems we do not own or have explicit
permission to test. Unauthorized scanning is illegal in most jurisdictions (CFAA, Computer
Misuse Act, etc.) regardless of intent.

Authorized targets used here:

| Target | Purpose | Authorization |
|--------|---------|---------------|
| [OWASP Juice Shop](https://juice-shop.herokuapp.com) | Web app / OWASP Top 10 | Vulnerable-by-design, public demo |
| [reqres.in](https://reqres.in) | API auth/authz/input validation | Public mock API for testing |
| [httpbin.org](https://httpbin.org) | HTTP & security header inspection | Public HTTP request/response service |
| DVWA (Docker, local only) | Classic web vulns, offline lab | Self-hosted, localhost only |

The public Juice Shop instance is shared. For active/aggressive scanning, **use the local
Docker target** (`docker-compose.yml`) so you are testing your own instance and not
degrading a shared demo for everyone else.

---

## Architecture: how ZAP fits into CI/CD

```
                          ┌─────────────────────────────┐
   Pull Request  ────────▶│  GitHub Actions             │
                          │  security-scan.yml          │
                          │                             │
                          │  1. spin up target (compose)│
                          │  2. ZAP baseline (passive)  │──┐
                          │  3. parse alerts            │  │
                          │  4. gate: HIGH ⇒ fail build │  │
                          │  5. upload HTML report      │  │
                          │  6. comment summary on PR   │  │
                          └─────────────────────────────┘  │
                                                           │
   Weekly schedule ──────▶  ZAP full active scan ──────────┘
                            (spider + ajax + active)
                            never on every push — too slow/aggressive
```

- **Every PR** gets a fast **passive baseline** scan. It cannot break a target and adds
  ~2 minutes. Findings above the configured `alert_threshold` block the merge.
- **Weekly** (and on-demand) the **full active scan** runs against the local Docker target.
  Active scanning sends real attack payloads, so it never runs against shared/prod targets.

---

## Quick Start (Docker)

Bring up the local lab (Juice Shop + DVWA + ZAP daemon on a shared network):

```bash
docker compose up -d

# Juice Shop  -> http://localhost:3000
# DVWA        -> http://localhost:8080   (login admin/password, then "Create/Reset Database")
# ZAP daemon  -> http://localhost:8090   (API key: see docker-compose.yml)
```

Install the Python tooling:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Run a passive baseline against the local Juice Shop:

```bash
export ZAP_API_KEY=changeme-portfolio-key
python web-security/zap-scans/baseline_scan.py --target http://localhost:3000
```

Run the test suites:

```bash
# Web / OWASP Top 10 (needs ZAP daemon up for the scan-backed tests)
pytest web-security/owasp-top10 -v

# API security (hits reqres.in / httpbin.org — no ZAP needed)
pytest api-security -v -m "not auth_required"
```

---

## Test Categories

### `web-security/`
| Area | What it covers |
|------|----------------|
| `zap-scans/baseline_scan.py` | Passive baseline scan, HTML+JSON report, HIGH-severity gate |
| `zap-scans/active_scan.py` | Full active scan: spider + ajax spider, progress polling, risk filtering |
| `zap-scans/passive_scan.py` | Passive-only — headers, cookie flags, info disclosure (safe for staging) |
| `owasp-top10/` | One pytest module per Top-10 category (A01, A02, A03, A05, A07) |

### `api-security/`
| Area | What it covers |
|------|----------------|
| `authentication/` | JWT validation, `alg:none`, token expiry, key leakage, post-logout reuse |
| `authorization/` | BOLA, BFLA, mass assignment, privilege escalation via parameter tampering |
| `input-validation/` | Oversized payloads, special-char injection, content-type confusion, numeric overflow |
| `headers/` | CORS misconfig, missing security headers, server disclosure, rate limiting |

### `automation/`
| Area | What it covers |
|------|----------------|
| `zap-python/zap_client.py` | Reusable ZAP API wrapper: sessions, scan orchestration, reports, alert categorization |
| `zap-python/scan_config/` | `baseline.yaml`, `full_scan.yaml`, `api_scan.yaml` — environment-specific policies |
| `zap-ci/` | GitHub Actions workflow + custom ZAP Dockerfile |

### `docs/`
- **SECURITY_TESTING_STRATEGY.md** — QA's role in security, shift-left, gating, comms templates
- **OWASP_CHECKLIST.md** — Top 10 (2021), per-item how-to-test, risk matrix
- **FINDINGS_TEMPLATE.md** — disclosure-style finding template + a worked Juice Shop example

---

## Sample Findings

> Reports are generated under `web-security/reports/` and are git-ignored (they contain
> environment-specific data). Screenshots of representative findings:

| | |
|---|---|
| _Baseline scan HTML report_ | `docs/screenshots/baseline-report.png` _(placeholder)_ |
| _BOLA on reqres user object_ | `docs/screenshots/bola-finding.png` _(placeholder)_ |
| _Missing security headers (httpbin)_ | `docs/screenshots/headers-finding.png` _(placeholder)_ |

See [`docs/FINDINGS_TEMPLATE.md`](docs/FINDINGS_TEMPLATE.md) for a fully worked finding.

---

## What This Demonstrates (for hiring managers)

- **Security integrated into the QA process** — these are pipeline gates and regression
  tests, not a separate manual security engagement. Findings fail builds.
- **Working knowledge of the OWASP Top 10** — each category is mapped to concrete,
  automated checks with realistic assertions (and honest `skip`s where auth setup is needed).
- **Automation of security scanning** — ZAP driven entirely from Python/CI, with
  environment-aware scan policies (passive in CI, active on a schedule).
- **Risk-based prioritization** — alert thresholds, severity gating, and a CVSS-driven
  findings template. The strategy doc explains *what to fix first and why*.
- **Lead-level judgement** — knowing when *not* to scan (shared targets, active scans on
  prod), how to communicate findings to dev teams, and how to avoid drowning a team in
  low-value alerts.

---

## Repository Layout

```
security-testing-portfolio/
├── web-security/
│   ├── zap-scans/          # baseline / active / passive scan automation
│   ├── owasp-top10/        # pytest modules per Top-10 category
│   └── reports/            # generated reports (git-ignored)
├── api-security/
│   ├── authentication/
│   ├── authorization/
│   ├── input-validation/
│   └── headers/
├── automation/
│   ├── zap-python/         # reusable ZAP client + scan configs
│   └── zap-ci/             # GitHub Actions workflow + Dockerfile.zap
├── docs/
├── docker-compose.yml
└── README.md
```

---

_Maintained as a portfolio project. Tooling: OWASP ZAP, Python, pytest, Docker, GitHub Actions._
