# Security Testing Strategy

How security testing is owned, scoped, and operated inside a QA function — written from the
perspective of a QA Lead who has to make this work in a real delivery org, not a security
team running a quarterly audit.

---

## 1. The role of QA in security testing (vs a dedicated security team)

These are different jobs and conflating them is how orgs end up with neither done well.

| | **QA / QA Lead** | **Dedicated AppSec / Security team** |
|---|---|---|
| Cadence | Every PR, every release | Periodic deep assessments, pentests |
| Depth | Broad, automated, repeatable | Deep, manual, creative, adversarial |
| Goal | *Prevent regressions* of known issue classes | *Discover* novel/complex vulnerabilities |
| Typical finds | Missing headers, weak auth config, injection on new endpoints, IDOR regressions | Chained exploits, business-logic abuse, infra weaknesses |
| Tooling | ZAP baseline in CI, targeted pytest checks | Burp Pro, manual review, custom tooling, threat modelling |

**QA's job is to make the easy 80% of security a solved, automated, non-recurring problem**
so the security team's scarce time goes to the hard 20% only humans find. If AppSec is
re-finding missing `X-Content-Type-Options` on every engagement, QA has failed to do its
part.

What QA should **not** try to own: deep manual exploitation, threat modelling of new
architectures, red-team engagements. Know the boundary and escalate across it.

---

## 2. Shift-left security

"Shift left" is overused, so concretely, here's where security lives across the lifecycle
and who holds it:

```
 Design ──────► Code ──────► PR ──────► Merge ──────► Release ──────► Prod
   │              │           │           │              │              │
threat model   SAST/secret  ZAP         dependency     full active   continuous
(AppSec-led,   scanning     baseline    scan + gate    scan          passive
 QA informs    (pre-commit  (this repo) (this repo)    (scheduled)   monitoring
 test cases)   hooks)                                                (AppSec/SRE)
```

QA's biggest leverage is at **PR time**: the cheapest moment to catch a regression is before
it merges, while the author still has the context in their head. A finding caught in a PR
costs minutes; the same finding in prod costs an incident.

Principles I hold the team to:
- **Every new endpoint gets an authz test before it ships.** Access control is logic; it
  must be tested as logic, not scanned for.
- **Security gates run on the same pipeline as functional tests** — no separate, ignorable
  "security build" that everyone learns to skip.
- **Fail safe on tooling.** Defaults are passive/baseline. Aggression is opt-in.

---

## 3. Passive vs active scanning — when to use which

This is the decision people get wrong most often, so it gets its own section.

| | **Passive** | **Active** |
|---|---|---|
| What it does | Observes existing traffic, infers issues | Sends crafted attack payloads |
| Can it break the target? | No | Yes — can corrupt data, trigger jobs, DoS |
| Speed | Fast (minutes) | Slow (tens of minutes) |
| Safe against shared/staging/prod? | Yes | **No — owned/throwaway targets only** |
| Where it runs here | Every PR, any environment | Weekly schedule, local Docker only |

Rules of thumb:
- **If you don't own it, passive only.** Full stop. Active scanning a system you don't own
  is at best a production incident and at worst a crime.
- **Active scans get a disposable target.** In this repo that's an ephemeral Juice Shop
  container spun up per CI run, torn down after.
- **Never active-scan on the PR path.** It's too slow and too aggressive to gate merges on.

The codebase enforces this: `active_scan.py` refuses any non-local target without an
explicit `--i-own-this-target` flag, and the CI workflow only runs the active scan on a
schedule, never on `pull_request`.

---

## 4. Prioritising findings by risk

A scanner will happily hand you 200 findings. A team can act on maybe 5 this sprint. The
Lead's job is turning the former into the latter without dropping anything that matters.

**The triage order I use:**

1. **Exploitability × Impact, not raw severity.** A "Medium" IDOR exposing real customer
   PII outranks a "High" finding on an internal admin tool behind VPN with no data.
2. **Is it reachable?** A vuln in a code path no user can hit is a backlog item, not a fire.
3. **Is it a regression or net-new?** A regression of something we already fixed jumps the
   queue — it means a control silently broke.
4. **Cost to fix vs cost to leave.** Missing security headers: one line of config, do it
   now. A rearchitecture of the auth model: plan it, don't panic-patch it.

**What gates the build vs what goes on the backlog:**
- **Blocks merge:** any HIGH severity, any regression of a previously-fixed issue, any new
  auth/authz gap on a changed endpoint.
- **Backlog (tracked, time-boxed):** Medium/Low passive findings — headers, cookie flags,
  verbose errors. Real, but they don't justify blocking a feature. They get an SLA, not a
  red build.

The fastest way to get a team to ignore security tooling is to block their merges on
informational noise. Gate hard on what matters; track the rest honestly.

---

## 5. Integrating security gates into CI/CD

Concrete shape of the gate (implemented in `automation/zap-ci/`):

- **On every PR:** ephemeral target → ZAP **passive baseline** → parse alerts → **fail only
  on HIGH** → upload HTML report as an artifact → auto-comment a severity summary on the PR.
- **Accepted findings live in-repo** (`.zap/baseline-rules.tsv`). Suppressing an alert is a
  reviewed code change in a diff, never a silent runtime flag. This is the single most
  important governance detail: you must be able to answer "who decided to ignore this, and
  when" from `git blame`.
- **Weekly:** full **active** scan against the throwaway target, report archived. Findings
  feed the backlog, not the merge gate.

Anti-patterns I actively design against:
- A "security stage" that's `continue-on-error: true` — i.e. theatre.
- Gating on total alert *count* (encourages suppression) instead of *severity*.
- Running active scans on shared environments because "it's just staging."

---

## 6. Communicating findings to the dev team

How you report determines whether anything gets fixed. A finding the developer can't
reproduce in two minutes will sit untouched. Template I use for handing a finding to a dev:

> **What:** One sentence — the vulnerability and where.
> **Impact:** What an attacker actually gets. Concrete, not "could lead to compromise."
> **Reproduce:** Exact request/steps. Copy-pasteable. The dev should repro it in <2 min.
> **Severity:** Rating + the one-line *why* (CVSS vector if it's going in a report).
> **Fix:** A specific, actionable recommendation — ideally the framework's built-in control.
> **References:** OWASP/CWE link so they can self-serve the background.

Tone matters at Lead level: report the **finding, not the person**. "The `/basket/{id}`
endpoint doesn't check ownership" lands; "you forgot to add authz" starts a fight. Pair the
critical ones — walk the developer through the repro live; they fix it faster and learn the
class of bug, so you stop seeing it.

Full disclosure-style template with a worked example: see
[`FINDINGS_TEMPLATE.md`](FINDINGS_TEMPLATE.md).

---

## 7. Known gaps & roadmap

Being honest about what this strategy doesn't yet cover (a Lead names the gaps):

- **TLS/cipher inspection** isn't wired in — needs `sslyze`/`testssl.sh` (see the skipped
  test in `test_a02_cryptographic_failures.py`).
- **Authenticated scanning** — the highest-value web/API tests need a session-setup fixture
  (several tests are honestly `@pytest.mark.skip`'d pending it). This is the top priority.
- **SAST / secret scanning** at commit time is assumed but lives outside this repo.
- **Password-reset & account-lockout** tests need a mailbox sink (MailHog) in the lab.
