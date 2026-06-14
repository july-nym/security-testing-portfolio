# OWASP Top 10 (2021) — Testing Checklist

A working checklist mapping each OWASP Top 10 (2021) category to **what to test, how to test
it, and which tool** does the job in this repo. The intent is that a QA engineer can pick up
any category and know exactly what coverage looks like — and where the honest gaps are.

Coverage legend: ✅ automated here · 🟡 partial / smoke-test only · ⛔ documented gap

---

## Risk Rating Matrix

We rate findings on **Likelihood × Impact**, then sanity-check against the CVSS score. The
matrix is what turns "the scanner says Medium" into "fix this sprint / next quarter / never."

| | **Low Impact** | **Medium Impact** | **High Impact** |
|---|---|---|---|
| **High Likelihood** | Medium | High | **Critical** |
| **Medium Likelihood** | Low | Medium | High |
| **Low Likelihood** | Low | Low | Medium |

- **Likelihood** = how easy/discoverable the attack is (anonymous + one request = high).
- **Impact** = what the attacker gains (PII, account takeover, RCE = high).
- Critical/High → gate the build. Medium → backlog with SLA. Low → backlog, best-effort.

---

## A01:2021 — Broken Access Control ✅
*The #1 risk. Logic-based, so scanners miss it — this is where QA earns its seat.*

| Test | How | Tool |
|------|-----|------|
| Horizontal privilege escalation | Auth as user A, request user B's object, expect 401/403 | pytest (🟡 skip pending auth fixture) |
| Forced browsing | Hit privileged URLs/endpoints unauthenticated | `test_a01` ✅ |
| IDOR | Increment object ids, attempt cross-user read **and write** | `test_a01` ✅/🟡 |
| Vertical escalation (user→admin) | Call admin functions as a normal user | pytest (BFLA, API suite) |

**Remediation:** deny-by-default; enforce ownership server-side on every object access;
prefer opaque/UUID identifiers over sequential ints.

## A02:2021 — Cryptographic Failures ✅
| Test | How | Tool |
|------|-----|------|
| Secrets in URL params | Inspect redirects/links for tokens/passwords | `test_a02` ✅ |
| HTTPS enforcement / HSTS | Request over HTTP, expect redirect or HSTS | `test_a02` ✅ |
| Cookie Secure/HttpOnly flags | Inspect `Set-Cookie` | `test_a02` ✅ |
| Weak cipher suites | TLS handshake inspection | ⛔ needs sslyze/testssl (skipped) |

**Remediation:** TLS everywhere + HSTS preload; never put secrets in URLs; `Secure`,
`HttpOnly`, `SameSite` on session cookies; modern cipher suites only.

## A03:2021 — Injection ✅
| Test | How | Tool |
|------|-----|------|
| SQL injection | Auth-bypass payload on login; ZAP active fuzzing | `test_a03` ✅ + ZAP |
| Reflected/Stored XSS | Payload probes + ZAP active scan | `test_a03` ✅ + ZAP |
| Command injection | Fuzz shell-exec sinks with `; id` | ⛔ no sink on Juice Shop (skipped) |

**Remediation:** parameterised queries / ORM bindings; context-aware output encoding;
strict allow-list input validation; never shell out with user input.

## A04:2021 — Insecure Design 🟡
*A category, not a bug — about missing controls by design. Tested via threat-model-derived
abuse cases, not a scanner.*

| Test | How | Tool |
|------|-----|------|
| Business-logic abuse | Abuse cases from threat modelling (e.g. negative-quantity orders) | Manual + targeted pytest |
| Missing rate limits on sensitive flows | Burst the flow, expect throttling | API suite (rate limiting) |

**Remediation:** threat model new features; codify abuse cases as tests; design controls in,
don't bolt them on. *(Mostly an AppSec-led activity QA supports.)*

## A05:2021 — Security Misconfiguration ✅
| Test | How | Tool |
|------|-----|------|
| Dangerous HTTP methods (TRACE/TRACK) | Send the method, expect 405/501 | `test_a05` ✅ |
| Verbose error messages | Malformed input, scan body for stack traces | `test_a05` ✅ |
| Directory listing | Request known dirs (`/ftp/`), check for index | `test_a05` ✅ |
| Default credentials | Try known default creds | 🟡 needs credential matrix (skipped) |
| Missing security headers | Inspect response headers | API headers suite + ZAP passive |

**Remediation:** harden defaults; disable unused methods/features; generic error pages;
add the security-header baseline; remove default accounts.

## A06:2021 — Vulnerable & Outdated Components 🟡
| Test | How | Tool |
|------|-----|------|
| Known-vuln dependencies | SCA / dependency scan | 🟡 `dependency-scan` job (CI, out-of-repo SBOM) |
| Outdated server software | Banner/version disclosure check | API headers suite ✅ |

**Remediation:** SCA in CI (Dependabot/Snyk/OWASP Dependency-Check); patch SLAs; remove
unused dependencies. *Vulnerable components are the most common real-world breach vector —
don't let the "boring" rating fool you.*

## A07:2021 — Identification & Authentication Failures ✅
| Test | How | Tool |
|------|-----|------|
| Brute-force / rate limiting | Burst failed logins, expect 429/lockout | `test_a07` ✅ |
| Account lockout | Per-account lock after N fails | 🟡 needs auth fixture (skipped) |
| Session token entropy | Measure token entropy | `test_a07` ✅ |
| Password-reset flow | Token single-use/expiry/unguessable | ⛔ needs mailbox sink (skipped) |

**Remediation:** rate-limit + lockout; high-entropy session ids; MFA; secure, expiring,
single-use reset tokens; check passwords against breach lists.

## A08:2021 — Software & Data Integrity Failures 🟡
| Test | How | Tool |
|------|-----|------|
| Insecure deserialization | Hostile serialized payloads on deserializing endpoints | Manual / targeted |
| Unsigned update/CI integrity | Verify artifact signing in pipeline | CI policy review |

**Remediation:** sign & verify artifacts; pin dependencies + checksums; avoid native
deserialization of untrusted data. *(Partially covered; mostly a pipeline-governance item.)*

## A09:2021 — Security Logging & Monitoring Failures 🟡
| Test | How | Tool |
|------|-----|------|
| Auth events logged | Confirm failed logins/lockouts are logged & alertable | Log review |
| No sensitive data in logs | Grep logs for tokens/PII | Log review |

**Remediation:** log security-relevant events with enough context to investigate; ship to a
monitored sink; alert on auth anomalies; never log secrets. *Hard to assert from outside —
verified via log inspection, not black-box tests.*

## A10:2021 — Server-Side Request Forgery (SSRF) ⛔
| Test | How | Tool |
|------|-----|------|
| SSRF on URL-fetching features | Point a fetch param at internal/metadata endpoints | ⛔ no SSRF sink on current targets |

**Remediation:** allow-list outbound destinations; block internal/metadata IP ranges;
disable unused URL schemes. *Documented gap — none of the authorized targets expose a clean
SSRF sink to test against safely.*

---

### Coverage summary

| Category | Status |
|----------|--------|
| A01 Broken Access Control | ✅ (auth-gated tests skipped pending fixture) |
| A02 Cryptographic Failures | ✅ (TLS cipher check is a gap) |
| A03 Injection | ✅ |
| A04 Insecure Design | 🟡 manual / abuse-case driven |
| A05 Security Misconfiguration | ✅ |
| A06 Vulnerable Components | 🟡 SCA out-of-repo |
| A07 Auth Failures | ✅ (lockout/reset skipped pending infra) |
| A08 Integrity Failures | 🟡 pipeline governance |
| A09 Logging/Monitoring | 🟡 log review |
| A10 SSRF | ⛔ no safe sink on authorized targets |

The skips and gaps are deliberate and documented — see
[`SECURITY_TESTING_STRATEGY.md`](SECURITY_TESTING_STRATEGY.md) §7 for the roadmap.
