# Security Findings Template

The template I actually use to write up a finding, plus a worked example. A few opinions
baked in up front, learned the hard way:

- **A finding the developer can't reproduce in two minutes gets ignored.** Repro steps are
  the most important field, not severity. Make them copy-pasteable.
- **Severity is a conversation, not a number.** Put the CVSS vector in, but lead with the
  one-sentence *why*. A raw score with no reasoning gets argued down in standup.
- **Write about the vulnerability, never the developer.** "The endpoint doesn't check
  ownership," not "you forgot authz." Egoless reports get fixed; accusatory ones get
  litigated.
- **One finding per report.** Bundling five issues into one ticket means four of them never
  get fixed. Split them.
- **If you're not sure it's exploitable, say so.** A finding marked "needs confirmation"
  keeps your credibility; an over-claimed "Critical" that turns out to be theoretical burns
  it, and the next real Critical gets ignored.

---

## Template

```markdown
# [SEVERITY] Short, specific title

| Field          | Value                                             |
|----------------|---------------------------------------------------|
| Finding ID     | SEC-YYYY-NNN                                       |
| Severity       | Critical / High / Medium / Low / Informational    |
| CVSS 3.1       | <score> (<vector string>)                          |
| Category       | OWASP A0X:2021 — <name>  ·  CWE-<id>               |
| Affected       | <component / endpoint / URL>                       |
| Status         | Open / Confirmed / Fixed / Accepted-Risk          |
| Reported by    | <name>, QA                                         |
| Date           | YYYY-MM-DD                                         |

## Summary
One or two sentences: what the vulnerability is and where. No build-up.

## Impact
What an attacker actually achieves. Be concrete — "read any user's order history and PII",
not "may lead to information disclosure". Tie it to data/users/money the business cares about.

## Reproduction Steps
Numbered, copy-pasteable, assume nothing. Include the exact request.

1. ...
2. ...
   ```bash
   curl -i ...
   ```
3. Observe: ...

## Evidence
Request/response excerpts, screenshots, scan output. Redact real secrets/PII.

## Remediation
The specific fix — ideally the framework's built-in control, not a hand-rolled one.
Include a "how to verify the fix" line so the dev knows when they're done.

## References
- OWASP: <link>
- CWE-<id>: <link>
```

---

## Worked Example — filled-in finding (OWASP Juice Shop)

```markdown
# [HIGH] Broken Access Control — basket contents readable across users (IDOR)

| Field          | Value                                                          |
|----------------|----------------------------------------------------------------|
| Finding ID     | SEC-2026-014                                                   |
| Severity       | High                                                           |
| CVSS 3.1       | 7.7 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N)                       |
| Category       | OWASP A01:2021 — Broken Access Control  ·  CWE-639             |
| Affected       | GET /rest/basket/{id}  (juice-shop, local lab instance)        |
| Status         | Confirmed                                                      |
| Reported by    | J. Jackalz, QA                                                 |
| Date           | 2026-06-14                                                     |

## Summary
The basket endpoint returns a basket's full contents based solely on the `{id}` in the URL
and does not verify that the basket belongs to the authenticated caller. Any logged-in user
can read any other user's basket by changing the id.

## Impact
A low-privilege authenticated user can enumerate sequential basket ids (1, 2, 3, …) and read
other customers' basket contents — products, quantities, and by extension purchasing intent.
This is a cross-tenant confidentiality breach over customer data. With ~no rate limiting on
the endpoint, the entire basket table is harvestable in minutes. Scope is "Changed" in CVSS
terms because the authorization boundary between user accounts is crossed.

## Reproduction Steps
1. Register/log in as user A and capture the bearer token.
2. Note your own basket id from `GET /rest/basket/` (e.g. `6`).
3. Request a *different* basket id you do not own:
   ```bash
   curl -i 'http://localhost:3000/rest/basket/1' \
        -H 'Authorization: Bearer <USER_A_TOKEN>'
   ```
4. Observe: HTTP 200 with the full JSON contents of basket `1`, which belongs to another
   user. Expected behaviour is `401`/`403`.

## Evidence
```
HTTP/1.1 200 OK
Content-Type: application/json
{ "status": "success",
  "data": { "id": 1, "Products": [ { "name": "Apple Juice (1000ml)", "quantity": 3 }, ... ] } }
```
Automated regression for this exact class lives in
`web-security/owasp-top10/test_a01_broken_access_control.py::test_idor_basket_modification`
(currently skipped pending the authenticated-session fixture — the read variant is covered).

## Remediation
Enforce object ownership server-side: derive the basket from the authenticated user's
session/token, or verify `basket.userId == session.userId` before returning it. Do not trust
the client-supplied id as an authorization decision. Return `403` (or `404` to avoid
confirming existence) on mismatch.

**Verify the fix:** repeat step 3 with another user's id and confirm a `403`/`404`; confirm
your *own* basket still returns `200`.

## References
- OWASP A01:2021 — Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP API1:2023 — Broken Object Level Authorization (BOLA)
- CWE-639: Authorization Bypass Through User-Controlled Key — https://cwe.mitre.org/data/definitions/639.html
```

---

### Severity quick-reference

Rough CVSS bands we map to, so "High" means the same thing across reports:

| Severity | CVSS 3.1 | Rule of thumb |
|----------|----------|---------------|
| Critical | 9.0–10.0 | Unauth RCE, full account takeover at scale, mass data exposure |
| High | 7.0–8.9 | Cross-user data access, auth bypass, stored XSS in a real context |
| Medium | 4.0–6.9 | Reflected XSS, missing rate limiting on a sensitive flow, CSRF |
| Low | 0.1–3.9 | Missing security headers, verbose errors, cookie flag gaps |
| Informational | 0.0 | Best-practice notes, no direct attacker benefit |

When in doubt, rate on **realistic exploitability against this app**, not the worst case the
CVE was written for. The matrix in [`OWASP_CHECKLIST.md`](OWASP_CHECKLIST.md) is the tie-breaker.
