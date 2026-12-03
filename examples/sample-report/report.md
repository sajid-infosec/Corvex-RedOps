# Vulnerability Assessment & Penetration Testing Report
### Acme Corp — external web and API assessment

*Prepared by Corvex-RedOps, December 2026. CONFIDENTIAL — Restricted Distribution.*
*Confidential — Restricted Distribution*

- **Document ID:** CVX-4B403473  |  **Version:** 1.0  |  **Overall risk:** Critical
- **Findings:** 10: 2 critical, 2 high, 3 medium, 2 low and 1 informational

## 1. Executive Summary

Priya Raman, Head of Security, Acme Corp (fictional) authorised an assessment of https://shop.acme.example, https://api.acme.example, https://portal.acme.example. Corvex-RedOps orchestrated its native scanning engine — crawler, OWASP check engine, injection fuzzer and out-of-band (OAST) collaborator — against the target and normalised the results into a single, de-duplicated findings model. The assessment identified 10 finding(s), with an overall risk posture rated Critical. By severity: 2 critical, 2 high, 3 medium, 2 low, 1 informational.

**Most severe findings**

- **F-001 — SQL injection, boolean-based, in the product id parameter** (CVSS 9.8) — User input reaching this parameter is concatenated into a backend SQL query without parameterisation. A crafted value alters the query's logic, allowing an attacker to read, and potentially modify, arbitrary data in the database. Observed: Probe A, true condition.
- **F-002 — Default administrator password accepted** (CVSS 9.1) — The assessment confirmed a security weakness at this location that deviates from secure-design and hardening best practice. Observed: Signed out immediately; no settings viewed.
- **F-003 — Broken object-level authorisation on order records** (CVSS 8.1) — The assessment confirmed a security weakness at this location that deviates from secure-design and hardening best practice. Observed: Two test accounts supplied by Acme.

**Attack chains**

- Critical: SQL injection, boolean-based, in the product id parameter → Session cookie without the Secure attribute → Server version disclosed in response headers  (F-001, F-007, F-010)
- Critical: Default administrator password accepted → Strict-Transport-Security header missing  (F-002, F-009)
- High: Broken object-level authorisation on order records → Rate limiting missing on the sign-in endpoint → Stack traces returned in error responses  (F-003, F-005, F-008)

## 2. Scope

- https://shop.acme.example
- https://api.acme.example
- https://portal.acme.example
- https://blog.acme.example
- mail.acme.example

*Out of scope:* https://payments.acme.example (third-party processor)

## 3. Risk Rating Methodology

| Rating | CVSS | Response SLA |
|---|---|---|
| Critical | 9.0 – 10.0 | Immediate — within 24 hours |
| High | 7.0 – 8.9 | This sprint — within 7 days |
| Medium | 4.0 – 6.9 | Next sprint — within 30 days |
| Low | 0.1 – 3.9 | Backlog — within 90 days |
| Informational | 0.0 | Backlog / next assessment |

## 4. Summary of Findings

| ID | Title | Severity | CVSS | OWASP | CWE | Status |
|---|---|---|---|---|---|---|
| F-001 | SQL injection, boolean-based, in the product id parameter | Critical | 9.8 | A03:2021 | CWE-89 | validated |
| F-002 | Default administrator password accepted | Critical | 9.1 | A07:2021 | CWE-1392 | validated |
| F-003 | Broken object-level authorisation on order records | High | 8.1 | API1:2023 | CWE-639 | validated |
| F-004 | Outdated plugin with a known stored cross-site scripting flaw | High | 7.2 | A06:2021 | CWE-79 | detected |
| F-005 | Rate limiting missing on the sign-in endpoint | Medium | 5.3 | API4:2023 | CWE-307 | validated |
| F-006 | TLS 1.0 and 1.1 still offered | Medium | 5.3 | - | CWE-326 | detected |
| F-007 | Session cookie without the Secure attribute | Medium | 4.3 | A05:2021 | CWE-614 | detected |
| F-008 | Stack traces returned in error responses | Low | 3.7 | A05:2021 | CWE-209 | detected |
| F-009 | Strict-Transport-Security header missing | Low | 3.1 | A05:2021 | CWE-319 | detected |
| F-010 | Server version disclosed in response headers | Informational | 0.0 | A05:2021 | CWE-200 | detected |

## 5. Detailed Findings

### F-001 — SQL injection, boolean-based, in the product id parameter  
**Severity:** Critical  |  **CVSS:** 9.8  |  **CWE-89**  |  **OWASP:** A03:2021
- **Affected:** `GET /products?id=`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Issue.** User input reaching this parameter is concatenated into a backend SQL query without parameterisation. A crafted value alters the query's logic, allowing an attacker to read, and potentially modify, arbitrary data in the database. Observed: Probe A, true condition.

**Impact.** Full read (and possibly write) access to the backing database — mass disclosure of records, and, where the DB user has write privileges, tampering or destruction of data.

**HTTP evidence:**

```
GET /products?id=7%20AND%201=1 -> 200 OK, 18,432 bytes
Probe A, true condition
```

**HTTP evidence:**

```
GET /products?id=7%20AND%201=2 -> 200 OK, 1,204 bytes
Probe B, false condition
```

**Remediation.**
- *Recommended fix:* Use parameterised queries for the product lookup and reject non-numeric ids at the route.
- *Hardening:* Apply least-privilege to the database account and add a WAF rule for common injection patterns.
- *Strategic:* Introduce SAST in CI to catch dynamically-built SQL before deployment.

*References:* CWE-89

### F-002 — Default administrator password accepted  
**Severity:** Critical  |  **CVSS:** 9.1  |  **CWE-1392**  |  **OWASP:** A07:2021
- **Affected:** `/admin/login`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`

**Issue.** The assessment confirmed a security weakness at this location that deviates from secure-design and hardening best practice. Observed: Signed out immediately; no settings viewed.

**Impact.** Weakened security posture that, alone or combined with other findings, can be leveraged by an attacker.

**HTTP evidence:**

```
POST /admin/login (vendor default credentials) -> 302 /admin/dashboard
Signed out immediately; no settings viewed
```

**Remediation.**
- *Recommended fix:* Set a unique administrator password, enforce MFA and restrict /admin to the VPN.

*References:* CWE-1392

### F-003 — Broken object-level authorisation on order records  
**Severity:** High  |  **CVSS:** 8.1  |  **CWE-639**  |  **OWASP:** API1:2023
- **Affected:** `GET /v2/orders/{id}`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`

**Issue.** The assessment confirmed a security weakness at this location that deviates from secure-design and hardening best practice. Observed: Two test accounts supplied by Acme.

**Impact.** Weakened security posture that, alone or combined with other findings, can be leveraged by an attacker.

**HTTP evidence:**

```
GET /v2/orders/10442 as test user B -> 200 OK (order belongs to test user A)
Two test accounts supplied by Acme
```

**Remediation.**
- *Recommended fix:* Check that the order's owner matches the caller on every /v2/orders route.

*References:* CWE-639

### F-004 — Outdated plugin with a known stored cross-site scripting flaw  
**Severity:** High  |  **CVSS:** 7.2  |  **CWE-79**  |  **OWASP:** A06:2021
- **Affected:** `/wp-content/plugins/`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`

**Issue.** Attacker-controlled input is reflected into the response without contextual output encoding, so injected markup and script execute in the victim's browser in the application's origin.

**Impact.** Session hijacking, credential theft, and actions performed as the victim within the application.

**Remediation.**
- *Recommended fix:* Update the plugin to the fixed release, or remove it if it is no longer used.
- *Hardening:* Deploy a strict Content-Security-Policy and set HttpOnly on session cookies.

*References:* CWE-79

### F-005 — Rate limiting missing on the sign-in endpoint  
**Severity:** Medium  |  **CVSS:** 5.3  |  **CWE-307**  |  **OWASP:** API4:2023
- **Affected:** `POST /v2/auth/login`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`

**Issue.** A sensitive operation has no rate limiting or lockout, so it can be brute-forced or abused at machine speed.

**Impact.** Account takeover through brute force, OTP guessing, or resource exhaustion / denial of service.

**Remediation.**
- *Recommended fix:* Limit attempts per account and per address, and slow responses after repeated failures.
- *Hardening:* Introduce CAPTCHA / step-up authentication for sensitive flows.

*References:* CWE-307

### F-006 — TLS 1.0 and 1.1 still offered  
**Severity:** Medium  |  **CVSS:** 5.3  |  **CWE-326**  |  **OWASP:** -
- **Affected:** `443/tcp`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`

**Issue.** The assessment confirmed a security weakness at this location that deviates from secure-design and hardening best practice.

**Impact.** Weakened security posture that, alone or combined with other findings, can be leveraged by an attacker.

**Remediation.**
- *Recommended fix:* Allow TLS 1.2 and 1.3 only.

*References:* CWE-326

### F-007 — Session cookie without the Secure attribute  
**Severity:** Medium  |  **CVSS:** 4.3  |  **CWE-614**  |  **OWASP:** A05:2021
- **Affected:** `Set-Cookie: sid`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`

**Issue.** A session cookie is set without the flags (HttpOnly / Secure / SameSite) that protect it from theft and cross-site misuse.

**Impact.** Session theft via script access or cleartext transmission, leading to account takeover.

**Remediation.**
- *Recommended fix:* Add Secure, HttpOnly and SameSite=Lax to the session cookie.

*References:* CWE-614

### F-008 — Stack traces returned in error responses  
**Severity:** Low  |  **CVSS:** 3.7  |  **CWE-209**  |  **OWASP:** A05:2021
- **Affected:** `POST /v2/cart`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

**Issue.** The application returns verbose errors or stack traces on malformed input, leaking framework, path and dependency details useful to an attacker.

**Impact.** Information that accelerates targeted attacks and reveals the internal technology stack.

**Remediation.**
- *Recommended fix:* Return a generic error body in production and log the detail server-side.

*References:* CWE-209

### F-009 — Strict-Transport-Security header missing  
**Severity:** Low  |  **CVSS:** 3.1  |  **CWE-319**  |  **OWASP:** A05:2021
- **Affected:** `/`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

**Issue.** One or more HTTP security headers that harden the application against common browser-side attacks are missing, weakening defence-in-depth.

**Impact.** Reduced resilience to XSS, clickjacking and downgrade attacks; increases the impact of other findings.

**Remediation.**
- *Recommended fix:* Send Strict-Transport-Security with a max-age of at least one year.

*References:* CWE-319

### F-010 — Server version disclosed in response headers  
**Severity:** Informational  |  **CVSS:** 0.0 (estimated)  |  **CWE-200**  |  **OWASP:** A05:2021
- **Affected:** `Server header`
- **CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N`

**Issue.** The server discloses its product and version in banners/headers, helping an attacker map the stack to known vulnerabilities.

**Impact.** Faster, more targeted exploitation of known component vulnerabilities.

**Remediation.**
- *Recommended fix:* Remove version numbers from the Server header.

*References:* CWE-200

## 6. Remediation Roadmap

**P0 — Critical (24h)**

| ID | Action | SLA |
|---|---|---|
| F-001 | Use parameterised queries for the product lookup and reject non-numeric ids at the route. | Immediate — within 24 hours |
| F-002 | Set a unique administrator password, enforce MFA and restrict /admin to the VPN. | Immediate — within 24 hours |

**P1 — High (this sprint)**

| ID | Action | SLA |
|---|---|---|
| F-003 | Check that the order's owner matches the caller on every /v2/orders route. | This sprint — within 7 days |
| F-004 | Update the plugin to the fixed release, or remove it if it is no longer used. | This sprint — within 7 days |

**P2 — Medium / Low (backlog)**

| ID | Action | SLA |
|---|---|---|
| F-005 | Limit attempts per account and per address, and slow responses after repeated failures. | Next sprint — within 30 days |
| F-006 | Allow TLS 1.2 and 1.3 only. | Next sprint — within 30 days |
| F-007 | Add Secure, HttpOnly and SameSite=Lax to the session cookie. | Next sprint — within 30 days |
| F-008 | Return a generic error body in production and log the detail server-side. | Backlog — within 90 days |
| F-009 | Send Strict-Transport-Security with a max-age of at least one year. | Backlog — within 90 days |

## 7. MITRE ATT&CK Coverage

9 findings across 11 techniques and 5/12 tactics.

| Tactic | Techniques observed |
|---|---|
| Initial Access | T1190 Exploit Public-Facing Application (7), T1078 Valid Accounts (2), T1195 Supply Chain Compromise (1) |
| Execution | T1059 Command and Scripting Interpreter (1), T1059.007 Command and Scripting Interpreter: JavaScript (1), T1203 Exploitation for Client Execution (1) |
| Privilege Escalation | T1068 Exploitation for Privilege Escalation (1) |
| Credential Access | T1110 Brute Force (2), T1556 Modify Authentication Process (1), T1557 Adversary-in-the-Middle (1) |
| Collection | T1213 Data from Information Repositories (4) |

## 8. Attack Path Analysis

Shortest path to impact: **https://shop.acme.example** in 3 step(s). 4 of 4 paths reach impact.

| Entry | Chain | Reaches impact | Severity |
|---|---|---|---|
| https://shop.acme.example | Exploit Public-Facing Application → Command and Scripting Interpreter → Data from Information Repositories | yes | critical |
| https://portal.acme.example | Valid Accounts → Brute Force → Data from Information Repositories | yes | critical |
| https://blog.acme.example | Exploit Public-Facing Application → Command and Scripting Interpreter: JavaScript → Exploitation for Privilege Escalation | yes | high |
| https://api.acme.example | Exploit Public-Facing Application → Brute Force → Data from Information Repositories | yes | high |

## 9. Exploitability & Validation Coverage

Of 10 findings, **2** (20.0%) are auto-validatable by non-destructive checks and **4** were validated in this engagement; **0** have a public exploit but no safe auto-validator and are flagged for authorized manual validation.

| Validation route | Findings |
|---|---|
| Safe auto-validation | 2 |
| Active (authorization-gated) | 0 |
| Manual — public exploit available | 0 |
| Detection-only | 8 |

## 10. Compliance Framework Mapping

9 of 10 findings map to one or more compliance frameworks.

**OWASP Top 10**

| Control | Findings |
|---|---|
| A05:2021: Security Misconfiguration | 4 |
| A03:2021: Injection | 1 |
| API1:2023: Broken Object Level Authorization | 1 |
| A07:2021: Identification and Authentication Failures | 1 |
| A06:2021: Vulnerable and Outdated Components | 1 |
| API4:2023: Unrestricted Resource Consumption | 1 |

**PCI DSS 4.0**

| Control | Findings |
|---|---|
| 2.2 | 4 |
| 6.5.1 | 1 |
| 6.5.8 | 1 |
| 8.2 | 1 |
| 6.2 | 1 |
| 6.5 | 1 |

**ISO/IEC 27001**

| Control | Findings |
|---|---|
| A.14.1.2 | 4 |
| A.14.2.5 | 1 |
| A.9.4.1 | 1 |
| A.9.4.2 | 1 |
| A.12.6.1 | 1 |
| A.12.1.3 | 1 |

**MITRE ATT&CK**

| Control | Findings |
|---|---|
| T1590 | 4 |
| T1190 | 3 |
| T1078 | 1 |
| T1499 | 1 |

## 11. Conclusion

The assessment rated the overall posture Critical, with 4 critical/high finding(s) requiring prompt attention. The most significant risk is the combination of findings into 3 attack chain(s), which a determined attacker could follow end to end. Remediating the Priority 0 and Priority 1 items — and re-testing to confirm closure — will materially reduce the risk posture. A follow-up verification test is recommended within 30 days of remediation, and a full re-assessment within 90 days.

*Prepared by Corvex-RedOps. Document CVX-4B403473, version 1.0. CONFIDENTIAL — Restricted Distribution.*