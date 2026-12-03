# Executive Summary: Acme Corp — external web and API assessment

*Prepared by Corvex-RedOps, December 2026. CONFIDENTIAL — Restricted Distribution.*

- **Overall risk:** Critical  |  **Posture score:** 100/100 (higher is worse)
- **Findings:** 10: 2 critical, 2 high, 3 medium, 2 low and 1 informational

## Overview

Priya Raman, Head of Security, Acme Corp (fictional) authorised an assessment of https://shop.acme.example, https://api.acme.example, https://portal.acme.example. Corvex-RedOps orchestrated its native scanning engine — crawler, OWASP check engine, injection fuzzer and out-of-band (OAST) collaborator — against the target and normalised the results into a single, de-duplicated findings model. The assessment identified 10 finding(s), with an overall risk posture rated Critical. By severity: 2 critical, 2 high, 3 medium, 2 low, 1 informational.

## Most severe findings

- **F-001: SQL injection, boolean-based, in the product id parameter** (Critical, CVSS 9.8). Full read (and possibly write) access to the backing database — mass disclosure of records, and, where the DB user has write privileges, tampering or destruction of data.
- **F-002: Default administrator password accepted** (Critical, CVSS 9.1). Weakened security posture that, alone or combined with other findings, can be leveraged by an attacker.
- **F-003: Broken object-level authorisation on order records** (High, CVSS 8.1). Weakened security posture that, alone or combined with other findings, can be leveraged by an attacker.

## Attack chains

- Critical: SQL injection, boolean-based, in the product id parameter → Session cookie without the Secure attribute → Server version disclosed in response headers  (F-001, F-007, F-010)
- Critical: Default administrator password accepted → Strict-Transport-Security header missing  (F-002, F-009)
- High: Broken object-level authorisation on order records → Rate limiting missing on the sign-in endpoint → Stack traces returned in error responses  (F-003, F-005, F-008)

## Findings by OWASP category

| Category | Findings |
|---|---|
| A05:2021 | 4 |
| A03:2021 | 1 |
| A07:2021 | 1 |
| API1:2023 | 1 |
| A06:2021 | 1 |
| API4:2023 | 1 |

## Remediation priorities

- **P0 (critical):** 2
- **P1 (high):** 2
- **P2 (medium and low):** 5

*Confidential — Restricted Distribution*
