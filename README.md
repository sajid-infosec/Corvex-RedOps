<div align="center">

# 🛡️ Corvex-RedOps

### One platform for Vulnerability Assessment **and** Penetration Testing — every asset, one engine, client-ready in minutes.

*Web · API · Mobile · Desktop · Infrastructure · Network devices · Firewalls · Hardening · WordPress · Active Directory · Code · Containers · Cloud — discovered, actively tested, **safely validated**, threat-prioritized, correlated, and reported. Self-hosted. AI-assisted. Zero licensing cost.*

<br/>

![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
[![CI](https://github.com/sajid-infosec/corvex-redops/actions/workflows/ci.yml/badge.svg)](https://github.com/sajid-infosec/corvex-redops/actions/workflows/ci.yml)
![Scan templates](https://img.shields.io/badge/scan%20templates-10%20%2B%208%20Premium-0ea5e9.svg)
<br/>
![Self-hosted](https://img.shields.io/badge/self--hosted-air--gappable-0aa.svg)
![AI](https://img.shields.io/badge/AI-local%20%26%20private-0ea5e9.svg)
![Prioritization](https://img.shields.io/badge/prioritization-EPSS%20%2B%20CISA%20KEV-ff6633.svg)
![OWASP](https://img.shields.io/badge/OWASP-Top10%20%2F%20API%20%2F%20WSTG%20%2F%20MASVS-brightgreen.svg)
![Cost](https://img.shields.io/badge/licensing%20cost-%240-success.svg)

[Why Corvex-RedOps](#-why-corvex-redops) · [vs Commercial Tools](#-how-corvex-redops-compares) · [Features](#-features) · [Editions](#-editions--community-vs-premium) · [Screens](#-screens--samples) · [Install](#-installation) · [Quick Start](#-quick-start) · [API](#-rest-api-reference)

<br/>

<img src="docs/img/overview.png" alt="The Corvex-RedOps console Overview: how many open findings are proven, and what to do next" width="90%"/>

</div>

---

> **Replaces two product categories with one.** Enterprise vulnerability-management suites *find* but don't exploit; exploitation frameworks *exploit* but don't do continuous assessment, prioritization or reporting. Corvex-RedOps does **both** — and adds transparent, exploit-aware prioritization (EPSS + CISA KEV) that the enterprise tools charge for and keep opaque. See the full [**comparison →**](docs/COMPETITIVE.md)

---

> ⚠️ **Authorized use only.** Corvex-RedOps performs active security testing, including safe, non-destructive exploit validation. Use it **only** against systems you own or are explicitly authorized to test. Scope enforcement, a safe-mode governor, and a full audit trail are **core, built-in features**. See [Legal & Ethics](docs/LEGAL_AND_ETHICS.md).

---

## 📖 Table of Contents

- [What is Corvex-RedOps?](#-what-is-corvex-redops)
- [Why Corvex-RedOps](#-why-corvex-redops)
- [How Corvex-RedOps compares](#-how-corvex-redops-compares)
- [Features](#-features)
- [Editions & Premium](#-editions--community-vs-premium)
- [Threat-informed prioritization](#-threat-informed-prioritization)
- [Asset Coverage](#-asset-coverage)
- [Attack-surface crawler](#-attack-surface-crawler)
- [Proxy-history import](#-proxy-history-import)
- [Out-of-band detection (OAST)](#-out-of-band-detection-oast)
- [Native OWASP active checks](#-native-owasp-active-checks-vapt-depth)
- [OWASP coverage checklist](#-owasp-coverage-checklist)
- [AI layer (self-hosted)](#-ai-layer-optional-self-hosted)
- [How It Works](#-how-it-works)
- [Screens & Samples](#-screens--samples)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Deployment](#-deployment)
- [User Manual](#-user-manual)
  - [1. Scope files](#1-scope-files)
  - [2. CLI reference](#2-cli-reference)
  - [3. Scanning each asset type](#3-scanning-each-asset-type)
  - [4. Uploading apps & configs](#4-uploading-apps--configs)
  - [5. Reports](#5-reports)
  - [6. Continuous scanning & scheduling](#6-continuous-scanning--scheduling)
  - [7. Authentication, tenants & RBAC](#7-authentication-tenants--rbac)
  - [8. Configuration](#8-configuration)
- [REST API Reference](#-rest-api-reference)
- [Safety, Authorization & Legal](#-safety-authorization--legal)
- [Development & Testing](#-development--testing)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🔍 What is Corvex-RedOps?

Security teams run VAPT with a sprawl of disconnected point tools — each with its own output format and no shared model. The result is hours of glue work, false-positive overload, inconsistent methodology, and reporting that takes as long as the testing.

**Corvex-RedOps unifies the entire VAPT lifecycle into one workflow-driven platform.** It orchestrates best-in-class tools behind a single engine, normalizes their output into one findings model, **safely validates** whether findings are actually exploitable, prioritizes by risk, correlates issues into attack chains, and produces **client-ready reports** — HTML, Markdown, PDF, or DOCX, with compliance mapping and white-label branding.

It does **both halves** of the job:

- **Vulnerability Assessment (VA)** — discover, enumerate, and prioritize weaknesses across the full asset surface.
- **Penetration Testing (PT)** — safely confirm real exploitability (non-destructively), cutting false positives and proving impact.

It ships as **both** a free, self-hostable open-source engine **and** a multi-tenant SaaS platform (REST API + web console + scheduling + reporting).

---

## 💡 Why Corvex-RedOps

| | The problem with the status quo | What Corvex-RedOps does |
|---|---|---|
| **Two silos, two invoices** | VM tools scan; PT tools exploit. You buy and stitch together both. | **One platform** does assessment *and* safe exploit validation. |
| **Opaque, paywalled prioritization** | Enterprise VM suites' proprietary risk scores are black boxes on premium tiers. | **Transparent PRP** — CVSS × EPSS × CISA KEV, every factor shown, free & offline. |
| **Cloud lock-in** | Enterprise cloud tiers are cloud-tethered — a non-starter when air-gapped. | **Fully self-hosted & air-gappable.** Your data never leaves your lab. |
| **Narrow coverage** | Web proxies are web-only; VM scanners are thin on web/mobile. | **10 asset classes** in one engine, incl. an AI-assisted mobile runtime kit. |
| **Bolt-on, cloud AI** | AI features are per-seat cloud upsells. | **Local, private AI** for correlation, FP-reduction & a copilot. |
| **$$$$ licensing** | Enterprise suites run five to six figures a year. | **Apache-2.0, $0 licensing.** Open-core. |

## 🥊 How Corvex-RedOps compares

| Capability | Corvex-RedOps | Enterprise VM suites | Web proxies | Exploitation frameworks |
|---|:--:|:--:|:--:|:--:|
| Licensing cost | **Free** | 💰💰💰 | 💰💰💰 | 💰💰–💰💰💰💰 |
| Self-hosted / air-gap | ✅ | ✅¹ | ✅ | ✅ |
| VA + safe exploit validation | ✅ | ❌ / 🟡 | ❌ | ✅ |
| Web · API · Mobile · Desktop · Infra · AD | ✅ | 🟡 | web only | 🟡 |
| Exploit-aware prioritization (EPSS + KEV) | ✅ transparent | 💰 opaque | ❌ | ❌ |
| Remediation SLA tracking | ✅ | ✅ | ❌ | ❌ |
| Local, private AI | ✅ | 🟡 cloud | ❌ | ❌ |
| Client-ready reports (exec + technical) | ✅ | ✅ | 🟡 | ✅ |

<sub>✅ full · 🟡 partial / add-on / roadmap · ❌ none · 💰 paid tier. ¹ Some enterprise VM suites ship fully on-prem editions; their cloud tiers are not air-gappable. Full breakdown, category-by-category analysis and **honest gaps** (independent-benchmark results, single-maintainer status, Postgres/worker roadmap) in **[docs/COMPETITIVE.md](docs/COMPETITIVE.md)**.</sub>

---

## ✨ Features

### Core engine
- **One normalized findings model** across every tool and asset type — deduplicate, correlate, and risk-score once.
- **10 Community scan types** covering the app-layer attack surface; **Premium adds 8** advanced scan types (see [Asset Coverage](#-asset-coverage)).
- **Proxy-history XML import** — turn a captured proxy/history export into a ready-to-run engagement: every captured endpoint, parameter and bearer-token identity is extracted and fed straight to the active engine (a 90 MB history parses in ~1s).
- **Attack-surface Deep Scan** — ingest a HAR capture and passively map the site tree, parameter/reflection catalog, exposed secrets and tokens, and auth/session reconstruction — every finding normalized into the one findings model (Community). The interactive **Deep Scan operator** workspace — capture proxy with **live intercept** (Forward/Drop), **Repeater**, **Fuzzer**, authenticated-session replay and WinRM credentialed audit — is **Premium** (see [Editions](#-editions--community-vs-premium)).
- **Safe exploit validation** — non-destructive reflected-XSS and boolean-based SQLi confirmation that flips findings from *detected* to *validated* (with evidence) or dismisses false positives.
- **Risk scoring (0–100)** blending severity, CVSS, confidence, and validation state.
- **Threat-informed prioritization — Corvex-RedOps Risk Priority (PRP)** — blends CVSS with **FIRST EPSS** (exploit probability) and **CISA KEV** (known-exploited, incl. ransomware) into one transparent 0–100 score, with the SLA state for every finding. This is the exploit-aware ranking enterprise VM suites charge for and keep opaque behind proprietary scores — here **explainable, free, and offline-capable** (bundled KEV seed; live refresh from CISA/FIRST). See [`pentestiq/intel/`](pentestiq/intel/).
- **Remediation SLA tracking** — per-severity windows (Critical 7d / High 30d / Medium 90d …), due dates, overdue flags and MTTR — matching the remediation-project workflows of enterprise VM suites.
- **Attack-chain correlation** — links findings that share a host + service into one story.
- **Optional local-AI layer (self-hosted, zero budget)** — a local open-source model via **a local AI runtime** powers analyst-grade write-ups, **attack-chain correlation**, a **false-positive verifier**, and an in-console **copilot**; plus a **self-learning** confidence model that improves from analyst confirm/dismiss feedback. Fully optional and fail-safe: with no model present, Corvex-RedOps runs exactly as before on its deterministic engine.

### Attack surface & continuous exposure (CTEM)
- **Asset inventory** — one tenant-wide registry of everything you own (domains, IPs, CIDRs, apps, cloud resources), de-duplicated across every scan and import, with business criticality, owner and tags. Every finding rolls up to its asset.
- **External discovery (EASM)** — give it a root domain and it expands the external surface from certificate-transparency logs and passive sources, resolves each host, fingerprints the live ones and files them in the inventory.
- **Exposure scoring** — a per-asset 0–100 score from internet exposure × business criticality × open findings × CISA KEV, so the inventory is ranked by real risk.
- **Posture trends & alerts** — a snapshot after every scan (open vs. fixed, new vs. resolved, MTTR, exposure, KEV pressure), plus a webhook alert when a new KEV or critical lands on an internet-facing asset.

### Code, containers & cloud
- **SCA + SBOM** — dependency CVEs from lockfiles and manifests via OSV.dev, with a CycloneDX 1.5 SBOM export.
- **SAST & secret scanning** — source findings mapped to CWE/OWASP; committed credentials detected and **redacted** so a report never re-exposes them.
- **Container image & IaC** *(Premium)* — image CVEs and Dockerfile / Terraform / Kubernetes misconfigurations; a Kubernetes CIS benchmark.
- **Cloud posture (CSPM)** *(Premium)* — read-only AWS / Azure / GCP posture checks mapped to CIS, PCI-DSS, NIST and SOC 2, using the host's own credentials.
- **Bring your own scanner** — import vulnerability-scanner XML, template-scanner JSONL, container-scanner JSON, DAST JSON, SARIF or generic JSON; findings are normalized, de-duplicated and prioritized with everything else. SARIF export for code-scanning pipelines.

### Adversary view
- **MITRE ATT&CK mapping** — every finding tagged with techniques, and an ATT&CK coverage matrix per engagement.
- **Attack-path graph** — correlated findings chained entry → pivot → impact, with the shortest path to a crown-jewel asset.
- **Control validation (BAS-lite)** — opt-in, benign technique checks that report whether your defenses actually fire. Refuses to run without explicit authorization.

### Remediation workflow (PTaaS)
- **Retest & diff** — re-run an engagement and every finding is marked new, persisting or fixed, with MTTR.
- **Remediation projects** *(Premium)* — group findings into owned, dated work that closes itself when its findings are fixed.
- **Ticketing** *(Premium)* — push findings to Jira, ServiceNow, Slack or any webhook.
- **Client portal** *(Premium)* — a tokenized, expiring, read-only link to an engagement's findings and reports. No login, no write access.
- **Authenticated scanning** *(Premium)* — credentialed SSH / WinRM / HTTP-auth checks from an encrypted credential vault (scrypt + Fernet); secrets are never returned by the API.

### Safety & governance (built in, not bolted on)
- **Scope enforcement** — every engagement runs against a validated scope; out-of-scope targets are blocked (or warned) by policy.
- **Safe-mode governor** — non-destructive by default; intrusive/exploit actions require explicit, logged opt-in.
- **Append-only audit trail** (JSONL) — who ran what, against what, when, and what the policy decided.
- **Per-host rate limiting** — never accidentally DoS a target.

### Platform (SaaS layer)
- **REST API** (FastAPI) with an interactive API reference at `/docs` for signed-in users.
- **Web console** — served at `/`. The **Overview** says in one line how many open findings are proven and lists what to do next; **Findings** ranks every open finding across your engagements by priority; each finding has its proof, a **fix checklist** your team ticks off, and why it ranks where it does; engagements show their attack paths, OWASP and ATT&CK coverage and the client contact the reports are prepared for; **Reports** holds every client report ready to send. Premium-only actions carry a lock or a Premium chip. **Quick search** (Ctrl K, or ⌘ K on a Mac), five light themes, and pages that work on a phone.
- **Authentication, multi-tenancy & RBAC** — user login (PBKDF2), session tokens, per-tenant API keys (hashed), and four built-in hierarchical roles (`viewer` → `member` → `admin` → `owner`) in Community. **Premium** adds **multi-tenant workspaces** and **fine-grained RBAC**: a permission catalog (`engagements:write`, `scan:run`, `deepscan:operate`, `users:manage`, …) and **custom, per-tenant roles** enforced per-endpoint, with a no-privilege-escalation guard.
- **Continuous scanning** *(Premium)* — recurring schedules with **diffing** (new / fixed / persisting) and **Slack/webhook notifications**.
- **Two report types, four formats** — a **Full Technical Report** (cover page, executive summary, scope, CVSS risk methodology, findings summary, per-finding detail with issue/impact/evidence/PoC/CVSS-vector/CWE/remediation, remediation roadmap, conclusion and OWASP appendices) and a management-facing **Executive Summary** (risk-posture gauge, severity donut, OWASP bar chart, top risks, attack chains, remediation priorities). Both export to **HTML / PDF / DOCX** (full report also Markdown), print-ready with running headers and page numbers, and **compliance mapping** (OWASP / PCI-DSS / ISO 27001 / MITRE ATT&CK). **Per-tenant white-label branding** is **Premium**.

### Deployment
- **Self-hostable** — `pip install` for the engine; **Docker Compose** for the full stack with the integrated mobile-analysis service. The image bundles the orchestrated scanning engines (port & service discovery, a headless browser for SPA crawling, and template-based scanning) so a container deploy has full capability out of the box.
- **Postgres-ready** — SQLite by default, swappable behind clean storage interfaces.

---

## 💎 Editions — Community vs Premium

Corvex-RedOps ships as **two packages**:

- **Community** *(this repository)* — free, **Apache-2.0**, self-hostable and air-gappable. The complete **app-layer VAPT engine**: **10 scan types**, OWASP active checks + injection fuzzing, safe exploit validation, threat-informed prioritization (EPSS + CISA KEV), the full asset inventory and external discovery, ATT&CK mapping, and single-workspace reporting (HTML/PDF/DOCX/MD).
- **Premium** — **everything in Community, plus** the **8 advanced scan types**, the **Deep Scan operator** workspace, **dark-web intelligence**, **team / RBAC / multi-tenant**, the **PTaaS** remediation workflow, **continuous scheduling**, and the **managed & scale** layer. Ships under a separate commercial license.

Edition is resolved from the `CORVEX_EDITION` environment variable (or a repo-root `EDITION` file), defaulting to Community. Premium-only endpoints return **HTTP 402** in Community — the engine never degrades silently. **The Premium scan engines are not present in this repository**; they ship only in the Premium distribution.

| Capability | Community | Premium |
|---|:---:|:---:|
| **Scan types** — Web · REST/API · Infrastructure · WordPress · Mobile · Dependencies (SCA) · Source code (SAST) · Secret scan · Proxy-history import · Import scan results | ✅ **(10)** | ✅ |
| **Advanced scan types** — Desktop binary · Container image · IaC / config · Cloud posture (CSPM) · Network device · Firewall ruleset · System hardening · Active Directory | — | ✅ **(+8)** |
| OWASP active checks + injection fuzzing · out-of-band (OAST) · safe exploit validation | ✅ | ✅ |
| PRP prioritization (EPSS + CISA KEV) · SLA tracking · attack-chain correlation | ✅ | ✅ |
| Asset inventory · EASM discovery · exposure scoring · posture snapshots | ✅ | ✅ |
| MITRE ATT&CK mapping · attack-path graph · BAS-lite control validation | ✅ | ✅ |
| Reporting (HTML / PDF / DOCX / MD) · REST API · web console · 4 built-in roles · audit trail | ✅ | ✅ |
| Local-AI layer (self-hosted, optional) · capture/HAR import for passive analysis | ✅ | ✅ |
| Workspaces | 1 | unlimited |
| **Deep Scan operator** — capture proxy, live intercept (Forward / Drop), **Repeater**, **Fuzzer**, authenticated-session replay, WinRM credentialed audit | — | ✅ |
| **Dark-web & exposure intelligence (DRP)** — breach / credential / stealer-log / ransomware-leak / typosquat monitoring | — | ✅ |
| **Team & RBAC** — multi-tenant workspaces · team management · fine-grained custom roles | — | ✅ |
| **PTaaS workflow** — remediation projects · ticketing (Jira / ServiceNow / Slack / webhook) · client portal | — | ✅ |
| Continuous scheduling + diff · CTEM exposure alerting · white-label report branding | — | ✅ |
| Managed AI narratives at scale · SSO / SAML · distributed workers · managed hosting | — | ✅ |

### Premium capabilities in depth

- **Deep Scan operator suite** — an interception-proxy workspace that turns a capture into an interactive assessment: a **capture proxy** with **live intercept** (hold a request in-flight, edit it, then Forward or Drop), a **Repeater** to resend any in-scope request, a **Fuzzer** with `§`-marked payload positions, **authenticated-session** replay (token/form/macro login with CSRF handling), and a read-only **WinRM credentialed Windows audit** (EOL OS, SMBv1, missing-patch findings). Every active send is double-gated by the engagement scope **and** a sender allow-list.
- **Dark-web & exposure intelligence (DRP)** — continuous monitoring across breach dumps, stealer logs, paste sites, ransomware leak sites and typosquat domains, correlated to your assets and unified into the inventory and KEV-aware risk model. Observe-only and metadata-only (credential **values** are never stored).
- **Fine-grained RBAC** — beyond the four built-in roles, define **custom roles** over a permission catalog (`engagements:read/write`, `scan:run`, `reports:export`, `deepscan:operate`, `darkweb:read`, `users:manage`, …), enforced per-endpoint with a **no-privilege-escalation** guard.

> **Transparency:** the Community edition is a complete, self-hostable app-layer VAPT platform — free forever, offline-capable, no scanner crippling. Premium adds advanced scanners, operator tooling, intelligence, team/scale and managed hosting under a separate commercial license.

---

## 🎯 Asset Coverage

**Community ships 10 scan types** — the app-layer VAPT surface, driven by Corvex-RedOps's own engines (auto-detected; anything unavailable is skipped, never fatal). **Premium adds 8 advanced scan types** (desktop, container, IaC, cloud, network device, firewall, hardening, Active Directory) whose engines ship only in the Premium distribution.

### Community — 10 scan types

| # | Scan type | Input | What Corvex-RedOps does |
|---|---|---|---|
| 1 | **Web application** | URL | Crawl (static + headless SPA), OWASP Top-10 active checks (headers/CORS/JWT/authz/errors/CSRF/outdated-JS), injection fuzzing (SQLi/NoSQLi/XSS/XXE/CRLF/open-redirect/SSTI/traversal/cmd-i), out-of-band detection, safe exploit validation |
| 2 | **REST / API** | OpenAPI spec + token | Endpoint mapping + **authenticated access-control (BOLA/BFLA/IDOR), token analysis, tenant confusion, excessive-data-exposure** (OWASP API Top 10) |
| 3 | **Infrastructure** | Host / CIDR | Host & service discovery, port enumeration, network vulnerability scanning |
| 4 | **WordPress** | URL | **Native checks** (fingerprint/version, user enumeration, XML-RPC exposure, exposed config/backup/debug files, directory listing) with **no external tools** |
| 5 | **Mobile app** | APK / IPA | Static analysis of code, manifest, permissions, secrets & certificates (CWE/MASVS) + on-device dynamic kit |
| 6 | **Dependencies (SCA)** | Lockfile / manifest | Dependency CVEs via OSV.dev + CycloneDX 1.5 SBOM |
| 7 | **Source code (SAST)** | Source archive | Code findings mapped to CWE / OWASP |
| 8 | **Secret scan** | Source archive | Committed keys, tokens and private keys — redacted in every output |
| 9 | **Proxy-history import** | Proxy / history XML | Extracts every captured endpoint, parameter and bearer-token identity → a ready-to-run engagement |
| 10 | **Import scan results** | Third-party scanner output | VM / template / container / DAST / SARIF / JSON findings normalized, de-duplicated and prioritized with native findings |

Community also includes **External discovery (EASM)** — give it a root domain and it expands the external surface from certificate-transparency + passive sources, resolves and fingerprints live hosts, and files them in the inventory — plus **capture / HAR import** for passive site-map, parameter, secret and auth analysis.

### Premium — +8 advanced scan types

| # | Scan type | Input | What Corvex-RedOps does |
|---|---|---|---|
| 11 | **Desktop app** | PE / ELF / Mach-O binary | Hardcoded secrets/keys, insecure URLs, missing binary hardening (NX/PIE/RELRO/canary/DEP/CFG) |
| 12 | **Container image** | Image reference | OS and library CVEs in the image |
| 13 | **IaC / config** | Dockerfile / Terraform / Kubernetes | Misconfigurations, plus a Kubernetes CIS benchmark |
| 14 | **Cloud posture (CSPM)** | Cloud account (read-only) | Posture failures mapped to CIS, PCI-DSS, NIST and SOC 2 |
| 15 | **Network device** | Router / switch config | Device config audit: telnet, default/RW SNMP, weak passwords, cleartext management |
| 16 | **Firewall ruleset** | Firewall config | Ruleset audit: any-any permits, exposed services, shadowed rules |
| 17 | **System hardening** | Host config / report | Host hardening gaps (SSH/kernel/CIS) + hardening-report ingestion |
| 18 | **Active Directory** | Domain policy export | Password policy, Kerberos (AS-REP roasting / Kerberoasting), unconstrained delegation, GPP cpassword, SMBv1/LLMNR, machine-account quota, privileged-group sprawl |

Plus **lab automation** — `lab/docker-compose.yml` stands up intentionally-vulnerable targets for testing and demos.

---

## 🕷️ Attack-surface crawler

Corvex-RedOps ships a native, dependency-free **crawler** (`pentestiq.crawler`) that
discovers the app surface — like the commercial DAST engines — so the checks run
across the whole application instead of only the endpoints you supply:

- **BFS crawl**, same-scope (optional subdomains), depth- and page-bounded, rate-limited.
- Extracts **links, forms (action/method/inputs), query parameters**, and
  **endpoints mined from JavaScript bundles** (the recon that surfaced internal
  endpoints in a real SaaS assessment).
- **Templatizes id paths** (`/user/42` → `/user/{id}`) → automatic **BOLA/IDOR**
  candidates; GET paths become **data-exposure** targets.
- **Headless-browser SPA mode** (optional): renders JavaScript, follows
  client-side routes, and captures the **XHR/fetch API endpoints** a SPA only creates
  at runtime — the surface a static crawler can't see. Enabled with `--spa` (or
  `asset.metadata.spa_crawl = true`); falls back to the static crawl if the headless
  browser isn't installed (a missing component never breaks a run).
- Runs in the `web` module's discovery phase and feeds the check engine
  automatically; also available standalone: `corvex crawl https://app.example.com --token <jwt> --spa`.

## 🐙 Proxy-history import

Already proxied the target through an intercepting proxy? Import that history and skip the crawl —
Corvex-RedOps turns a **"Save items" / proxy-history XML** export into a
ready-to-run engagement:

- **Streams** the export (scales to large multi-hundred-MB histories), filtering
  to the **in-scope host(s)** you name — analytics/telemetry/CDN noise is dropped
  automatically (or auto-detects the busiest first-party host).
- Decodes each request and extracts the **endpoints, query & body parameters**,
  templatized **BOLA/IDOR** candidates, and every **bearer token** seen in an
  `Authorization` header — which become test **identities** for access-control
  testing, no manual token wrangling.
- Hands that exact surface to the native engine, so BOLA, injection, JWT and
  data-exposure checks run against the endpoints and parameters you actually
  captured — the surface a fresh crawl of a SPA would miss.

Upload it from the console (**New scan → Upload → Proxy history**, with an optional
scope-hosts field), or wire it into automation via the upload API
(`asset_type=burp`). Everything runs under `allow_active`, on by default for
authorized targets.

## 📡 Out-of-band detection (OAST)

For **blind** vulnerabilities — where the only signal is the target's own server
reaching back to infrastructure you control — Corvex-RedOps ships a native,
self-hostable **OAST collaborator** (the out-of-band interaction service model):

- **`corvex oast-server --port 9099 [--dns-port 53 --domain oast.example.com]`**
  stands up a collaborator. HTTP mode records interactions by token from a Host
  sub-domain (`<token>.oast.example.com`, needs wildcard DNS) or a path
  (`http://<ip>:<port>/<token>`, needs only a public IP). The optional **DNS catcher**
  (`--dns-port`) answers `A` records for `<token>.<domain>` and logs the lookup — so
  it confirms blind interactions that only do a **DNS resolution** even when outbound
  HTTP is filtered (delegate the domain's NS to the collaborator's IP).
- OAST-enabled checks inject a unique collaborator URL/host and confirm the bug
  **only** if the callback lands — a hit is high-confidence proof, not a guess:
  - **Blind SSRF** — injected into discovered/likely URL params and SSRF-prone
    headers (`A10` / API7).
  - **Stored / blind XSS** — script payloads planted in forms; confirmed if a
    browser later renders them and loads the collaborator (deferred capture).
- Point the checks at a collaborator via `asset.metadata.oast = {"url": "http://collab:9099"}`
  (or `{"domain": "oast.example.com"}`); OAST checks are gated behind `allow_active`.

Verified end-to-end in `bench/`: the benchmark stands up a collaborator and
**confirms blind SSRF out-of-band** as one of **25/25 planted vulnerabilities**
detected across the crawl → checks → OAST → fuzz pipeline.

> **What this proves — and what it doesn't.** `bench/` is a *self-authored* lab: it
> demonstrates the pipeline wires up end-to-end (crawl → detect → validate → report),
> not that detection is competitive against arbitrary targets. Results on an
> independent corpus (OWASP Benchmark, WAVSEP, public CTF sets) are on the roadmap and
> are the honest bar for comparison. Treat the 25/25 as an integration test, not a detection score.

## 🧪 Native OWASP active checks (VAPT depth)

Generic scanners find *technical* web bugs; a real VAPT of a modern multi-tenant
SaaS is ~70% **authorization, JWT, and business-logic** testing that needs
authenticated, multi-identity, active probing. Corvex-RedOps ships a native,
dependency-free checks engine (`pentestiq.checks`) that provides exactly that —
run in the `web` and `api` `assess()` phase, feeding the same dedup / risk-scoring
/ reporting pipeline.

| Check | Finds | OWASP |
|---|---|---|
| **JWT security** | `alg:none`, offline HMAC weak-secret crack, embedded secondary tokens / all-perms claims, long TTL, live none-alg accept probe | API2 / A02 |
| **BOLA / IDOR** | cross-identity object reads (two-identity diff) | API1 |
| **Tenant confusion** | query param overrides token tenant scope | API1 |
| **Excessive data exposure** | password hashes / secrets / tokens in responses | API3 |
| **Account enumeration** | valid-vs-invalid user response diff | A07 |
| **Login rate-limit** *(gated)* | missing lockout / 429 on failed logins | A07 |
| **Security headers / clickjacking / cookies** | HSTS, CSP, `frame-ancestors:*`, XFO, cookie flags | A05 |
| **CORS** | origin reflection with credentials | API8 |
| **HTTP methods / error handling** | dangerous methods; Java/Python/.NET/SQL stack-trace leakage | A05 |
| **Anti-CSRF token** | state-changing (POST/PUT/DELETE) forms with no CSRF token / SameSite defence | A01 |
| **Vulnerable JS libraries** | outdated front-end libs with known CVEs, fingerprinted from crawled script assets (retire.js-style) | A06 |

**Active by default for authorized web/API scans** — target scans created from the
console or a scope file enable active testing automatically (governed by the
`active_scan` flag; a **Thorough** toggle widens the crawl and injection budget).
Passive probes stay read-only (GET/OPTIONS); traffic-generating probes
(injection, brute-force, OAST) run under `allow_active`, which is on by default
for web/API/network targets and one switch away from off.
Sites whose TLS certificate doesn't verify (self-signed or a private CA) are
skipped, and the run report says why, unless the engagement turns on
**Accept self-signed certificates** (`accept_self_signed: true` in a scope file
or the API); the untrusted certificate is then reported as a finding.

### Native injection-fuzzing engine

A from-scratch active fuzzer (`pentestiq.fuzzing`) drives payloads into every
injection point the crawler finds (query params, form fields, headers) and
confirms bugs by response signal — no external scanner needed:

| Class | Detection | OWASP / CWE |
|---|---|---|
| **SQL injection** | error-signature, boolean-blind (TRUE≈baseline / FALSE differs), **time-blind** (injected sleep) | A03 / CWE-89 |
| **Reflected XSS** | unique marker reflected unescaped in HTML context | A03 / CWE-79 |
| **OS command injection** | **blind out-of-band** (via the OAST collaborator) and time-blind | A03 / CWE-78 |
| **NoSQL injection** | Mongo/JS error-signature and boolean-blind (TRUE≈baseline / FALSE differs) | A03 / CWE-943 |
| **Path traversal / LFI** | reads `/etc/passwd` / `win.ini` via traversal | A01 / CWE-22 |
| **SSTI** | template evaluates a distinctive arithmetic product | A03 / CWE-1336 |
| **XXE** | external-entity file read and **blind out-of-band** (via the OAST collaborator) | A05 / CWE-611 |
| **CRLF / response splitting** | injected value folds into a response header | A03 / CWE-113 |
| **Open redirect** | redirect param sends `Location:` to an attacker-controlled host | A01 / CWE-601 |

Payloads are non-destructive proofs (a syntax error, a benign reflection, a timed
sleep, a read-only file, an arithmetic evaluation) — never `DROP`/`DELETE`/`rm`.
Gated behind `allow_active`; blind command injection reuses the OAST collaborator.

**Authenticated testing** is configured per-asset via `asset.metadata`
(identities + object IDs, endpoints, login, JWT). Example:

```jsonc
{
  "base_url": "https://api.example.com",
  "identities": [
    {"name": "orgA", "headers": {"Authorization": "Bearer <jwtA>"}, "object_ids": ["uuid-a"]},
    {"name": "orgB", "token": "<jwtB>", "object_ids": ["uuid-b"]}
  ],
  "idor_endpoints": ["/api/user/{id}", "/api/org/{id}"],
  "data_endpoints": ["/api/user/me"],
  "login": {"url": "/auth/forgot", "field": "email", "valid_user": "a@x.com", "invalid_user": "no@x.com"}
}
```

**OWASP Top 10 coverage checklist.** Every finding is mapped to a canonical id
(A01–A10 2025 + API1–API10 2023; a CWE on the finding places it by OWASP's 2025 CWE lists, and
findings tagged with 2021 ids are translated); `GET /engagements/{id}/compliance` now returns
an `owasp_coverage` matrix showing which categories an engagement exercised — and
which remain gaps. See [`docs/GAP_ANALYSIS.md`](docs/GAP_ANALYSIS.md) for the full
benchmark against a real SaaS engagement.

---

## 🧭 OWASP coverage checklist

Corvex-RedOps measures itself against the **OWASP standards a professional VAPT is
judged by** — not a single vendor's scanner — so coverage is *measurable*, not a
marketing claim:

- **OWASP Top 10 (2025)** — web application risks
- **OWASP API Security Top 10 (2023)** — API-specific risks
- **OWASP WSTG** — the hands-on Web Security Testing Guide test cases
- **OWASP MASVS / MASTG** — Mobile Application Security verification

`GET /coverage/owasp` (and **Settings → OWASP coverage** in the console) returns
the live matrix — every OWASP control mapped to a Corvex-RedOps detector as
`covered`, `partial`, or `planned`, with per-standard progress. A vendor
scan-check catalogue is also tracked separately at `GET /coverage/burp` for
teams migrating from commercial web-testing proxies.

Native detectors now include, in addition to the OWASP/API core:

- **Injection:** SQLi (error/boolean/time), NoSQLi, **XPath**, **LDAP**, OS
  command, **server-side code injection** (PHP/Ruby/Python/Perl/EL/Node),
  **SSI**, SSTI, XXE, CRLF/response-header injection, path traversal.
- **Client / response:** reflected XSS, **CSS injection**, open redirect,
  **CSP analysis** (untrusted script/style, clickjacking, form-hijacking,
  not-enforced), **Host header injection**.
- **Passive / light:** **Flash/Silverlight cross-domain policy**, **GraphQL
  exposure** (endpoint/introspection/suggestions), **CORS variants**
  (arbitrary/unencrypted/all-subdomains), **cookie hygiene** (Secure/HttpOnly/
  SameSite/parent-domain/duplicate), **information disclosure** (source code,
  backup/`.git`/`.env`, directory listing, private keys, DB connection strings,
  emails, private IPs), **sensitive data in URL** (password/session token),
  cleartext credential submission, vulnerable JS dependency, JWT weaknesses,
  clickjacking, dangerous HTTP methods (PUT/TRACE), and blind SSRF/XSS/RCE via
  the OAST collaborator.

Items still marked *planned* (e.g. request smuggling, web-cache poisoning, the
DOM-based client-side family that needs a full JS taint engine) are tracked in
the same catalogue as the roadmap — see `pentestiq/checks/burp_catalog.py`.

> The goal is not to reproduce a web proxy but to **exceed a proxy-plus-extensions
> workflow**: one engine that also does authenticated BOLA/BFLA, OAST out-of-band
> confirmation, AI attack-chain correlation, and client-ready reporting — in one
> run, self-hosted, at zero licence cost.

## ⚡ Threat-informed prioritization

Severity alone is noise. A "critical" with no public exploit can wait; a "high"
that's being used in ransomware campaigns **right now** cannot. Enterprise
suites solve this with **opaque, paywalled risk scores** — locked behind premium tiers and opaque by design.

Corvex-RedOps computes an equivalent, **transparent** score for free:

```
PRP = base(severity / CVSS)
      × exploit-pressure(EPSS)         # FIRST EPSS: P(exploited in 30 days)
      × known-exploited(CISA KEV)      # in-the-wild use, incl. ransomware
      × validation-state × confidence
```

Every factor is returned with the number, so an analyst — or a client — sees
*why* a finding is urgent. A **KEV** hit floors the priority high and labels it
**"Act now — known exploited."**

| Signal | Source | Cost | Offline |
|---|---|---|---|
| **EPSS** exploit probability | [FIRST EPSS](https://www.first.org/epss/) | Free | cached |
| **KEV** known-exploited + ransomware | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Free | **bundled seed** + live refresh |

Paired with **remediation SLA tracking** — per-severity windows, due dates,
overdue flags and MTTR — this is the enterprise prioritization-and-track
workflow, self-hosted and transparent. Endpoints: `GET
/engagements/{id}/prioritization`, `GET /intel/status`, `POST /intel/refresh`,
`POST /intel/enrich`. Code: [`pentestiq/intel/`](pentestiq/intel/).

## 🤖 AI layer (optional, self-hosted)

Corvex-RedOps ships an **optional** AI layer that runs entirely on your own hardware
via a **local AI runtime** — **no cloud API, no API key, no data leaves the
host**. Every capability degrades gracefully: with no model present the platform
behaves exactly as its deterministic engine.

- **Analyst-grade write-ups** — a local instruct model (small, swappable default)
  rewrites finding descriptions, business impact and phased remediation,
  and the executive narrative.
- **AI attack-chain correlation** — the model reasons over the whole finding set to
  assemble realistic multi-step chains (recon → foothold → escalation → impact),
  beyond host/service grouping.
- **False-positive verifier** — an adversarial pass that flags findings likely to be
  false positives, with a rationale.
- **In-console copilot** — ask questions about a scan ("what's the most urgent risk
  and why?") grounded strictly in the engagement's findings.
- **Self-learning confidence model** — analysts mark findings **confirmed** or
  **false-positive** in the console; a lightweight local machine-learning model retrains on
  that feedback and scores how likely future findings are real. Genuine
  self-improvement, no GPU required.

**Enable it — the installer asks during setup (in a terminal):**

```
Install the local AI model? About 5 GB download, needs 8 GB free memory. [y/N]
```

Answer **y** and the installer checks memory and disk, starts the bundled local AI runtime,
downloads the model (with progress; skipped if it's already there), turns the AI layer on,
restarts the console and proves it: `/ai/status` must report the model available **and** the
model must write a test narrative for a sample finding. Only then does it print **AI: ready**;
otherwise it says exactly what failed, leaves AI off, and reports keep working without it.
Enter (or anything but y) skips it. Without a terminal (CI, a piped install) there is no
question and no AI unless you pass `--ai`. Check it any time with `corvex ai-check`. You
can also skip the prompt:

```bash
sudo ./install.sh --ai       # macOS / Linux — deploy WITH the local AI layer
sudo ./install.sh --no-ai    # deploy without AI
# Windows:
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Docker -Ai
```

> **Disclaimer:** AI mode runs a local LLM — plan for a high-spec workstation/lab
> (**8+ CPU cores, 16 GB+ RAM**, GPU optional). Everything runs locally; no data
> leaves the host.

API: `GET /ai/status`, `POST /ai/ask`, `POST /engagements/{id}/ai/analyze`,
`POST /engagements/{id}/findings/{fid}/feedback`, `POST /ai/retrain`.

> **On coverage:** the AI layer *augments* detection and analysis — it does not
> replace an analyst. Business-logic flaws and bespoke exploitation still need
> human judgement; no scanner (Corvex-RedOps or otherwise) finds those autonomously.

## ⚙️ How It Works

```
  scope  ──►  ORCHESTRATION ENGINE  ──►  normalized findings  ──►  report
              │  scope enforcement          (deduped, scored,        (HTML/MD/
              │  safe-mode governor          correlated, validated)   PDF/DOCX)
              │  audit trail
              ▼
     ┌────────┴─────────────────────────────────────┐
     │  asset modules  ──►  scan engines             │
     │  (infra, web, … )    (native + bundled)       │
     │           │                                   │
     │           ▼                                   │
     │  safe validators  ──►  detected → validated   │
     │  (XSS / SQLi)          or  false-positive     │
     └───────────────────────────────────────────────┘
```

Pipeline: **scope → scan → normalize → validate → prioritize & correlate → report.** Full design in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 🖼️ Screens & Samples

> Every screenshot is from the current build, loaded with **fictional demo data**: Acme Corp, Halden Health, Larkspur Bank and Northwind on RFC 2606 `.example` domains and private address ranges. No real client, host or finding appears in this repository.

<table>
<tr>
<td width="50%"><img src="docs/img/findings.png" alt="Every open finding, highest priority first"/><br/><sub><b>Findings, highest priority first</b> — every open finding across your engagements, ranked by priority (CVSS × EPSS × CISA KEV). Filter by severity, by proven or not yet proven, or to known-exploited flaws.</sub></td>
<td width="50%"><img src="docs/img/finding.png" alt="A finding with the safe test that proved it"/><br/><sub><b>Proof you can show</b> — the safe test that proved the finding, request by request, what its CVSS score means for this asset, and why it ranks where it does.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/fix-checklist.png" alt="The fix as a checklist"/><br/><sub><b>Fix checklist</b> — the remediation as steps your team ticks off. Progress is shared with everyone in the workspace; retest when the last step is done.</sub></td>
<td width="50%"><img src="docs/img/attack-path.png" alt="Attack paths from entry point to impact"/><br/><sub><b>Attack paths</b> — how the findings chain from an entry point to impact, shortest path first. Breaking one step breaks the path.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/engagements.png" alt="The engagements list"/><br/><sub><b>Engagements</b> — every assessment with its status and its open findings by severity, filtered to completed or not yet scanned.</sub></td>
<td width="50%"><img src="docs/img/reports.png" alt="Reports ready to send"/><br/><sub><b>Reports ready to send</b> — each engagement's technical report and executive summary to view or download as PDF, Word or Markdown, plus SARIF and an SBOM. The read-only client link is Premium.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/owasp-coverage.png" alt="OWASP and ATT&amp;CK coverage"/><br/><sub><b>OWASP &amp; ATT&amp;CK coverage</b> — Web and API Top 10 hit maps for each engagement, and the tactics and techniques its findings map to.</sub></td>
<td width="50%"><img src="docs/img/inventory.png" alt="Asset inventory"/><br/><sub><b>Asset inventory</b> — every host your scans touched, ranked by exposure, with external discovery from a root domain.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/scan-gallery.png" alt="New scan: what are you testing?"/><br/><sub><b>New scan</b> — pick what you are testing and Corvex-RedOps picks the checks. Community covers web apps, APIs, WordPress, mobile apps, networks, dependencies, source code and secrets; cards marked Premium need the Premium edition.</sub></td>
<td width="50%"><img src="docs/img/quick-search.png" alt="Quick search"/><br/><sub><b>Quick search</b> — press Ctrl K (⌘ K on a Mac) to jump to any finding, engagement or page.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/themes.png" alt="Settings: appearance"/><br/><sub><b>Five light themes</b> — Mist navy, White, Periwinkle, Lavender and Sage. The choice follows your account to any computer; severity and proof colours stay the same in every theme.</sub></td>
<td width="50%"><img src="docs/img/dynamic-kit.png" alt="Dynamic-analysis kit"/><br/><sub><b>Dynamic-analysis kit</b> — runtime-protection detection, instrumentation scripts and a MASVS-aligned test plan for mobile and desktop apps.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/img/phone.png" alt="The Overview and a finding on a phone"/><br/><sub><b>Works on a phone</b> — the Overview and every finding read well at phone width.</sub></td>
<td width="50%" valign="top"><br/><b>Also included</b><br/><br/>• A sample client report for the fictional Acme Corp engagement: the <b>technical report</b> (HTML / Markdown / <b>PDF</b> / Word) and the <b>executive summary</b> for management (HTML / Markdown / PDF / Word), in <a href="examples/sample-report/"><code>examples/sample-report/</code></a>, with the engagement it was built from.<br/>• With Premium, both report types carry your company name, accent colour and footer note from <b>Settings → Report branding</b>.</td>
</tr>
</table>

---

## 📦 Installation

Corvex-RedOps runs on **Linux, macOS, and Windows**. Pick the path that fits — all
three give you the same CLI (`corvex`) and the web console (`corvex serve`).
See **[INSTALL.md](INSTALL.md)** for copy-paste quick-start blocks per OS.

### Requirements
- **Python 3.10+** (for the pip/pipx and source paths), **or** Docker (for the
  container path), **or** just download a prebuilt binary (no Python needed).
- Corvex-RedOps's core (crawler, OWASP checks, out-of-band detection, injection fuzzer,
  reporting) needs **no external components**. The Docker image additionally bundles
  the deep-scan backend and the mobile-analysis service.

### Option A — prebuilt binary (no Python, no Docker)
Download the single-file executable for your OS from the
[**Releases**](https://github.com/sajid-infosec/Corvex-RedOps/releases) page:

| OS | Asset |
|---|---|
| Linux (x64) | `corvex-redops-linux-x64` |
| macOS (Apple Silicon) | `corvex-redops-macos-arm64` |
| Windows (x64) | `corvex-redops-windows-x64.exe` |

```bash
# Linux / macOS
chmod +x corvex-redops-linux-x64 && ./corvex-redops-linux-x64 serve
# Windows (PowerShell)
.\corvex-redops-windows-x64.exe serve
```

Each release also carries `SHA256SUMS`. The binaries aren't code-signed yet, so macOS and
Windows warn on the first run: [INSTALL.md](INSTALL.md#a-prebuilt-binary) shows how to check a
download against `SHA256SUMS` and how to allow it.

### Option B — pipx / pip (cross-platform, recommended for CLI users)
```bash
# isolated global CLI (Linux/macOS/Windows)
pipx install "git+https://github.com/sajid-infosec/Corvex-RedOps.git#egg=corvex-redops[all]"
corvex --help
```
Or into a virtualenv:
```bash
git clone https://github.com/sajid-infosec/Corvex-RedOps.git && cd Corvex-RedOps
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
pip install ".[api,reports,desktop]"                    # or ".[all]" for everything incl. SPA rendering
corvex serve                                          # open http://127.0.0.1:8000
```

### Option C — one-command installer scripts
```bash
# Linux (Docker SaaS stack — full backend bundled)
sudo ./install.sh

# macOS (installs Docker via Homebrew, then deploys — no Docker Desktop GUI needed)
./install.sh

# Windows (PowerShell) — Python path (venv + serve); add -Docker for the container stack
powershell -ExecutionPolicy Bypass -File .\install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Docker
```

### Option D — Docker (any OS with Docker/Docker Desktop)
```bash
cd deploy
docker compose up -d --build          # Corvex-RedOps console on :8080 (full backend bundled)
```

### Extras
| Extra | Adds | Enables |
|---|---|---|
| *(none)* | pydantic, PyYAML, typer, rich | Engine + CLI + crawler + OAST + fuzzer |
| `api` | fastapi, uvicorn, python-multipart | REST API, web console, uploads |
| `reports` | reportlab, python-docx | PDF & DOCX report export |
| `desktop` | binary-analysis backend | Desktop binary hardening analysis |
| `spa` | headless-browser engine | SPA crawling (one-time browser setup after install) |
| `all` | all of the above | Everything |
| `dev` | pytest, httpx (+ above) | Running the test suite |

### Deep-scan backend
The native crawler, OWASP checks, out-of-band detection, and injection fuzzer run
with **no external components**. The **Docker deployment bundles the full deep-scan
backend and the mobile-analysis service** — nothing else to install. (Advanced
operators running from `pip` can add optional backends; see `docs/`.)

---

## 🚀 Quick Start

### A. Command line (first 5 minutes)

```bash
# 1. verify install & see the modules
corvex version
corvex modules            # infra, web, wordpress, api, mobile, desktop, network-device, firewall, hardening, active-directory

# 2. (optional) stand up the local vulnerable lab — needs Docker
cd lab && docker compose up -d && cd ..     # intentionally-vulnerable demo targets

# 3. write a scope file  (myscope.yaml)
cat > myscope.yaml <<'YAML'
engagement:
  name: "My First Engagement"
  authorized_by: "self (isolated lab)"
scope:
  in_scope:
    - web=http://localhost:3000
    - infra=127.0.0.1
  allowed_actions: [discover, assess, validate_safe]
safe_mode: true
enforcement: block           # the default; 'warn' logs out-of-scope targets and carries on
YAML

# 4. run the engagement and generate a client-ready report
corvex run -s myscope.yaml -o out/
#  -> out/report.html   (open in a browser)
#  -> out/report.md
#  -> out/engagement.json
```

### B. Server (API + web console)

```bash
pip install -e ".[api,reports,desktop]"
export CORVEX_SECRET_KEY=$(openssl rand -hex 32)   # so logins survive restarts
corvex serve                                        # http://127.0.0.1:8000
```

Then open **http://127.0.0.1:8000** for the console, or **/docs** for the interactive API reference (sign in to the console first; `CORVEX_API_DOCS=off` removes it).
A fresh install has **no account and no password**. Open the console and fill in **Create your
Corvex-RedOps account**: full name, email, username and password (12+ characters, twice); the first
account becomes the administrator and you're signed in. A console listening beyond 127.0.0.1 also asks
for a **one-time setup code**: `corvex serve` prints it in a terminal and `corvex setup-code` prints a
new one (the code is never written to a log). Lost the sign-in? `corvex reset-setup` removes the accounts
(your workspaces and their data stay) so the form appears again. To bootstrap the workspace + owner from the CLI instead (on an
install with no workspace yet; Community includes one workspace, Premium any number):

```bash
corvex init-tenant --tenant "Corvex-RedOps" --username sajid
#  -> asks for the owner password (Enter generates one) and saves the API key, and a
#     generated password, to data/credentials-<id>.txt (readable only by you).
#     Use it as  -H "X-API-Key: <key>"; then move it to a password manager and delete the file.
#  Unattended: printf '%s\n' "$PASS" | corvex init-tenant --username sajid --password-stdin
```

---

## 🐳 Deployment

### One command — installs everything, deploys the full SaaS

The installer **detects your Linux distribution**, installs **all prerequisites**
(Docker Engine, Docker Compose, git/curl/openssl), generates secrets, and brings up
the **entire stack** (Corvex-RedOps API + web console + mobile-analysis service). No manual setup.

```bash
git clone https://github.com/sajid-infosec/Corvex-RedOps.git
cd Corvex-RedOps
sudo ./install.sh
```

That's it — the installer's last lines are the console address. Open it and create your account: full name, email, username and password (twice). The first account becomes the administrator; your password stays on the machine. A console that listens beyond 127.0.0.1 also asks for the **one-time setup code** the installer prints. Need a new code? `sudo docker exec -it corvex-redops-console corvex setup-code`. For a headless install, export `CORVEX_ADMIN_PASSWORD` (12+ characters; `CORVEX_ADMIN_USER` optional) before running the installer: the admin is created directly and there is no setup page.

> Works on Debian / Ubuntu / Kali / Parrot / Mint, RHEL / CentOS / Fedora / Rocky /
> AlmaLinux, Arch / Manjaro, and openSUSE / SLES. Idempotent — safe to re-run.

**Installer options:**

```bash
# macOS / Linux
sudo ./install.sh --port 9090   # custom console port
sudo ./install.sh --listen 0.0.0.0     # reachable from the network (default 127.0.0.1, this host only)
sudo ./install.sh --trusted-proxy 172.18.0.1   # a TLS reverse proxy's address (see below)
sudo ./install.sh --update      # rebuild & redeploy after a `git pull`
sudo ./install.sh --down        # stop the stack
./install.sh --help

# Windows (Docker stack) — identical actions
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Docker -Port 9090
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Docker -Update   # rebuild & redeploy
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Docker -Down     # stop the stack
```

**Network exposure.** The console listens on **127.0.0.1** (this host only) by default. Opt in to network access with `--listen 0.0.0.0`; it's plain HTTP, so the installer prints a one-line warning — put TLS in front of it (a reverse proxy with a certificate). The mobile-analysis engine and the local AI runtime have no host port (`--publish-mobile` publishes the mobile engine on 127.0.0.1).

**Behind a reverse proxy.** Sign-in throttling uses the client's address. By default only a
proxy on the same host (127.0.0.1 / ::1) may supply it through `X-Forwarded-For`; any other
peer's forwarded header is ignored and the peer address is used. To put a TLS proxy in front:

- **Proxy on the host, console in Docker:** the proxy reaches the container through the
  compose network's gateway. Find it with
  `docker network inspect corvex-redops --format '{{(index .IPAM.Config 0).Gateway}}'`
  (e.g. `172.18.0.1`), then `sudo ./install.sh --listen 127.0.0.1 --trusted-proxy 172.18.0.1`.
  **Trust the gateway only together with `--listen 127.0.0.1`:** with the console published on
  the network, other clients can arrive through that same gateway address and set their own
  `X-Forwarded-For`. The installer warns when a trusted proxy is set and the console isn't on
  loopback. On Windows: `.\install.ps1 -Listen 127.0.0.1 -TrustedProxy 172.18.0.1`.
- **Every client looks the same?** On Docker Desktop, rootless Docker or Docker's userland
  proxy, all connections can arrive from the container's default gateway. The console logs a
  one-time warning when that happens, because sign-in limits are then shared by all users. The
  fix is the setup above: a TLS proxy in front, trusted, with the console on `--listen 127.0.0.1`.
- **Proxy in another container or on another machine:** trust its IP, or its network as a
  CIDR (`--trusted-proxy 10.0.0.0/24`). The option can be repeated.
- **Never `*`.** Trusting every peer lets any client choose the address it is rate-limited
  under, which turns sign-in throttling off. The console refuses to start with `*` in
  `CORVEX_TRUSTED_PROXIES`.

The installer writes `CORVEX_TRUSTED_PROXIES` (loopback plus your entries) to `deploy/.env`.

**Data directory and backups.** Accounts, engagements and settings live in one SQLite
database, `corvex-redops.db`, in the data directory: the `corvex-redops-data` Docker volume
(`/app/data` in the container), `data/` in the install folder for a native install, or
`data_dir` in the config file. Uploads and the audit log sit beside it as plain files.

- **Keep the data directory on a local disk, not NFS or SMB/CIFS.** The database runs in
  WAL mode: it keeps `corvex-redops.db-wal` and `corvex-redops.db-shm` next to `corvex-redops.db` and
  relies on shared memory that network filesystems don't provide safely.
- **Back up with SQLite's backup API**, which is safe while the console runs. Native:
  `sqlite3 data/corvex-redops.db ".backup 'corvex-redops-backup.db'"`. Docker:
  `docker exec corvex-redops-console python -c "import sqlite3; d = sqlite3.connect('/app/data/corvex-redops-backup.db'); sqlite3.connect('/app/data/corvex-redops.db').backup(d); d.close()"`,
  then `docker cp corvex-redops-console:/app/data/corvex-redops-backup.db .`
  Or stop the console and copy all three files together. **Never copy `corvex-redops.db` alone
  while the console runs:** recent changes may still be in `corvex-redops.db-wal`.
- **Restore** with the console stopped: put the backup in place as `corvex-redops.db`, delete any
  `corvex-redops.db-wal` and `corvex-redops.db-shm` left beside it (an old WAL file would be replayed
  onto the restored database), then start the console.

| Service | Port | Purpose |
|---|---|---|
| `console` | 8080 | REST API + web console |
| `mobile-analysis` | 8000 | Mobile static-analysis service (managed by Corvex-RedOps) |

### Manual (if you already run Docker)

```bash
export MOBSF_API_KEY=$(openssl rand -hex 32)
export CORVEX_SECRET_KEY=$(openssl rand -hex 32)
docker compose -f deploy/docker-compose.yml up -d --build
```

Full deployment guide, environment variables, and production notes (Postgres, scale): **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

---

## 📚 User Manual

### Using the web console (step by step)

The console is the fastest way to run a full assessment — no CLI needed.

**1 · Create your account.** Open `http://localhost:8080`. On a fresh install the console shows
**Create your Corvex-RedOps account**: full name, email, username and password (twice). The first account
becomes the administrator and you're signed in straight away. A console reachable from other machines
also asks for the one-time setup code the installer printed (or `corvex setup-code` prints). Forgotten a
password? Run `corvex reset-password <user>` on the server; lost every sign-in, `corvex reset-setup` brings
the form back (workspaces and data stay). An older install whose only account is the built-in `admin` on
the old shipped password shows the form too; registering replaces that account and keeps its data.
Email verification (codes for sign-up, password reset and invites) is off for now; `CORVEX_REGISTRY=on`
turns it on. Community includes one
workspace, this one. With Premium, add separate, isolated workspaces by running `corvex init-tenant` on
the server. Self-service **Create workspace** on the sign-in screen is off by default and appears only
when `CORVEX_ALLOW_REGISTRATION=1` and the plan allows another workspace.

**2 · Scan live targets (web / API / infra).** Go to **New scan** and pick what you are testing
(**Web application**, **WordPress**, **Infrastructure** and so on). Under **Targets and scope**, name the
engagement, record who authorised it, enter targets one per line (optionally prefixed — `web=`, `api=`,
`wordpress=`, `infra=`), leave scope enforcement on **Block**, then **Launch scan**. **Active testing is on by
default** for authorised targets; tick **Thorough** for a wider crawl and a larger request budget.

**3 · Test an API.** **New scan → REST / API**: choose the OpenAPI/Swagger file, set the **Base URL**, paste an
access token. Add a **second token + object IDs** to unlock cross-tenant access-control (BOLA) testing, tick
**Enable active testing** for injection & brute-force (authorised targets only), and **Upload & scan**.
Endpoints, identities and injection points are derived automatically.

**4 · Import a proxy-history capture.** **New scan → Proxy history import**: choose your proxy-history export and
(optionally) name the in-scope hosts. Corvex-RedOps extracts every captured endpoint, parameter and bearer
token, then runs the active engine against that real surface — ideal for SPAs a fresh crawl can't fully map.

**5 · Assess a mobile app.** **New scan → Mobile app**: upload the Android or iOS package. Analysis starts
automatically. For live mobile instrumentation, use the **Dynamic kit**. Desktop binaries, network-device,
firewall and hardening configurations and Active Directory exports are Premium.

**6 · Read the results.** The **Overview** says in one line how many open findings are proven and lists what to
do next, in order. **Findings** lists every open finding across your engagements, highest priority first; filter by
severity, by proven or not yet proven, or to known-exploited flaws. Open a finding to see the safe test that proved
it, what its CVSS score means for that asset and why it ranks where it does. Its **Fix** tab is a checklist your
team ticks off; when it's done, **Retest the engagement**. Each engagement's page adds its OWASP and ATT&CK
coverage and the attack paths its findings form. **Reports** holds every engagement's **technical report** (HTML,
PDF, Word or Markdown) and **executive summary** for management (HTML, PDF or Word); Premium brands them from
**Settings → Report branding**. Press **Ctrl K** (⌘ K on a Mac) to jump to any finding, engagement or page.

**7 · Good practice.** Only scan assets you're authorised to test; use a maintenance
window for production; re-run engagements to track remediation.

> The same in-app guide is always available under **User manual** in the console sidebar.


### 1. Scope files

Every engagement is defined by a **scope file** (YAML). It declares what to test, what to exclude, and how strictly to enforce it.

```yaml
engagement:
  name: "Corvex-RedOps External Assessment"
  authorized_by: "Sajid"                # who authorized this test
  window:                               # optional testing window
    start: "2026-01-01T00:00:00Z"
    end:   "2026-01-07T00:00:00Z"
scope:
  in_scope:
    - web=https://app.example.com       # explicit asset type (see below)
    - wordpress=https://blog.example.com
    - api=https://api.example.com/openapi.json
    - infra=10.0.0.0/24
    - network_device=./configs/router.cfg
    - firewall=./configs/iptables.rules
    - hardening=./configs/sshd_config
  exclusions:
    - admin.example.com                 # never touch these
  allowed_actions: [discover, assess, validate_safe]
safe_mode: true                         # non-destructive validation only
enforcement: block                      # off | warn | block (default)
```

**Explicit asset typing** — prefix a target with `type=` to force the module:
`infra`, `web`, `wordpress`, `api`, `mobile`, `desktop`, `network_device`, `firewall`, `hardening`.
Without a prefix, the type is inferred (URLs/hosts → web, IPs/CIDRs → infra, `.apk`/`.ipa` → mobile, `.exe`/`.dmg`/… → desktop).

**What an entry covers.** An entry authorizes as much as it names: a bare host, domain, `*.wildcard` or CIDR covers every port and scheme on it (subdomains of a domain included); `host:port` covers that port; a URL covers its scheme and port — `https://app.example.com` is port 443 over HTTPS only, so `https://app.example.com:8443` and `http://app.example.com` are out of scope. A path in a URL is not a boundary. Exclusions always apply to the whole host.

**Enforcement modes:**

| Mode | Behavior |
|---|---|
| `off` | No scope checking |
| `warn` | Logs out-of-scope targets but proceeds — permissive |
| `block` *(default)* | Hard-blocks anything outside scope |

**Safe mode:** with `safe_mode: true`, only non-destructive actions run. Intrusive/exploit actions require `safe_mode: false` **and** the action listed in `allowed_actions` (explicit opt-in). A ready-to-copy template lives at [`config/scope.example.yaml`](config/scope.example.yaml).

### 2. CLI reference

| Command | Description |
|---|---|
| `corvex version` | Print the version |
| `corvex modules` | List registered asset modules |
| `corvex run -s <scope> [-c <config>] [-o <dir>]` | Run an engagement; `-o` writes report.html/.md + engagement.json |
| `corvex serve [--host H] [--port P]` | Start the REST API + web console |
| `corvex init-tenant --tenant N --username U [--password-stdin]` | Bootstrap a workspace (tenant) + owner and an API key; the password is prompted for, read from standard input or `CORVEX_TENANT_PASSWORD` (generated if none); a generated password and the key are saved to a file only you can read. Community includes one workspace |
| `corvex reset-password [USER] [--password P]` | Recover a console login (no USER lists users) |

```bash
corvex run --scope engagement.yaml --config corvex.yaml --out reports/
corvex serve --host 0.0.0.0 --port 8080
```

### 3. Scanning each asset type

The **same command** runs any asset type — the module is chosen automatically from each target's type. Examples (put the targets in a scope file, then `corvex run -s scope.yaml -o out/`):

**Community** scan types:

| Asset | Scope entry | Engine |
|---|---|---|
| **Infrastructure** | `infra=10.0.0.0/24` | Network discovery + vuln scanning |
| **Web app** | `web=https://app.example.com` | Crawl + OWASP active testing (native) |
| **WordPress** | `wordpress=https://blog.example.com` | CMS CVE + enumeration |
| **API** | `api=https://api.example.com/openapi.json` | Endpoint + access-control testing (native) |
| **Mobile** | *(upload the .apk/.ipa — see §4)* | Mobile analysis service (bundled) |
| **Dependencies (SCA)** | *(upload a lockfile — see §4)* | OSV.dev CVEs + CycloneDX SBOM |
| **Source code (SAST)** | *(upload a source archive)* | CWE/OWASP code findings |
| **Secret scan** | *(upload a source archive)* | Committed-key detection (redacted) |

**Premium** scan types (engines ship only in the Premium distribution; calling them in Community returns HTTP 402):

| Asset | Scope entry | Engine |
|---|---|---|
| **Desktop** | *(upload the binary — see §4)* | Native binary analysis |
| **Container image** | `{"image":"nginx:1.21"}` → `/engagements/container` | Image OS + library CVEs |
| **IaC / config** | *(upload a Dockerfile / Terraform / K8s)* | Misconfiguration + CIS benchmark |
| **Cloud posture** | `{"provider":"aws"}` → `/engagements/prowler` | CSPM mapped to CIS/PCI/NIST/SOC2 |
| **Network device** | `network_device=./router.cfg` | Device config audit |
| **Firewall** | `firewall=./iptables.rules` | Ruleset audit |
| **Hardening** | `hardening=./sshd_config` | Host hardening gaps |
| **Active Directory** | `ad=./secpol.inf` *(secedit export)* | AD posture review |

### 4. Uploading apps & configs

Mobile apps, desktop binaries, and device/firewall/hardening configs are **uploaded**, not referenced by path — the server stores them and runs the analysis.

**Via the web console:** **New scan** → pick the card for what you are uploading (for example **Mobile app**) → choose the file → **Upload & scan**. The engagement is created and scanned automatically.

**Via the API:**

```bash
# APK (mobile) — auto-typed
curl -XPOST http://localhost:8080/engagements/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@DemoBank.apk" -F "name=DemoBank"

# a router config — set the type explicitly
curl -XPOST http://localhost:8080/engagements/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@router.cfg" -F "asset_type=network_device" -F "name=edge-router"

# a proxy/history export — extract endpoints, params & tokens, then scan
curl -XPOST http://localhost:8080/engagements/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@proxy-history.xml" -F "asset_type=burp" \
  -F "scope_hosts=app.example.com,example.com" -F "allow_active=true" -F "name=web-from-proxy"
```

Then run it: `POST /engagements/{id}/run`.

**API VAPT — upload an OpenAPI/Swagger spec + bearer token** (like uploading an APK).
Everything runs from the one portal; no separate tool UI:

```bash
# spec + live base URL + a token -> OpenAPI enumeration + native OWASP API checks
curl -XPOST http://localhost:8080/engagements/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@openapi.json" -F "asset_type=api" -F "name=Example API" \
  -F "base_url=https://api.example.com" \
  -F "bearer_token=<JWT>"

# add a second identity + object IDs to unlock BOLA / tenant-confusion testing
curl -XPOST http://localhost:8080/engagements/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@openapi.json" -F "asset_type=api" -F "base_url=https://api.example.com" \
  -F "bearer_token=<JWT-A>" -F "bearer_token_b=<JWT-B>" \
  -F "object_ids_a=uuid-a1,uuid-a2" -F "object_ids_b=uuid-b1"
```

The spec's `{id}`-style paths become BOLA/IDOR candidates and its `GET` paths
become data-exposure targets; the bearer token is auto-analysed by the JWT check.
In the console this is the **API** asset type — the form reveals base-URL, token
and object-ID fields dynamically.

**Dynamic mobile & desktop analysis (AI-assisted).** Static analysis runs
automatically on upload; then open the **Dynamic kit**, pick the engagement and
click **Analyze**. Corvex-RedOps infers the platform (Android / iOS / desktop),
detects the app's **runtime protections** — TLS certificate pinning, root /
jailbreak detection, debuggable / anti-tamper, exposed WebViews / JS bridges —
from the static findings, hands you the **platform-tailored instrumentation scripts** to
defeat them, and builds a **step-by-step, MASVS-aligned runtime test plan**
enriched by the local AI model when one is available (`GET
/engagements/{id}/kit/plan`). Grab the scripts from the console or
`GET /kit/scripts.zip` — SSL-pinning bypass, root/jailbreak-detection bypass, crypto
and WebView hooks, with a runner guide. Capture the app's API traffic, then feed
those endpoints + a token back into the **API** upload above for BOLA/BFLA/JWT
testing against the real surface.

### 5. Reports

Generate from the CLI (`-o out/`) or fetch from the API in any format:

```bash
curl "http://localhost:8080/engagements/<id>/report?format=html"  -H "Authorization: Bearer $TOKEN"  # HTML
curl "http://localhost:8080/engagements/<id>/report?format=md"    -H "Authorization: Bearer $TOKEN"  # Markdown
curl "http://localhost:8080/engagements/<id>/report?format=pdf"   -H "Authorization: Bearer $TOKEN" -o report.pdf
curl "http://localhost:8080/engagements/<id>/report?format=docx"  -H "Authorization: Bearer $TOKEN" -o report.docx
```

Two report types via `GET /engagements/{id}/report?format=html|pdf|docx|md&variant=full|exec`: the **full technical report** and a visual **executive summary** for management. Both carry severity breakdowns, prioritized findings with evidence + remediation, attack chains, and **compliance mapping** (OWASP Top 10 / PCI-DSS / ISO 27001 / MITRE ATT&CK). See also `GET /engagements/{id}/compliance`.

**White-label branding** (per tenant) — set your firm's name, accent color, and footer; it flows into every report format:

```bash
curl -XPUT http://localhost:8080/settings -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"company_name":"Corvex-RedOps","accent_color":"#1e3a8a","footer_note":"Confidential"}'
```

### 6. Continuous scanning & scheduling

Create a schedule and Corvex-RedOps re-runs it automatically, **diffing** each run against the last (new / fixed / persisting) and notifying a Slack/webhook URL.

```bash
# nightly scan with Slack notification
curl -XPOST http://localhost:8080/schedules -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{
    "name":"Nightly Corvex-RedOps",
    "interval_seconds": 86400,
    "webhook_url":"https://hooks.slack.com/services/XXX",
    "scope":{"in_scope":["web=https://app.example.com"]}
  }'

curl -XPOST http://localhost:8080/schedules/<id>/run-now -H "Authorization: Bearer $TOKEN"  # run immediately
curl http://localhost:8080/schedules/<id>/diff          -H "Authorization: Bearer $TOKEN"  # what changed
curl http://localhost:8080/schedules/<id>/runs          -H "Authorization: Bearer $TOKEN"  # run history
```

Notification payload is Slack-compatible: *"Corvex-RedOps · Nightly Corvex-RedOps: scan complete — 1 new, 1 fixed, 2 persisting."*

### 7. Authentication, tenants & RBAC

Each workspace (tenant) is kept separate; Community includes one workspace, Premium any number. Authenticate with a **session token** (`Authorization: Bearer …`) or a **per-tenant API key** (`X-API-Key: …`).

```bash
# register a workspace + owner, get a token (needs CORVEX_ALLOW_REGISTRATION=1 on the server and
# room for another workspace: Community includes one; otherwise sign in with POST /auth/login)
TOKEN=$(curl -s -XPOST http://localhost:8080/auth/register -H "Content-Type: application/json" \
  -d '{"tenant_name":"Corvex-RedOps","username":"sajid","password":"a-long-s3cr3t-pass"}' | jq -r .token)

# who am I
curl http://localhost:8080/me -H "Authorization: Bearer $TOKEN"

# mint an API key (for automation/CI) with a role
curl -XPOST http://localhost:8080/apikeys -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"name":"ci","role":"member"}'
```

**Roles** (each inherits the ones below it):

| Role | Can |
|---|---|
| `viewer` | Read engagements, findings, reports, schedules |
| `member` | + Create/run engagements, upload files, create schedules |
| `admin` | + Manage API keys, edit branding/settings |
| `owner` | Full control (created by `register`) |

Passwords are PBKDF2-hashed and every new one must be at least 12 characters (existing shorter passwords still sign in); API keys are stored only as a hash (shown once at creation). Every record is scoped to its tenant.

**Fine-grained RBAC (Enterprise).** Beyond the four built-in roles, the Enterprise edition unlocks a permission catalog and **custom, per-tenant roles** enforced per-endpoint:

```bash
# the permission catalog + built-in role defaults
curl http://localhost:8080/rbac/permissions -H "Authorization: Bearer $TOKEN"

# define a custom role (you can only grant permissions you hold)
curl -XPOST http://localhost:8080/rbac/roles -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"auditor","permissions":["engagements:read","reports:export"],"description":"read + export"}'

# assign it to a user (user_id from GET /users), then check effective permissions
curl -XPOST http://localhost:8080/rbac/users/$UID/role -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"role":"auditor"}'
curl http://localhost:8080/rbac/me -H "Authorization: Bearer $TOKEN"
```

Permissions are keyed like `engagements:write`, `scan:run`, `reports:export`, `deepscan:operate`, `darkweb:read`, `users:manage`. A no-privilege-escalation guard prevents granting a permission you do not hold; with RBAC disabled the checks fall back to the role hierarchy above. Below Enterprise the `/rbac/*` management endpoints return HTTP 402.

### 8. Configuration

**Environment variables:**

| Variable | Default | Purpose |
|---|---|---|
| `CORVEX_ADMIN_USER` | `admin` | Username for the first-run admin account |
| `CORVEX_ADMIN_PASSWORD` | *(unset)* | Headless installs: creates the first admin directly at the first boot, with no setup page (the admin must change it at the first sign-in unless `CORVEX_ADMIN_FORCE_CHANGE=0`). Must be at least 12 characters, or the console refuses to start. Unset (the default): no admin is created and the first visitor sets one up with a one-time setup code. No password ships with Corvex-RedOps, and none is generated |
| `CORVEX_REGISTRY` | `off` | Email verification. `off` (the default for now): the console never contacts corvex-redops.com; the registration form creates the account at once, password resets are done with `corvex reset-password`, and nobody is asked to verify an email. `on`: codes for sign-up, email verification, password reset and invites are emailed through the account registry (behaves as `off` while it can't be reached) |
| `CORVEX_REGISTRY_URL` | `https://corvex-redops.com/registry` | The account registry that emails sign-up, verification, password-reset and invite codes. It receives the username, email and role being verified, a random install ID, and the version and edition; once registered, its reachability check (at most once a minute while the console is in use) carries the install ID, version and edition. Never passwords, targets or findings |
| `CORVEX_SETUP_CODE_REQUIRED` | `0` | `1`: the sign-up form also asks for the one-time setup code. The installer sets it when the console listens beyond 127.0.0.1, so nobody else on the network can claim a fresh install |
| `CORVEX_TRUSTED_PROXIES` | `127.0.0.1,::1` | Reverse proxies (IPs/CIDRs, comma-separated) whose `X-Forwarded-For` sets the client address used for sign-in throttling. Set by `install.sh --trusted-proxy`. `*` is refused at start-up |
| `CORVEX_ALLOW_REGISTRATION` | `0` | `1` opens self-service registration (`POST /auth/register` and the console's **Create workspace**). Closed by default so a reachable console can't be used to create workspaces; add them with `corvex init-tenant` |
| `CORVEX_ADMIN_FORCE_CHANGE` | `1` | Set `0` only for automated provisioning where a secrets manager owns the first-run admin password: the admin is then not forced to change it. The old public default `corvex` is always forced |
| `CORVEX_DATA_DIR` | `./data` | Where the database, uploads and reports live; also `corvex --data-dir PATH <command>`. Relative paths are resolved from the folder Corvex-RedOps starts in, so set an absolute one for a service |
| `CORVEX_SECRET_KEY` | *(random per run)* | Signs session tokens — **set in production** so logins survive restarts |
| `MOBSF_URL` | `http://localhost:8000` | Mobile-analysis service base URL |
| `MOBSF_API_KEY` | *(empty)* | Mobile-analysis service API key |
| `CORVEX_SCAN_TIMEOUT_S` | `14400` (4h) | Wall-clock **time budget per scan**. On reaching it, the scan finishes with the results gathered so far (a graceful partial completion, not a failure). Raise it for very large targets; override per-engagement via asset metadata `scan_timeout_s`. |
| `CORVEX_INTEL_OFFLINE` | *(unset)* | Force offline threat-intel (no EPSS/KEV network lookups) |

**Engine config file** (optional, pass with `-c`): [`config/corvex.example.yaml`](config/corvex.example.yaml)

```yaml
log_level: INFO             # DEBUG | INFO | WARNING | ERROR
data_dir: ./data            # engagements, uploads, audit logs (git-ignored); a local disk, not NFS/SMB
max_concurrency: 4          # parallel jobs
default_enforcement: block  # off | warn | block — used when a scope names none
rate_limit_per_host: 10     # requests/sec/host (0 = unlimited)
```

---

## 🔌 REST API Reference

Base URL: `http://<host>:<port>` · Auth: `Authorization: Bearer <token>` **or** `X-API-Key: <key>` · Interactive reference: **`/docs`** (signed-in users; `/openapi.json` needs a session or API key)

**Auth & tenancy**

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `GET` | `/auth/options` | — | What the sign-in screen may offer: `{"registration_open", "password_reset", "invites"}` (all bool) |
| `GET` | `/setup/status` | — | `setup_required`; `signup`: `"form"` (the registration form creates the account) or `"email"` (then a 6-digit code, with `CORVEX_REGISTRY=on`); `setup_code_required`; `replaces_admin` (the old built-in admin will be replaced) |
| `POST` | `/setup/register` | — | First visit: `full_name`, `email`, `username`, `password`, `password_confirm` (+ `setup_code` when required) → the owner account |
| `POST` | `/setup/signup` · `/setup/signup/verify` · `/setup/signup/resend` | — | First visit with email verification on: the same form → 6-digit code → owner account with a verified email |
| `POST` | `/auth/password-reset/start` · `/auth/password-reset/finish` | — | Emailed reset code (same reply for unknown users) → new password; earlier sessions end |
| `POST` | `/auth/email/start` · `/auth/email/verify` · `/auth/email/resend` | any | Confirm or change the signed-in user's email. Until it's verified (and the registry answers), other routes return 403 `email_verification_required` |
| `POST` | `/auth/invite/accept` | — | A user added by email sets their password with the invite code (Premium team management) |
| `POST` | `/auth/register` | — | Create a tenant + owner, return a session token. **403 `registration_disabled` unless `CORVEX_ALLOW_REGISTRATION=1`** |
| `POST` | `/auth/login` | — | Log in, return a session token |
| `GET` | `/me` | any | Current principal (tenant, role) |
| `POST` | `/apikeys` | admin+ | Mint a per-tenant API key (shown once) |
| `GET` | `/apikeys` | admin+ | List API keys |

**Engagements**

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `POST` | `/engagements` | member+ | Create an engagement from a scope body |
| `POST` | `/engagements/upload` | member+ | Upload an app/binary/config and create an engagement |
| `GET` | `/engagements` | any | List engagements (tenant-scoped) |
| `GET` | `/engagements/{id}` | any | Engagement detail (assets + findings) |
| `DELETE` | `/engagements/{id}` | member+ | Delete an engagement (stops any running scan first) |
| `POST` | `/engagements/{id}/run` | member+ | Run the scan (background; status updates) |
| `GET` | `/engagements/{id}/findings` | any | Findings, prioritized by risk |
| `GET` | `/engagements/{id}/report?format=html\|md\|pdf\|docx&variant=full\|exec` | any | Download the report (full technical or executive summary) |
| `GET` | `/engagements/{id}/compliance` | any | OWASP/PCI/ISO/MITRE mapping |
| `GET` | `/engagements/{id}/prioritization` | any | Threat-informed ranking (PRP + EPSS + KEV + SLA) |
| `GET` | `/engagements/{id}/kit/plan` | any | AI-assisted mobile/desktop runtime test plan |

**Asset inventory (attack surface)**

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `GET` | `/assets` | any | List inventory assets (filters: `kind`, `tag`, `criticality`, `q`) |
| `POST` | `/assets` | member+ | Register an asset (deduped by canonical identifier) |
| `POST` | `/discovery` | member+ | External discovery (EASM) for a root domain — certificate-transparency + subdomain enumeration + live-host probe → registry |
| `GET` | `/assets/stats` | any | Counts by kind / criticality |
| `GET` | `/assets/{id}` | any | Asset detail |
| `PATCH` | `/assets/{id}` | member+ | Update tags / criticality / owner / label / notes |
| `DELETE` | `/assets/{id}` | member+ | Remove an asset |

**Prioritization & threat intel**

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `GET` | `/intel/status` | any | KEV/EPSS data status |
| `POST` | `/intel/enrich` | any | Enrich a list of CVEs with KEV + EPSS |
| `POST` | `/intel/refresh` | admin+ | Pull the full CISA KEV catalogue |
| `GET` | `/coverage/owasp` · `/coverage/burp` | any | OWASP / scan-check coverage matrices |

**Schedules (continuous scanning)**

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `POST` | `/schedules` | member+ | Create a recurring schedule |
| `GET` | `/schedules` · `/schedules/{id}` | any | List / get schedules |
| `POST` | `/schedules/{id}/run-now` | member+ | Run immediately |
| `POST` | `/schedules/{id}/enable?enabled=true\|false` | member+ | Enable/disable |
| `GET` | `/schedules/{id}/runs` · `/schedules/{id}/diff` | any | Run history / latest change set |
| `DELETE` | `/schedules/{id}` | member+ | Delete |

**Settings & system**

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `GET` / `PUT` | `/settings` | any / admin+ | Get / set white-label branding |
| `GET` | `/health` | — | Health check |
| `GET` | `/` | — | Web console |

---

## 🔒 Safety, Authorization & Legal

Corvex-RedOps is an **offensive security tool**. These controls are enforced in code, not left to policy:

- **Authorized use only** — test only what you own or are explicitly authorized to test.
- **Scope enforcement** — every engagement requires a validated scope; `enforcement: block` hard-blocks out-of-scope targets.
- **Safe-mode governor** — non-destructive by default; intrusive/exploit actions require explicit, logged opt-in.
- **Non-destructive validation** — exploit confirmation proves the issue without destroying data, dumping databases, or gaining persistence.
- **Audit trail** — every action and policy decision is recorded (JSONL).
- **No bundled targets or credentials** — lab targets are clearly synthetic and isolated.

Full policy: **[docs/LEGAL_AND_ETHICS.md](docs/LEGAL_AND_ETHICS.md)**. *This is not legal advice — have the license and any acceptable-use terms reviewed for your jurisdiction before public use.*

---

## 🧪 Development & Testing

```bash
pip install -e ".[api,reports,desktop,dev,ai]"   # what CI installs
pytest -q            # everything except the opt-in live tests (pytest -m live)
```

- **Architecture & extension guide:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how to write a new asset module or tool integration.
- **Layout:** `pentestiq/` (engine, models, core, modules, integrations, validators, reporting, scheduling, api, storage, auth), `tests/`, `docs/`, `lab/`, `deploy/`.
- **Design pattern:** each module implements `discover / assess / validate`; each tool integration is a thin, independently-tested adapter mapping raw output into the normalized findings model.

CI runs the suite on Python 3.10–3.12 (workflow provided at [`docs/github-actions-ci.yml`](docs/github-actions-ci.yml)).

---

## 🗺️ Roadmap

- **Phase 1 — open-source engine (v0.1.0):** ✅ complete — the app-layer scan engine, safe validation, reporting.
- **Phase 2 — SaaS platform:** ✅ API, web console, auth/RBAC, scheduling, reporting at scale · ⏳ billing & tiers.
- **Phase 3 — exceed the incumbents:** ✅ OWASP-aligned coverage · ✅ threat-informed prioritization (EPSS + CISA KEV) · ✅ remediation SLA tracking · ✅ AI-assisted mobile runtime kit · ✅ local private AI (correlation / FP-reduction / copilot).
- **Next (to widen the lead over enterprise VM suites):** first-class **asset inventory & attack-surface management**; **trend/posture analytics** (MTTR over time); native **Jira / ServiceNow / Slack** remediation workflow; deeper exploit validation + optional exploitation-framework hand-off; agent-based & container scanning; PostgreSQL backend and distributed workers.

Detail: [docs/COMPETITIVE.md](docs/COMPETITIVE.md) · [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/PHASE2_ROADMAP.md](docs/PHASE2_ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md).

---

## 🤝 Contributing

Contributions are welcome — new modules, tool integrations, report templates, and docs. Please:

1. Open an issue to discuss significant changes first.
2. Add tests (`pytest -q` must pass) for parsers and logic.
3. Ensure new exploit/validation logic **respects safe-mode and authorization gating**.
4. Never commit real engagement data.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## 📄 License

**Apache-2.0** — see [LICENSE](LICENSE). Future hosted SaaS / enterprise features may ship under a separate commercial license (open-core), as described in the [business plan](docs/BUSINESS_PLAN.md).

### Third-party tools & licensing

Corvex-RedOps **orchestrates** external scanning engines rather than embedding them — each
stays under its own license and is invoked only when present on the host (auto-detected;
absent engines are skipped, never fatal). Some carry redistribution or copyleft terms that
matter the moment there is a paid tier or a bundled image. Those attributions and their
license notes are kept in **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)** for license
review. The default container image installs only permissively-licensed engines; the rest
are expected to be provided by the operator. Corvex-RedOps's own SCA engine emits CycloneDX
SBOMs for scanned targets. **Have licensing reviewed before any commercial distribution or
paid tier.**

---

<div align="center">

**Built by [Sajid](https://github.com/sajid-infosec)** — Senior Cybersecurity Engineer · EC-Council LPT (Master)

*If Corvex-RedOps is useful to you, consider starring the repo. ⭐*

</div>
