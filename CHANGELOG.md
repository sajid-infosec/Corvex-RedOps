# Changelog

All notable changes to Corvex-RedOps are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- The practice lab (`lab/docker-compose.yml`) publishes its vulnerable apps on 127.0.0.1 only; they were reachable from the whole network. the second practice app moves to port 8081 (8080 is the console's), the containers are named `corvex-lab-juice-shop` and `corvex-lab-dvwa`, and `lab/README.md` shows how a console running in Docker reaches them (`docker network connect corvex-redops-lab corvex-redops-console`). Upgrading an existing lab: `docker rm -f ptiq-juice-shop ptiq-dvwa`, then start it again.
- **Scope enforcement defaults to block.** New engagements, scheduled scans and the imports that lead to scanning (proxy history, API specs, findings imports, uploaded files) refuse anything outside their scope unless the scope says otherwise. The `default_enforcement` setting (it was never read) now sets this default, and an unrecognised value means block. The console's **New scan** form starts on Block. Proxy-history imports put the hosts you list in the scope; they used to be created with scope checking off. Analyses that finish at upload and send nothing to targets keep it off. Engagements and schedules saved before keep their own setting.
- **Scope entries cover only the port and scheme they name.** A URL entry such as `https://app.example.com` covers HTTPS on port 443 (the scheme's default when no port is written), `host:port` covers that port, and a bare host, domain, `*.wildcard` or CIDR covers every port as before. Until now every entry covered every port and scheme on its host. Exclusions still apply to the whole host. An existing engagement whose scope lists a URL no longer covers other services on that host: add the bare host or `host:port` to keep them in scope.
- The installer's console listens on 127.0.0.1 by default; `--listen 0.0.0.0` is opt-in, with a one-line warning. The mobile-analysis engine and the local AI runtime no longer publish host ports (`--publish-mobile` publishes the mobile engine on 127.0.0.1).
- The native install runs the console as the unprivileged `corvex-redops` user under a systemd unit, with its own venv and its data in `/var/lib/corvex-redops` — never as root and never from the checkout.
- The Docker image runs the console as a non-root user, pins its template engine and subdomain finder by version and SHA-256 (amd64 and arm64), and no longer copies `deploy/.env`, `data/` or a local venv into the image.

### Added
- **Fix checklist on the finding page:** each fix step is a checkbox, with a progress bar and "2 of 3 done". What has been ticked is saved on the server for that finding, so the whole team sees the same progress and it stays after a reload; the page says who changed it last. Viewers see the progress but can't change it. API: `PUT /engagements/{eid}/findings/{fid}/fix-steps` with `{"done": [0, 2]}` (step positions from 0; needs permission to edit findings); the finding detail now returns `fix_done` and `fix_updated`.
- **Quick search:** press Ctrl K (Cmd K on a Mac), or the Search button in the top bar, to find a page, an open finding (by title, CVE, CWE, host or engagement) or an engagement as you type, plus a few shortcuts (change the theme; show proven, known-exploited or critical findings). Arrow keys move, Enter opens, Esc closes and returns you to where you were.
- **Reports page:** every engagement's client reports in one place, under Assess in the menu. Each engagement shows the technical report and the executive summary as small covers (with its severity spread), whether it is ready to send, and the exports: view, PDF, Word and Markdown for the technical report; view, PDF and Word for the executive summary; SARIF and the SBOM for other tools; and the read-only client link. An engagement that has not been scanned yet says so instead of offering empty exports.
- **Findings page:** every open finding from every engagement in one list, highest Risk Priority first (a known-exploited finding wins a tie). Filter by severity, by proof (proven, not yet proven, known exploited), by engagement, or search by title, asset, CWE or CVE. Each row shows the asset with an icon for its kind and whether a safe test proved it (`GET /findings`, which also returns per-engagement counts and a summary).
- **A page for each finding:** its proof (the stored requests and responses side by side, and the validation notes), what its CVSS vector means in plain words, the fix as numbered steps with references, its history (first and last seen, retest state, ticket), why it ranks where it does (Risk Priority factors and the fix-by date) and its asset. It opens from the Findings page, the Overview and the engagement's findings table (`GET /engagements/{eid}/findings/{fid}`).
- **Settings > Appearance:** each person picks one of five console themes (Mist navy, the default; White; Periwinkle; Lavender; Sage). The choice previews at once and is saved to their account, so it follows them to any computer (`PUT /me/theme`; `GET /me` returns `theme`). Any role can change their own theme; API keys have no account to save one on (409). Severity, proof and brand colours are the same in every theme, and every theme keeps text at 4.5:1 contrast or more.
- **Response checks reach the crawled pages, not just the start page.** Up to 12 crawled pages of a web target (30 in a thorough run; same site, one per path pattern, API-looking paths first, static files left out) are fetched once per scan and shared by: the CORS check (an API that reflects any origin, with or without credentials), the error-page check (a stack trace or SQL error on a crawled page; paths and exception names only on a 5xx page), the private-key and connection-string checks, and a new **secrets in responses** check (cloud keys, provider tokens, private keys; values redacted in the finding; keys that are public by design and session tokens are left out). Before, an API answering any origin, an error page with a stack trace or a response carrying a cloud key went unreported even when the crawl or a Deep Scan capture had found the URL.
- **Accept self-signed certificates** (per engagement, off by default): web targets whose TLS certificate doesn't verify (self-signed or a private CA) are scanned when the engagement turns this on, on the console's New scan form, `accept_self_signed: true` in a scope file, or the engagement and schedule API; the untrusted certificate is then reported as a low-severity finding. Off, such a site is skipped and the run report says why. The browser-rendered crawl follows the same setting (it used to accept any certificate while the checks refused it).
- **Crawl seeds:** a web target's `seed_urls` and `seed_forms` metadata (in a scope file, or set by the Deep Scan capture) are visited right after the start page, same site only, so the checks and injection tests cover URLs and forms no page links to.
- **Deep Scan engine 2.0.0** (`corvex_deepscan`, vendored; both editions). The capture proxy is built in and needs no extra package: it intercepts HTTPS with per-site certificates from a local CA (install the CA from `http://deepscan.corvex/` through the proxy), checks the real site's certificate (a failure answers 502 and is recorded, never bypassed) and relays WebSockets. In Community it records traffic; live intercept and match & replace are Premium. It listens on 127.0.0.1; any other address needs `CORVEX_DEEPSCAN_PROXY_TOKEN`, which the browser uses as the proxy password (`corvex deepscan-capture` reads it). Passive analysis has 35 checks (was 11) with CWE and OWASP Top 10 references, grouped per endpoint, and recognises 35 secret formats with checksum validation and masking. A scan's host list now limits the analysis to those hosts. A CA from the previous capture backend is reused, so browsers that trust it keep working.
- **Native source-code (SAST) engine** (`corvex_sast` 1.0.0, vendored; both editions). Source-code scans no longer need an external pattern engine: Python, Java, JavaScript, TypeScript, PHP, Go and C# are parsed natively (Python with the standard library, the others with pip-installed tree-sitter parser wheels for amd64 and arm64; no external binary), and an inter-procedural taint analysis reports injection flows with a source-to-sink trace, an OWASP category and `file:line`. Uploaded archives are still unpacked by the platform's protected extractor. The previous external engine stays available as an opt-in (`CORVEX_SAST_ENGINE=legacy`); `CORVEX_SAST_EXTERNAL=1` adds it on top with the customer's own local rule file only — public rule registries are refused. New settings `CORVEX_SAST_ENGINE`, `CORVEX_SAST_EXTERNAL`, `CORVEX_SAST_INCLUDE_TESTS`, `CORVEX_SAST_MIN_SEVERITY`, `CORVEX_SAST_MIN_CONFIDENCE`, `CORVEX_SAST_BASELINE`. When source scanning can't run, the console's message no longer names a third-party tool.
- **Native network scanner** (`netscan` 1.0.0, vendored; both editions). The infrastructure scan no longer needs an external port scanner: host discovery (ICMP or ARP when privileged, TCP otherwise), SYN or connect() TCP scans and UDP probes, service and version detection for about 50 services on any port, TLS checks (old protocols, certificates, weak ciphers), read-only checks for unauthenticated Redis, MongoDB, Docker API, Elasticsearch, CouchDB and Memcached, UDP amplification, and service-to-CVE matching that marks distribution builds which may carry a backported fix as tentative. A CIDR or range in scope is expanded and every address scanned (the old scan took only the first), each host gets its own record, and every address passes the engagement's scope: an excluded address is skipped when the scope blocks, and logged and audited in warn mode. Default-credential checks run only when safe mode is off, the engagement allows an intrusive action and the asset asks for them. New settings `NETSCAN_PROFILE`, `NETSCAN_UDP`, `NETSCAN_ALLOW_RAW`, `NETSCAN_RATE`, `NETSCAN_BACKPORT_AWARE`; per asset `tcp_ports`, `udp_ports`, `port_profile`, `scan_udp`, `default_creds`. Real-host acceptance (Windows SMB/RDP, large ranges, real TLS endpoints) is still to do.
- First-visit registration. A fresh install shows **Create your Corvex-RedOps account**: full name, email, username and password (twice). The account is created at once, becomes the administrator, and is signed in. Email verification is off for now (`CORVEX_REGISTRY=off` is the default; the console never contacts corvex-redops.com); `CORVEX_REGISTRY=on` turns on 6-digit codes emailed through the account registry for sign-up, **Forgot password?**, email verification and Premium team invites. When the console listens beyond 127.0.0.1 the installer sets `CORVEX_SETUP_CODE_REQUIRED=1`, so the form also asks for the one-time setup code. `/me`, the header and Premium's team list show the full name; Premium's **Add user** takes one too.
- `corvex reset-setup` removes every console account so the registration form appears again (for an install whose sign-in is lost). Workspaces, engagements, findings, reports and API keys stay; the next account owns them all.
- The Docker install passes `CORVEX_INTEL_OFFLINE` and `CORVEX_INTEL_REFRESH_DAYS` to the console (they were ignored before).
- The local AI model is installed on request: in a terminal the installer asks "Install the local AI model? About 5 GB download, needs 8 GB free memory. [y/N]" (no terminal: no AI unless `--ai`). It checks memory and disk first, skips the download when the model is already there, and prints "AI: ready" only after `/ai/status` reports the model available and the model wrote a real test narrative; otherwise it says what failed and leaves AI off. `corvex ai-check` runs the same check.
- **Network port-scan import.** The XML report of a port and service scan can be imported (Import detects it, or choose the network port-scan format). Each host becomes an infrastructure asset. Each open port goes through the native scanner's offline analysis: an open-port record, risky clear-text services marked, and version-to-CVE matching, with distribution builds that may carry a backported fix marked tentative. Nothing is sent to the hosts. When a file's format is not recognised, the error now lists the accepted importers.

### Changed
- **Top bar:** the avatar shows your initials, with your name and role beside it on two lines, in place of the "name · role" chip and a one-letter avatar. On phones only the avatar shows; its label still says who is signed in.
- **New scan page:** it asks "What are you testing?" and groups the templates into applications, infrastructure, code and cloud, and results you already have. Each template's icon is coloured by kind, and three steps across the top (pick what to test, targets and scope, start the scan) show where you are. The checkbox options on the form keep their text beside the box instead of wrapping under it.
- **Assets page:** the title counts the inventory (for example "10 assets, none internet-facing"). A row of kinds with coloured icons (domains, IP addresses, networks, apps, URLs) filters the list. Each row shows the asset's kind as an icon tile, an "Internet-facing" or "Known exploited" label where it applies, and its findings as a count with a severity bar.
- **The attack-path picture in reports is light.** Pale boxes tinted by severity with dark text, a light-blue entry point, a brand-red route and a red goal box, and labels in sentence case ("Entry point", "Impact", "Crown-jewel asset") instead of dark navy boxes with white capital labels.
- **The engagement page shows where the engagement is and what it covers.** Under its name: who authorised it and the open and proven counts. A row of six steps (scope, discover, test, validate, report, retest) marks what is done, running or next. Findings are grouped by target, each opening its finding page (the full table with review buttons is one click away). A scope panel lists the targets in and out of scope and the rules (blocking, read-only validation). Attack paths are drawn as the same coloured route as the Overview, shortest path to impact first; selecting a step opens its finding.
- **The Overview says what to do next.** Its title states where things stand (for example "8 of 20 open findings are proven, and one known-exploited flaw still needs proof"). A Do next card lists up to three steps in order: follow a running scan, validate the known-exploited flaws (or the critical and high findings not yet proven), and retest proven findings once fixed. Below it: one tile per open finding grouped by severity (filled when proven, ringed when known exploited; each opens the finding), proof per engagement, the likeliest attack path drawn as a route from the entry point to impact, the five highest-priority findings and the engagements.
- **The console is light, in Mist navy.** A pale blue-grey page and menu, white cards and a deep navy accent replace the dark theme, its neon accents and gradient fills. Labels and table headings are in sentence case instead of spaced-out capitals. Each severity keeps one colour and gets its own shape on its badge (critical diamond, high triangle, medium dot, low ring, info square), and "proven" (validated) findings are violet. The light/dark switch in the top bar is gone. The console and its browser-tab icon use the Corvex-RedOps logo.
- No admin is created at install time and no password is printed or generated: the first visit's registration form creates the account. Until then every API route except setup and health refuses. `CORVEX_ADMIN_PASSWORD` still creates the admin directly for headless installs; installs that already have an admin never see the form. An older install whose only account is the built-in one on the old shipped password gets the form instead of a forced password change; registering takes that account over with its workspace and data.
- The sign-in hint for Docker installs is `sudo docker exec -it <console container> corvex reset-password <user>`.
- The installer runs a read-only preflight (platform, free memory and disk, Docker, every host port) before changing anything. A busy port is named with the program holding it; the next free port is used when you didn't choose one. A stack that doesn't come up healthy, or an interrupted install, is taken down again.
- Docker DNS repair is a single `docker.service` drop-in, added only when image pulls fail because Docker's built-in resolver rejects the network's DNS replies. The installer no longer changes systemd-resolved, `/etc/resolv.conf` or Docker's `daemon.json`.

- Everything you see carries the Corvex-RedOps / `corvex` name: the containers (`corvex-redops-console`, `corvex-redops-mobile`, `corvex-redops-ai`), the image `corvex-redops`, the compose project, network and volumes (`corvex-redops-data`, `corvex-redops-ai-models`), the database file (`corvex-redops.db`), the Python distribution and wheel (`corvex-redops`), and every setting (`CORVEX_*`). SARIF exports use a `corvex/` namespace (older exports still import), schedule webhooks carry their details under `corvex`, and tickets are labelled `corvex-redops`.

### Upgrading
- An update keeps the engine your deployment runs on: with too little disk for Docker it stops before changing anything rather than moving to the native install. Moving on purpose (`--native` / `-Native`) stops the old containers (they're kept) and copies their data across.
- `install.sh --update` (and `install.ps1 -Update`) keeps your data and settings: it rewrites `deploy/.env` to the new setting names, replaces the old containers, and copies the old data and model volumes into the new ones — the old volumes are kept, and the summary says how to remove them once you've checked. The console renames the database file (with its `-wal` / `-shm`) on its first start, only if the new one doesn't exist yet. Settings under their old names are still read.
- pip users: run `pip uninstall pentestiq` before installing `corvex-redops` (both install the same package).
- The old command name still works for now; it says it was renamed and runs `corvex`.

### Fixes
- The attack-path picture keeps its own size: a short path (one or two steps) was stretched to the full card width, blowing its boxes and text up several times. It now only shrinks to fit narrow screens (console and HTML report).
- **The self-learning confidence model is per workspace.** One model file served the whole install: retraining (`POST /ai/retrain`) with one workspace's labels replaced the model that puts a "model confidence" on every other workspace's findings in the finding verification. Each workspace now has its own model (`<data dir>/ai_confidence/`). A model trained before this change is kept for the workspace whose labels it was trained on when all stored labels come from that workspace; otherwise retrain once.
- **Prioritization uses the full known-exploited list again, and EPSS lookups are batched.** A live check showed that the console in the Docker image (and the native service) can't write to the installed package, where refreshed feeds were kept: every refresh of the known-exploited (KEV) catalogue and the public-exploit dataset failed, so ranking used the bundled 45-entry KEV seed (the live catalogue has 1,810 entries) and 13 CVEs with public exploits (the full dataset has 27,932). Two CVEs of a test dependency scan are known-exploited; neither was flagged. Refreshed feeds and the EPSS cache now live in the data directory (`<data dir>/intel`; the old locations are still read). The installers refresh both lists when they are older than 7 days, checked at startup and then daily (`CORVEX_INTEL_REFRESH_DAYS`, 0 = only when asked; `CORVEX_INTEL_OFFLINE=1` never fetches; a native install keeps the values it had). EPSS scores are fetched 100 per request (188 CVEs: 1.2 s instead of 127 s), kept for 3 days instead of for good (EPSS is republished daily), and a CVE without a score isn't asked again for a day. The Prioritization view, imports and the exposure and posture roll-ups batch their lookups.
- **Attack-surface discovery finds subdomains when a certificate log is down, and says which sources failed.** A live discovery of the product's own domain returned only the domain itself: its one certificate-log source answered HTTP 502 (on an earlier run it took 21 s against an 8 s limit), and a failed source looked the same as "no subdomains", so `www` was missed. A second certificate-log source is now searched as well and the results merged, certificate-log searches get 60 s, and the result carries each source's status (`source_status`, and `ct_sources_failed` in the stats); the console says when the certificate-log searches failed and names sources in plain words. A host that answers only over HTTPS with a self-signed or private-CA certificate is alive, with the certificate problem recorded on the host (`tls_problem`); it was reported as down. Hosts are resolved and probed 16 at a time instead of one after another. The same live run now finds both hosts in 5 s.
- **The write-up model's output is checked against the engagement's data before it is used.** A live run with a small local model on an 8-finding engagement showed: 4 of 8 finding verifications called a real finding a likely false positive while rating it 50–90% likely to be real (three of them said the evidence wasn't enough to decide), and the management summary often left out severity counts (2 of 6 later tries; one dropped them all). Now a false-positive verdict that contradicts its own confidence, says it can't decide, or concerns a validated or exploited finding is not applied, and the rationale says why; a summary that adds or loses a number or a per-severity count, or names a CVE, CWE, IP address or host the data doesn't contain, is replaced by the built-in summary; a finding write-up drops only the part that names something not in the data; an attack chain's severity must be one of the five levels; and a copilot answer naming such an identifier is withheld with a plain explanation. In the same run, findings shown as likely false positives went from 4 to 0. The built-in summary no longer says "risk 0" for a top finding whose score was never computed (imports without threat data).
- **Dependency scans give the fix for the installed release line, one finding per issue, four times faster.** A live scan of two test dependency files (7 Python and 5 JavaScript packages pinned to old releases) against the public vulnerability database showed: the fix version was the last one an advisory listed, whatever line was installed, so 5 findings advised a downgrade ("upgrade django to 1.11.22 or later" for Django 2.2.0) and others a jump to a newer major line (4.0.4 where 2.2.28 fixes it); the same CVE came back from two advisory databases and was reported twice, once as informational because that record has no severity (281 findings for 154 issues); and each advisory's details were fetched one after another (3.5 minutes for the Python file). The fix is now the release on the installed version's line, else the lowest fix above it, and none when no release fixes it yet; advisories that are aliases of each other are one finding with every id and reference; details are fetched 8 at a time. The same scan: 154 findings, 2 informational (no database rates them), 51 s; the JavaScript file 7.5 s instead of 32 s.
- **Web scans save their results, and a scan that can't be saved says so.** A web scan whose target already had saved settings (crawl limits, login details) could finish and then stay "running" forever: a check kept a working object with the target, and the engagement could no longer be saved (it also failed to save as failed). Checks now keep such objects in per-run memory, and if results ever can't be saved the scan ends as failed with the reason. The same change stops the start page from being stored with the target: on the next scan of a saved target (a retest, say) three passive checks used to stop on it and their findings were lost; a page stored by an earlier version is dropped.
- **Injection checks no longer mistake an echoed payload for an error.** A search page that shows the search term back reported "NoSQL injection (error-based)" because the test value `{$gt: ''}` itself contains the `$gt` error sign. The NoSQL, XPath, LDAP and SQL error checks ignore the payload's own echo (raw, HTML-escaped or URL-encoded) and any error sign already on the page before injection.
- **A web target that can't be reached says why.** When the crawl of a target finds nothing, the run report says why the start page couldn't be fetched: an untrusted TLS certificate (self-signed or a private CA), a refused connection, a timeout or a name that doesn't resolve. Before, an HTTPS site with a self-signed certificate produced an empty scan with no explanation.
- **Network scans sweep ranges faster and name more services.** Host discovery tries its ports at the same time, so an address with nothing behind it costs one connection timeout instead of one per port (a /24 lab sweep was spending most of its time on empty addresses). A web service that redirects to a page on itself (`302 Location: /login`) is followed once, so the login page's title can name the application. Grafana, FastAPI services that send no Server header, and SOCKS proxies that answer web requests are named; the proxy is listed as `socks`, not `http`. Page titles keep their characters (an em dash in a title was shown as three stray letters) and HTML entities are resolved.
- **Code analysis follows Go methods and packages, and C# Web Forms input.** A Go method called on a struct (`p := &Profile{}; p.Load(uid)`) now receives its arguments, a bare call such as `NewProfile()` resolves to the function in the caller's own package when two packages define the same name, and a type whose methods sit in another file of the package keeps them. In C#, the values a user types or picks in a Web Forms page (`TextBox.Text`, `HiddenField.Value`, `DropDownList.SelectedValue`, the HTML input controls' `Value`, `FileUpload.FileName`) are attacker data; desktop form text boxes count as local input. A partial class split over several files (a page and its designer file) is read as one class, so its controls and fields are known wherever they are declared. All of these were missed in a run against public intentionally-vulnerable apps; Go and C# projects can show new findings after upgrading.
- New API keys start with `cvx_`. Keys issued earlier with `ptiq_` keep working and don't need re-issuing. Temporary folders and the scheduler's thread name no longer use the old product name.
- The API reference is for signed-in users. `/openapi.json` needs a session or an API key, and `/docs` and `/redoc` load it with the console's session; before, all three were open without signing in. `CORVEX_API_DOCS=off` removes them entirely.
- `corvex init-tenant` keeps secrets off the command line and the screen. The owner password is prompted for (hidden, asked twice), read with `--password-stdin`, or taken from `CORVEX_TENANT_PASSWORD`; with none of them a strong one is generated. A generated password and the API key are saved to `credentials-<id>.txt` in the data directory, readable only by you, instead of being printed (`--show-secrets` prints them). `--password` still works for existing scripts but is hidden and warns that other users can see it.
- Every command takes `--data-dir PATH` (or `CORVEX_DATA_DIR`), resolved to an absolute path, and `corvex serve` prints the data directory it uses. Before, the server always used `./data` under the folder it was started from.
- Error messages and the import format list no longer name third-party tools. Messages such as "the code-analysis (SAST) engine is not installed on the server" and "the container image scan failed" describe the engine instead, and import formats are listed by what they contain (for example "Network vulnerability scan (XML)"). The importer ids used with `importer=` are unchanged. A test checks the code so new messages stay neutral.
- A schedule runs only once at a time. A new schedule is due straight away, so pressing "Run now" right after creating it used to start a second run alongside the first, with two results and two webhook posts. "Run now" during a run now answers 409. `POST /schedules/{id}/enable` also reads `{"enabled": false}` from a JSON body; it used to read only the query string and left the schedule enabled.
- Alert and ticket settings are checked before they are saved. Webhooks and tracker endpoints must be http:// or https:// URLs, the alert style and minimum severity must be real options, and an issue tracker that files into a project needs its project key. Before, values such as an `ftp://` webhook, a severity of "apocalyptic" or an endpoint of "not a url" were saved and reported as configured. An empty endpoint still switches a tracker off, and the console shows why a save was refused.
- The proxy-history import reads HAR (HTTP Archive) files as well as the XML export, with the same endpoints, parameters and bearer-token identities. A HAR file used to crash the request with HTTP 500 and drop the connection. Any other file now gets a clear error saying what is expected, and the rejected upload is deleted.
- Infrastructure scans cover more ports and say more about each service. The default port list now includes every well-known port (1–1024) as well as the common higher ports, about 1,100 in all; it was 124. A thorough scan of a single host now covers all 65,535 TCP ports (ranges keep the default list). Any HTTP server's `Server` header now gives a product and version, and the page title is recorded with the service, including when the server sends the page after its headers. A Tomcat connector (`Apache-Coyote`) is no longer reported as Apache httpd, so Apache httpd vulnerabilities are no longer matched to it.
- Injection testing now reaches the endpoints the crawler finds. On a single-page app it used to spend its whole request budget on guessed parameter names against the home page and a script file, and never reached API endpoints named in the app's scripts, such as a search endpoint with SQL injection. Endpoint strings with a query (`/search?q=`) are now recorded with their parameters. Known parameters are tested first, API-looking paths before other pages. Script, style and other static files are never targets. A guessed parameter name the endpoint ignores is dropped after two or three requests instead of about a hundred. If the budget runs out with known parameters untested, the run notes say so.
- Reports no longer present informational entries as confirmed weaknesses. The crawler's coverage entry ("Crawler mapped N URL(s) ...") is described as coverage, with readable counts instead of raw data, also for engagements saved earlier. Other informational findings without a specific write-up get a neutral description. Informational entries are no longer listed as key findings. Findings without a risk score are ordered by severity. The finding header no longer shows an empty CWE slot.
- Different findings at the same place are no longer merged into one. Findings that shared a category and a location were treated as one finding, so an exposed backup file disappeared behind an exposed `.env` file, SQL injection and XSS on the same parameter became one finding, and the CSP, cookie and CORS checks kept only their first result. Each built-in check's finding now has its own identity; the same issue reported by two checks or two tools is still merged. Exposed-file evidence now points at the file. Findings saved by earlier versions are still recognised by retests, scheduled comparisons, alerts and trends, so the upgrade does not re-alert them. Findings the old merge hid appear as new on the next scan. Exported SARIF fingerprints for built-in checks change once. The session-cookie check no longer runs in a full scan because the cookie audit reports the same flags for each cookie.
- **Mark false positive** dismisses the finding. It used to record feedback for the local model only, so the finding still counted in the totals, charts and reports, and the page showed nothing after a reload. Now the finding is left out of counts and reports, its row is dimmed and the button stays lit. **Confirm** on a dismissed finding restores it.
- Retests keep a finding's identity. A finding the retest finds again keeps its ID, ticket link and validated status; before, it got a new ID and lost its ticket link. A finding marked as a false positive stays dismissed when a retest reports it again; it used to come back as a new finding.
- Secret scanning ignores documented example keys and filler (for example the AWS documentation key ending in `EXAMPLE`, `sk_live_xxxx…`, or long runs of one character) for every key type, not just generic assignments. Secrets in test, fixture and example code (`tests/`, `fixtures/`, `examples/`, `*_test.go`, `*.spec.ts`, `conftest.py` and the like) are reported at low severity and low confidence as "in test or example code", for you to confirm. They used to be reported as live credentials.
- Sites that answer every path with the same page (single-page apps, catch-all routes) no longer produce "exposed file" findings. The app's own page was reported as a high-severity "Exposed environment file (.env)" and a medium "Backup file accessible". Each probe is now compared with the site's answer for a random path that can't exist; a `.env` must hold `NAME=value` lines with a credential-like name and no HTML; a backup must start with the zip signature. The same comparison applies to the WordPress sensitive-file checks, the undocumented-endpoint check and the admin-exposure control check.
- A scan no longer looks clean when part of it couldn't run. The engagement page lists what was missed: a scanning engine that timed out or failed, a template engine that is missing or has no template set, a crawl that failed, a browser-rendered crawl that couldn't run or finish, and any module whose discovery, checks or validation failed. Notes use the engine's neutral name; details stay in the server log. Optional add-ons the native checks replace are not reported when they simply aren't installed.
- A scan that fails says why: the reason is kept on the engagement and shown on its page, and the full error goes to the server log. Before, it only showed "failed".
- A failure to write the audit trail (a full disk, wrong permissions) no longer aborts the scan. It is logged, and the engagement page says how many audit entries were lost and why.
- Deep Scan: distinct issues on one site (such as "Content-Security-Policy not set" and "Strict-Transport-Security not set") were merged into one finding when added to an engagement, so reports lost all but one; each now stays its own finding. Engagements scanned before this update may show the old merged finding as fixed and the separate ones as new on the next scan.
- Deep Scan capture proxy: requests sent straight to the listener instead of through it are refused (a web page could otherwise use it as a relay, and a name resolving back to it made it call itself until its connection slots ran out), and chunked bodies are checked strictly and against the memory limit before they are read.
- Finding validation: the reflected-XSS and SQL-injection validators probe the parameter the finding names (they sent a fixed probe parameter, so a real XSS could be marked a false positive). A finding without a known parameter stays for review instead of being dismissed, a reflection in a non-HTML response is not reported as exploitable, and POST parameters are sent by POST.
- PDF reports: finding text from the scanned target is escaped before layout. A title or description containing `<` or `&` (such as a confirmed XSS payload) made the full PDF fail with HTTP 500, and could leave sections out.
- Dependency scans report when the vulnerability database couldn't be reached (one informational finding saying no component was checked) instead of returning a clean result. Each advisory is its own finding: two advisories for one package no longer collapse into one, and merged findings keep every reference.
- Reports: `format=md&variant=exec` returns the executive summary in Markdown (it returned the full report), Markdown is served as `text/markdown`, and an unknown `format` is refused with HTTP 400 instead of returning HTML.
- The public API description (`/docs`, `/redoc`, `/openapi.json`) no longer names bundled third-party tools; scan probes use `cvx` markers instead of the old product name.
- Reports: the cover's **Prepared by** reads "<company> — Security Team" (it showed the client's authoriser), and an engagement without an authoriser says "Not recorded" instead of repeating the company.
- Reports: the OWASP column is left empty for a finding whose category is a bare CWE (it printed "OWASP CWE-…").
- Importing generic JSON: a finding whose `asset` is an object uses its identifier, type and label (the target printed as raw JSON under "Targets in scope").
- The Inventory hint no longer names a third-party lookup service.
- A Docker install from a checkout with private files (mode 600, directories 700) no longer stops with `PermissionError` when the console starts: the image makes its code readable for the console's unprivileged user.
- The native install no longer reports "Dependency install failed" after its dependencies installed: the staged copy of the code that pip built in (as root) is removed as root, and a cleanup problem never fails the install.
- Copied data volumes are created with Compose's labels, so `docker compose up` no longer warns that `corvex-redops-ai-models` "already exists but was not created by Docker Compose".
- When the Docker install doesn't come up, the installer says so ("The Docker install didn't come up") instead of "Docker isn't usable here" before trying the native install.
- Windows: `install.ps1` finds an installed Python 3.10–3.12 again (it missed every one and installed another). After installing Python with winget it carries on in the same window; when it really can't, it stops with an error instead of reporting success.
- The AI memory check follows the chosen model: 8 GB for the default 7B model, less for a smaller `CORVEX_AI_MODEL`; `CORVEX_AI_MIN_MEM_MB` overrides it, now on Windows too.
- The headless crawl works in the arm64 image.
- The AI status no longer counts a different size of the same model as the configured one.

## [0.2.1] — 2026-11-19

### Fixes
- The per-username sign-in slowdown no longer resets at the top of each hour.
- Docs: the single-file binary's console is at http://127.0.0.1:8000, not 8080.
- Docs: generic names for bundled engines and practice targets; Premium's Deep Scan payload-fuzzing tab is now labelled "Fuzzer".

## [0.2.0] — 2026-11-18

Corvex-RedOps grows from a command-line scanner into a self-hosted security-testing platform
with a web console and REST API, and this release hardens sign-in, deployment and
portability. Community includes 10 scan types and one workspace; Premium adds the rest (see
the editions table in the README).

### Added
- **Web console and REST API.** Run and follow scans live (pause, resume, stop), triage
  findings, export reports. Interactive API docs at `/docs`.
- **Ten Community scan types:** web, REST/API, infrastructure, WordPress, mobile apps
  (APK/IPA), dependencies (with a CycloneDX SBOM), source code, secrets, proxy-history
  import, and imported scan results (SARIF and common scanner formats; SARIF export).
- **Built-in active checks and injection fuzzing** for the OWASP Top 10 and API Top 10:
  broken object- and function-level authorization, token weaknesses, mass assignment,
  unrestricted file upload, undocumented API endpoints, insecure-deserialization signals,
  and more. An attack-surface crawler, and out-of-band detection with a self-hostable
  callback server.
- **Prioritization:** EPSS and CISA KEV, exploit-availability intelligence (metadata only,
  never exploit code), and a validation planner that shows which findings were confirmed
  automatically and which need manual validation. SLA tracking and service-banner to CVE
  matching.
- **Asset inventory and external attack-surface discovery**, with exposure scoring and
  posture trends.
- **MITRE ATT&CK mapping, an attack-path graph and safe control validation.**
- **Reports** in HTML, Markdown, PDF and DOCX, with an executive summary, compliance mapping
  (OWASP, PCI-DSS, ISO 27001, MITRE ATT&CK) and exploitability and validation coverage.
- **Deep Scan core:** capture and HAR import for passive analysis.
- **An optional local AI layer** (self-hosted) and a self-learning false-positive model.
- **Editions.** Community and Premium, set with `CORVEX_EDITION` or an `EDITION` file;
  Premium-only routes answer HTTP 402 in Community. **Community includes one workspace:** a
  second one is refused (HTTP 403 `workspace_limit`; `corvex init-tenant` exits 1).
  Installs that already have more keep working.
- **Installers** for Linux, macOS and Windows (`install.sh`, `install.ps1`): Docker with a
  native fallback, `--update` / `--down`, and updates from the console.
- **Accounts:** session sign-in, per-workspace API keys, four built-in roles, self-service
  password change, and `corvex reset-password` for recovery.

### Security
- **No default credentials.** The first-run admin gets a random one-time password (the
  installer shows it once and never leaves it on disk) that must be changed at the first
  sign-in. A pinned `CORVEX_ADMIN_PASSWORD` shorter than 12 characters stops the console at
  first boot.
- **Every new password is at least 12 characters.** Existing shorter passwords still sign
  in.
- Passwords are hashed with PBKDF2-HMAC-SHA256 at 600,000 iterations and upgraded at the
  next sign-in.
- Sessions end when a password is changed or reset; roles are read from the database on
  every request.
- Self-service registration is closed by default (`CORVEX_ALLOW_REGISTRATION=1` opens it).
- **Sign-in throttling with no account lockout:** limits per username and address and per
  address (IPv6 by /64), counted before the password check so a burst of parallel requests
  can't get past them, and a per-username slowdown above 50 wrong passwords an hour that
  doesn't hold up other requests.
- **Reverse proxies:** only trusted proxies (`--trusted-proxy`, `CORVEX_TRUSTED_PROXIES`,
  never `*`) may set the client address. Warnings when a trusted proxy is set while the
  console isn't on loopback, and when every client appears to share one address.
- Helper services listen on 127.0.0.1 only; `--listen` / `-Listen` choose the console's
  address, with a warning when it is reachable over plain HTTP.
- **Uploaded archives:** path traversal and symlink escapes are rejected, and an archive
  whose files are all rejected is reported as an error instead of scanning as empty.

### Fixes
- The account database runs SQLite in WAL mode, and the checks made on every signed-in
  request no longer wait behind sign-in writes.
- Scans stop at exactly their time budget, measured on a monotonic clock. The default
  budget is 4 hours (it was 15 minutes, which stopped scans early).
- Archive uploads on macOS and Windows no longer scan as empty.
- On Windows, a session issued just before a password change now ends with it.
- Text files and tool output are read as UTF-8 on every platform.
- Console: severity bars, the posture-trend chart, light-theme readability and discovery
  status messages.
- Installers: the macOS summary, Python detection on Windows, starting Docker on update, a
  port clash on re-run, and quieter output.

### Platforms
- Linux, macOS and Windows; CI tests Python 3.10, 3.11 and 3.12 on all three.
- SQLite 3.24 or newer, including Enterprise Linux 9's 3.34 (tested in CI). The console
  refuses to start on an older SQLite and names the version it found.
- Single-file binaries for Linux x64, macOS arm64 and Windows x64, published with
  SHA256SUMS. They aren't code-signed yet; INSTALL.md explains what that means.

### Docs
- INSTALL.md with steps per OS, network exposure, reverse proxies, the data directory and
  backups (keep the data on a local disk; back up with SQLite's backup API).
- README: the editions table, and the CI status badge in place of a fixed test count.
- A manual QA guide and an architecture guide.

## [0.1.0] — 2026-08-31

First open-source release. End-to-end VAPT pipeline: **scope → scan → normalize
→ validate → prioritize → report**, across four asset types.

### Added
- **Engine**: config loader, structured logging, module interface + registry,
  concurrent workflow runner, CLI (`run`, `modules`, `version`).
- **Normalized findings model** with cross-tool deduplication and provenance.
- **Safety & ops core**: ScopeManager, SafeModeGovernor (safe-mode default;
  intrusive/exploit require explicit opt-in), append-only JSONL audit trail,
  bounded concurrent job queue, per-host rate limiting.
- **Scanning-engine integrations**: port & service discovery, template-based scanning, DAST web scanning, WordPress scanning, OpenAPI/Swagger.
- **Asset modules**: infrastructure, web, WordPress, API (beta).
- **Correlation & risk scoring**: 0–100 risk score (severity + CVSS + confidence
  + validation), host:port attack-chain correlation.
- **Safe exploit validation**: non-destructive reflected-XSS and boolean-based
  SQLi validators; `detected → validated` with evidence, false-positive dismissal.
- **Reporting engine**: client-ready HTML + Markdown reports + engagement JSON,
  with a pluggable AI-narrative hook that degrades to a data-driven summary.
- **Explicit asset typing** in scope files (`wordpress=`, `api=`, …).
- Lab (`docker compose`: two deliberately vulnerable practice apps), example scopes, 66 tests.
- CI workflow provided at `docs/github-actions-ci.yml` — copy to `.github/workflows/ci.yml` to enable GitHub Actions (runs pytest on 3.10–3.12).

### Notes
- Orchestrated tools are optional and detected at runtime; missing tools are
  skipped, never fatal.
- Safe-mode and scope enforcement are enabled by scaffolding but default to a
  permissive `warn` mode; set `enforcement: block` to hard-enforce.

[Unreleased]: https://github.com/sajid-infosec/corvex-redops/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/sajid-infosec/corvex-redops/releases/tag/v0.2.1
[0.2.0]: https://github.com/sajid-infosec/corvex-redops/releases/tag/v0.2.0
[0.1.0]: https://github.com/sajid-infosec/Corvex-RedOps/releases/tag/v0.1.0
