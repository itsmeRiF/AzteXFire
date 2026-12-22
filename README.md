# AzteXFire v2.7 · CyberX



## Included capabilities
- Domain parsing and brand matching (exact, substring, heuristic typosquatting)
- Domain parser telemetry on the dashboard: byte-based parsing percentage, lines read, unique domains found, and phase message; status refresh is reduced to every 15 seconds (no page reload)
- Evidence Quality Analyzer for saved Website Intelligence profiles: page text indicators, form action/field metadata, external scripts, brand similarity candidates, screenshot/profile evidence completeness, and JSON export
- Separate suspicion-indicator and evidence-completeness scores; report explicitly avoids automated phishing verdicts and records limitations
- DNS/HTTP reachability checks, bounded same-domain crawl, passive Certificate Transparency subdomain discovery
- Brand list management, import, and optional brand-search-off mode
- NRD input from default path, uploaded TXT/CSV/LOG, or a server-side path
- Pause, resume, skip-next-domain, and stop controls at safe processing checkpoints
- Website Intelligence: public DNS records, RDAP registration metadata, public IP resolution, TLS certificate metadata, selected HTTP security headers, and technology hints
- Statistics dashboard with domain and URL status charts, scan-job metrics, and discovery counters
- Restored Subdomains KPI as a prominent clickable dashboard card, plus a Recent Subdomains dashboard table
- Clickable left sidebar with live counts for all/active/inactive domains, URLs, all/resolved/unresolved subdomains, and Website Intelligence
- Dedicated paginated Domains and Subdomains inventory pages with search and status filters
- Dedicated paginated All URLs page with search and Active / Redirect / Client Error / Server Error / Not Available filters
- Separate Website Intelligence workspace with investigation history, domain profiles, DNS/RDAP/TLS/technology/HTTP observations
- Single-domain Search Website / Domain: checks the local database first, opens the latest saved profile when found, otherwise collects and stores a new intelligence profile automatically
- URL normalization: scheme, path, query, fragment, hostname case and trailing dot do not create separate lookup identities; the same domain resolves to the saved profile
- Automatic website viewport screenshot capture during intelligence scans, manual recapture, authenticated preview and PNG download
- Authenticated local dashboard, first-run admin setup, CSRF protection, cumulative and per-scan ZIP exports
- Additive SQLite migrations; existing v1.0 database tables and records are preserved

## Windows CMD installation
Open Command Prompt (CMD), navigate to this folder, then run:

```bat
py -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m playwright install chromium
python dashboard\app.py
```

Open `http://127.0.0.1:5000`. On first run, create the administrator account. Password must be at least 12 characters.

## Inputs
- Default Domains: `input\dump.txt`
- Default patterns: `input\patterns.txt`
- Add/import brands from the dashboard at runtime.
- Upload or server path inputs are available in the dashboard. Server paths refer to the machine running AzteXFire.

## Website Intelligence
Open the dedicated **Website Intelligence** section. Use **Search Website / Domain** for a single lookup: AzteXFire checks SQLite first and immediately opens the latest saved profile if present; otherwise it performs collection and opens the newly saved profile. URL paths and schemes are normalized to the hostname for lookup. The existing bulk investigation form remains available for up to 25 public domains per submission. Profiles are stored in SQLite and displayed in the separate investigation workspace. Open any profile for its detailed registration, DNS, IP, TLS, technology and HTTP observations. RDAP and DNS responses may be incomplete or rate-limited. Technology fingerprints are heuristic hints, not proof of a specific deployment.

## Safety boundaries
Use only for authorized defensive monitoring. The tool rejects non-global IP addresses and localhost/local hostnames, limits response size/time, bounds crawling and workers, and does not perform port scanning, exploitation, login attempts, or form submissions. Redirects are handled one hop at a time and targets are checked before requesting. **This is not a hardened internet-facing deployment**: keep the dashboard bound to localhost, do not expose it directly to the internet, and use an OS/network egress policy for stronger SSRF protection. Hosting/CDN/IP geolocation is intentionally not treated as proof of ownership or maliciousness.

## Existing database
When launched against an existing v1.0 project database, the app creates additional tables and adds missing columns without dropping existing records. Back up `database\aztexfire.db` before upgrading.

## Notes / current limitations
- The scan runner is a single in-process background thread. A process restart interrupts the current scan; use a persistent task queue for multi-user/production deployments.
- Pause/skip/stop take effect at safe per-domain checkpoints; an in-flight network request is allowed to finish.
- Website Intelligence currently runs up to 25 domains per submitted batch in one background thread. It is not yet a scheduled continuous monitor.
- Brand matching is triage only. Analyst review is required before classifying a site as impersonation or phishing.

### Website screenshots
Website Intelligence automatically attempts a 1440×1000 viewport screenshot for each completed profile. Open a profile to preview, recapture, or download the PNG. Install the browser once with `python -m playwright install chromium`. Screenshot capture is best-effort: if the browser is unavailable or the website blocks rendering, the intelligence profile is still saved and the screenshot error is shown. Browser subrequests are checked for public HTTP(S) destinations; keep the dashboard local and apply OS-level egress controls for stronger network isolation.


## v2.4 dashboard navigation and subdomains
The dashboard now has a left-hand clickable breakdown sidebar. Counts link directly to filtered inventory pages: all domains, active domains, inactive domains, discovered URLs, all subdomains, resolved subdomains, unresolved subdomains, and Website Intelligence. The Subdomains KPI is visible in the main dashboard grid and links to the full subdomain inventory. A Recently Discovered Subdomains table is also shown on the dashboard. Subdomain inventory supports search, resolution filters, and pagination.


## v2.5 evidence quality and parsing telemetry
The NRD parsing progress panel reports file bytes processed, line count and unique domains while the dump is read. It updates in place every 15 seconds without a page reload. After parsing, the progress message changes to brand matching and domain processing.

Open a Website Intelligence profile and select **Evidence quality report**. The report passively inspects the public page using the configured safe HTTP fetcher and records page title, selected language indicators, forms and form destinations, field types (without submitting values), external scripts, favicon links, possible brand-name similarity, and a page-text hash. Download the structured JSON evidence snapshot from the report.

The suspicion indicator score is a transparent heuristic signal tally, not a probability or verdict. Evidence completeness measures whether selected evidence types were available; it is independent of suspicion. A login form, password field, urgency phrase, or brand similarity alone does not establish phishing. The report does not submit credentials or OTPs.


## v2.6 URL-level Website Intelligence

Website Intelligence accepts full public HTTP/HTTPS URLs as well as bare domains. The requested path, parameters, and query string are preserved for HTTP collection and screenshot capture. Profiles are matched by normalized full URL, so different paths on the same host can have separate investigation records. The host remains the basis for DNS, RDAP, IP, and TLS observations. Existing databases are migrated additively with a `target_url` column; existing domain profiles remain readable.

Examples:
- `example.org`
- `https://example.org/login`
- `https://example.org/account/reset?flow=public`

Fragments are removed because they are client-side only and are not sent in HTTP requests. Only public HTTP/HTTPS destinations are supported; URL paths do not bypass the scanner's destination validation.

## v2.7 Email Investigation

Open **Email Investigation** from the dashboard sidebar. Analysts can upload `.eml`, `.txt`, or `.headers` files, or paste raw message headers. The module parses headers only (maximum 256 KB); it does not retain the message body or attachments. Each report records the parsed header evidence, findings and a transparent heuristic risk indicator.

Checks include receiver-reported SPF, DKIM and DMARC results (including ARC fields when present), From / Sender / Reply-To / Return-Path comparisons, Message-ID domain, Received chain, and live DNS TXT policy-presence checks for SPF and DMARC. If a DKIM-Signature contains a selector and signing domain, the module attempts a DNS selector lookup. DNS lookup failures are treated as unavailable evidence, not proof of maliciousness.

**Critical interpretation note:** Authentication-Results and Received-SPF are trustworthy only when added by a trusted receiving mail server. A sender can insert forged copies into a message. Verify the `authserv-id` and the receiving gateway's trusted-header boundary before relying on the reported result. SPF/DKIM/DMARC PASS does not prove the sender's business identity or that the email content is safe. This module is a header triage aid, not a standalone phishing verdict.


## Threat detection and verified-domain workflow

The current build adds a heuristic threat-triage layer and an analyst-managed verified-domain registry:

- **Targeted URL discovery:** checks the submitted homepage and same-host URLs matching authentication, registration, password-recovery, verification, payment, financial, support and file-delivery patterns. It does not recursively crawl every link. External redirects are not followed for targeted discovery.
- **Verified domains:** add domains under **Verified Domains** with organization, source, verifier, expiry and notes. Exact-host matching is the default. Subdomain coverage must be explicitly enabled per entry. Expired and revoked entries do not match. A match bypasses routine scanning and is labelled `VERIFIED GENUINE`.
- **Threat investigation:** manually submit a URL/domain under **Threat Investigation**. Findings are stored in the **Threat Findings** view and included in export bundles.
- **Taxonomy:** the taxonomy catalogue includes phishing, malware, web shell, scam, smishing, punycode, QR-code, phishing dropsite, phishkit archive, brand infringement, credential drop, malware C2/distribution, skimmer, JavaScript resource, fake shop/bank/pharmacy, defacement, investment/crypto scam, support scam, package/survey/game scams, activation scam and customer-logo usage categories.

### Important analyst caveats

Detection is heuristic and evidence-led. A path keyword, page phrase or script signature is an indicator, not proof. Some taxonomy categories (for example QR-code payload analysis, phishkit archive attribution, brand/logo image matching, and authoritative malware-C2 confirmation) are catalogue categories but require dedicated data sources or additional specialised detectors before they can be considered fully automated. Verified status means an analyst-approved allow-list match; it does not prove that the site is uncompromised. Keep verification records current and use analyst override/secondary review where needed.
