# Changelog

All notable changes to the **Red Eye** project will be documented in this file.

## [1.8.0] - 2026-12-04

Modules now feed each other, and scans can be saved as JSON.

### Added
- **Shared scan context (`core/context.py`)**: Lookups that several modules need run once per scan and are shared: the reachable base URL, the index page, the JavaScript files it references, the crt.sh subdomain list and DoH answers. Each lookup runs on first demand, so **any `-m` selection works on its own**. `-m takeover` alone still enumerates subdomains for itself; `-m subdomain,takeover,origin` shares one crt.sh query. A module that gets cancelled never cancels a lookup the others are waiting for, and a failed DNS answer is retried instead of cached. Because many modules now depend on one base-URL probe and one index-page fetch, both retry once on a dropped connection or timeout, so one transient failure cannot mark the site unreachable for every web module.
- **JSON report (`-o report.json`)**: A name ending in `.json` writes a machine-readable report: `findings[]` (severity, module, message; worst first), `modules.<name>` (status, severity, summary, duration and the full result data), the scan options and the scanner log. Proxy credentials are redacted and API keys are recorded only as "provided" flags. Any other file name still gets the plain-text report.
- Offline tests for the context, module selection and the JSON report (`tests/test_pipeline.py`).

### Changed
- **Subdomain takeover** checks the subdomains found in Certificate Transparency logs as well as its 24 common prefixes (up to 600 hosts). If crt.sh is down it falls back to the prefixes and says so. The panel shows how many hosts were checked and where they came from.
- **Origin IP finder** sweeps the CT-log subdomains as well as its leaky prefixes (up to 300 hosts). Because more hosts mean more servers holding a wildcard certificate, a bypass is now confirmed only when the candidate IP serves **the same page** as the CDN (same `<title>`, or a near-identical body), on top of the TLS and no-CDN-headers checks. Candidates are verified concurrently, and only when the target is behind a CDN.
- **`js` and `jwt`** read the same downloaded JavaScript instead of crawling the site twice. **`tech`, `headers`, `cloud`, `email`, `origin`, `jwt`** reuse one index page fetch; `dir`, `backup`, `robots` and `waf` reuse one HTTPS/HTTP probe. `dns`, `origin` and `takeover` share DNS answers.
- **Result rendering moved into the result classes** (`models/report.py`): each class has `lines(full)` for its panel and `summarize()` for its dashboard verdict and findings. The 300-line `if/elif` chains in `redeye.py` and `utils/ui.py` are gone; a new module needs a scanner, a result class and one registry line.
- **Subdomain module** reports a failed crt.sh lookup as *Unknown* instead of "0 subdomains".

### Fixed
- The `headers` result stored the header-check functions in `missing_headers`, which made the result impossible to serialise. It now stores only the description and risk.

## [1.7.0] - 2026-10-24

New terminal interface and logo, plus a reliability pass after a full audit. Many modules were silently reporting wrong results; every fix below is covered by the new offline test suite (`python -m unittest`).

### Fixed
- **Report crash on hostile scan data**: Target-controlled text (e.g. a robots.txt line `Disallow: /search[/q]`) was parsed as Rich markup, crashing the engine before the `-o` report was written. Bracketed data (`[i]` notes, `[eyJ...]` JWT previews) also silently vanished. Results are now rendered as literal text and the report is saved even if a panel fails to render.
- **DNS module false positives on every domain**: HackerTarget's `TYPE : value` output was mis-parsed (no record was ever read, so SPF was always "missing"), the refused-AXFR transcript (`; Transfer failed.`) was flagged as an open zone transfer, and `_dmarc` / `_domainkey` lookups were rejected by the API. Records now come from DNS-over-HTTPS (Cloudflare, Google fallback), AXFR transcripts are parsed for real resource records, and checks that cannot run are shown as *Unknown* instead of *Vulnerable*.
- **Binary backups never detected**: The HTTP client decoded every body strictly as text; `.zip`, `.tar.gz`, `.7z` and other binary files raised a decode error and were treated as unreachable. Bodies are now decoded leniently and probes read only the first bytes.
- **Soft-404 false positives**: `dir` and `backup` reported every path on catch-all sites (184/184 "CRITICAL" backups in testing). Both now calibrate against random paths first (`utils/soft404.py`); `dir` no longer follows redirects, so `/admin -> /login` is reported as a redirect instead of a 200.
- **`-g/--github-token` was never used**: The token was parsed but not passed to any scanner, and anonymous GitHub code search returns 401 — the module always reported "no leaks". The token is now wired through and the module states clearly when it was skipped.
- **Breach module always "Clean"**: Its Leak-Lookup endpoint returned 404 and the error was swallowed. It now queries Have I Been Pwned's public breach catalogue and reports failed lookups as failures.
- **False "BYPASS CONFIRMED" in the origin finder**: Other CDN edge IPs (e.g. a second Cloudflare anycast IP) passed the TLS check. Candidates in Cloudflare ranges are discarded and every candidate must also answer without CDN headers.
- **Proxy leaks**: `subdomain` and `github` ignored `-x`, and `port`/`ssl`/`origin` open raw sockets. All HTTP traffic now uses the proxy; raw-socket modules are skipped in proxy mode unless requested with `-m`. SOCKS proxy URLs are rejected with a clear message (aiohttp does not support them).
- **HTTPS-only modules**: `dir`, `robots`, `cloud` and `backup` now fall back to plain HTTP.
- **Target normalisation**: Paths, query strings, credentials and default ports are stripped; custom ports are kept for web modules; invalid hosts are rejected. Zone-level checks (DNS, subdomains, takeover, WHOIS, breach, GitHub) run against the registered domain, so `www.example.com` no longer reports the apex's SPF/DMARC as missing.
- **WHOIS**: RDAP is now the primary source (the old parser read a `registrarName` key that RDAP does not have); expiry warnings work for RDAP data; HackerTarget quota messages are no longer parsed as WHOIS text.
- **Subdomain takeover**: Only subdomains whose CNAME points at a known service are fingerprinted, against that service's own signature, plus NXDOMAIN detection for claimable services. Previously generic page text like "No such app" was enough.
- **Cloud/S3**: Bucket guesses use the organisation name (`acme` from `www.acme.co.uk`, not `www`); a 403 is reported as "exists, ownership unverified" and only a real `ListBucketResult` is CRITICAL. The `Google Frontend` server header is now recognised.
- **Tech analyzer**: BuiltWith no longer opens its own timeout-less connection (which could hang shutdown); the page is fetched by the async client and handed to BuiltWith.
- **DKIM**: Empty `p=` (revoked) keys and wildcard `_domainkey` records are no longer reported as a configured selector. A missing DKIM selector is now a note, not a vulnerability.
- **Misc**: `-d` shows under "Performance & Stealth"; UDP-only ports removed from the TCP scan; HMAC JWTs (HS384/HS512) are cracked too and previews are distinguishable; `X-XSS-Protection` follows current OWASP advice (`0` or absent); unreachable hosts no longer get an "F" header grade; Python 3.8 claim corrected (3.9+ is required).

### Added
- `--shodan-key` flag (documented since 1.5.0 but never implemented).
- Full lists (emails, archive URLs, takeover candidates, SSL SANs, subdomains) in the `-o` report; the terminal shows a preview.
- `utils/dns.py` (DNS-over-HTTPS), `utils/soft404.py`, `utils/domain.py`, `utils/cdn.py`, pooled `AsyncClient` sessions.
- Offline test suite under `tests/`.

### Changed
- **New terminal interface (`utils/ui.py`)**: A live dashboard replaces the single spinner — every module gets a row with its status, run time and a one-line result as it finishes. The scan ends with a summary table and a **Findings** panel that ranks critical issues and warnings from all modules; the same findings list opens the `-o` report. Scans start with a compact header (target, mode, proxy, delay, report) next to a small eye; the large eye banner is shown with `-h` or when run without arguments.
- **New logo (`utils/eye.py`)**: The third-party braille eye is replaced by an original, procedurally drawn line-art eye (lids, aperture-style iris, target crosshair) in braille dots, so it scales to any size, plus a "RED EYE" block-letter wordmark. `assets/red-eye.png` (used in the README) is rendered from the same logo.
- Scanner progress chatter is kept out of the dashboard and appended to the `-o` report as a scanner log; `-v/--verbose` shows it live instead.
- `requirements.txt`: `aiohttp>=3.9.0`; unused `colorama` and `urllib3` removed.
- All result classes now live in `models/report.py` (duplicate definitions inside scanners removed).

## [1.6.0] - 2026-09-05

### Added
- **Origin IP / CDN Bypass Finder (`origin_scanner.py`)**: Purely passive module that hunts for a target's real origin server IP even when it's hidden behind a CDN/WAF (Cloudflare, Akamai, etc). Resolves the main A-record and fingerprints CDN presence via response headers, compares the MX exchange's IP against the main IP (mail servers are frequently left unproxied), and sweeps a set of common "leaky" subdomain prefixes (`direct`, `origin`, `ftp`, `cpanel`, `mail`, `dev`, `staging`, `api`, `portal`, `webmail`, `autodiscover`) concurrently for IPs that differ from the CDN's. Every candidate IP is then confirmed (not just guessed) via a direct TLS handshake that forces SNI to the real target domain — only a chain-validated match is reported as a confirmed bypass.
- **JWT Decoder & Vulnerability Analyzer (`jwt_scanner.py`)**: Crawls the target's frontend JS files and `Set-Cookie` headers for embedded JWTs, then statically decodes and audits each one: flags `alg: none` signature-bypass tokens, detects expired tokens via the `exp` claim, surfaces sensitive-looking claims (`role`, `admin`, `permissions`, `password`, `secret`, `ssn`, etc.) leaking in the payload, and attempts to crack HS256 signatures against a small built-in list of common weak secrets. No new dependency required — decoding and cracking use only the Python standard library (`base64`, `json`, `hmac`, `hashlib`).

### Changed
- **Main Engine (`redeye.py`)**: Registered `origin` and `jwt` modules to the scanner dictionary. Extended the rendering engine to output the new `CdnBypassResult` and `JwtResult` panels, flagging confirmed origin-IP bypasses and cracked/`alg:none` JWTs as CRITICAL findings. Updated banner version to `1.6.0`.
- **Report Models (`models/report.py`)**: Introduced `CdnBypassResult` and `JwtResult` dataclasses.

## [1.5.0] - 2026-07-05

### Added
- **Shodan Intelligence Scanner (`shodan_scanner.py`)**: Fetches target information using Shodan InternetDB (API Key not required). Extracts open ports, CVEs, CPE banners, hostnames, and tags. Falls back to ip-api.com for GeoIP enrichment. Deep scan mode utilizing full Shodan Host API is available via `SHODAN_API_KEY` or `--shodan-key`.
- **HTTP Security Header Analyzer (`header_analyzer.py`)**: Evaluates the security posture of the target based on OWASP Secure Headers Project. Checks 10 different security headers (HSTS, CSP, X-Frame-Options, etc.), detects 9 info-leak headers (`Server`, `X-Powered-By`), and assigns a security grade from A+ to F.
- **WHOIS Intelligence Scanner (`whois_scanner.py`)**: Performs WHOIS queries without requiring an API key (utilizes HackerTarget and RDAP.org fallback). Gathers Registrar, Organization, Country, Name Servers, DNSSEC status, and expiration dates. Added warnings for domain expiry within 30 days and expired domains.

### Changed
- **Extended DNS Reconnaissance (`dns_scanner.py`)**: Vastly improved DNS analysis.
  - Added DMARC policy evaluation (`none`, `quarantine`, `reject`).
  - Added DKIM selector probing (tests common selectors for cryptographic signing).
  - Added Zone Transfer (AXFR) vulnerability testing.
  - Added extraction for NS and CNAME records.
  - Improved structured output containing explicit "Vulnerabilities" and "Info" flags.
- **Main Engine (`redeye.py`)**: Registered `shodan`, `headers`, and `whois` modules to the scanner dictionary. Extended the rendering engine to beautifully output the results of the newly added scanners and the enhanced DNS data. Updated banner version to `1.4.0`.
- **Report Models (`models/report.py`)**: Introduced `ShodanResult`, `HeaderResult`, and `WhoisResult` dataclasses. Upgraded `DnsResult` to support new metrics (ns_records, cname_records, has_dmarc, dmarc_policy, has_dkim, dkim_selector, zone_transfer_vulnerable, zone_transfer_data, vulnerabilities, info).

### Removed
- **Deep Scan Flag (`-v` / `deep_scan`)**: Completely removed the verbose/deep scan operational mode across the entire framework.
  - **Reason**: The deep scan mode (e.g., scanning 65535 ports, forcing BuiltWith on both HTTP/HTTPS, probing excessive DKIM selectors) was causing frequent timeouts, severe rate-limiting, and firewall blocks, resulting in *less* data being found.
  - **Impact**: Scanners (`port_scanner`, `tech_analyzer`, `dns_scanner`, `shodan_scanner`, `email_harvester`) now run unconditionally in their most optimized and effective state. The `PortScanner` now strictly targets the top 50 critical ports for maximum speed and stealth.

## [v1.4.0] - 2026-04-19
### 💀 Breach Intelligence & Tactical UI Update

- **Breach & Leak Scanner (New Module):** Introduced a highly requested, purely passive OSINT module that cross-references the target domain against massive public breach databases and threat intelligence APIs. This engine asynchronously hunts for compromised employee credentials, exposed passwords, and historical data dumps without sending a single packet to the target infrastructure, providing devastating early-stage leverage.
- **Rich UI & Output Engine (Interface Update):** Completely redesigned the terminal execution environment utilizing the `rich` library. The framework now features an aggressive new ASCII banner, dynamic bouncing-bar progress spinners for asynchronous tasks, and color-coded, border-styled panels for output categorization. Critical vulnerabilities (like missing SPFs, exposed backups, and historical leaks) are now aggressively highlighted in red bounding boxes, ensuring operators never miss a high-value finding amidst the recon noise.

## [v1.3.0] - 2026-04-05
### ☁️ Cloud Footprinting & Passive Recon Update

- **Robots & Sitemap Scanner (New Module):** Introduced a stealthy, passive reconnaissance engine that automatically parses `robots.txt` rules and extracts `<loc>` tags from XML sitemaps (including dynamically discovered sitemap URLs via Regex). This allows operators to silently harvest hidden administrative endpoints and "Disallowed" directories without triggering WAF alerts or relying on noisy directory brute-forcing.
- **Cloud & S3 Detector (New Module):** Deployed an advanced infrastructure analysis engine that utilizes Reverse DNS (PTR) lookups and asynchronous HTTP header inspection to fingerprint the underlying cloud provider (AWS, GCP, Azure, Cloudflare). Furthermore, it features a highly concurrent, semaphore-controlled S3 bucket fuzzer that dynamically generates custom bucket permutations based on the target domain, hunting down critical data exposures in misconfigured public AWS storage.

## [v1.2.0] - 2026-03-23
### 🕵️‍♂️ Deep OSINT & Artifact Recovery Update

- **Social Media & OSINT Engine (New Module):** Deployed a zero-API dorking engine that stealthily scrapes raw HTML search results (via DuckDuckGo Lite) to uncover target mentions across Pastebin, Trello, LinkedIn, and Twitter. This module allows operators to trace external data leaks and digital footprints completely anonymously.
- **Backup & Archive Hunter (New Module):** Introduced a highly targeted fuzzing module designed to hunt down forgotten server backups, database dumps, and residual configuration files. The engine dynamically parses the target's domain name to generate custom, high-probability payloads (e.g., `.zip`, `.sql`, `.bak`) and executes them through our asynchronous concurrency gearbox to uncover catastrophic administrative blunders.

## [v1.1.0] - 2026-03-21
### 🕷️ Arsenal Expansion & Authentication Upgrade

- **JavaScript Secret Hunter (New Module):** Introduced a brand-new reconnaissance engine dedicated to frontend static analysis. The module dynamically crawls targets for referenced JavaScript assets, concurrently downloads them, and utilizes a heavy-duty regex arsenal to extract hardcoded AWS keys, Stripe tokens, Mailgun credentials, and hidden internal API endpoints.
- **GitHub Intelligence Engine (Auth Upgrade):** Upgraded the module with Personal Access Token (PAT) support via the new `-g` flag. Authenticated operators can now completely bypass the restrictive 60 requests/hour anonymous limit, unlocking a massive 5,000 requests/hour capacity for uninterrupted, deep-dive repository scanning.

## [v1.0.2] - 2026-03-18
### ⚙️ Core Stability & Intelligence Tuning

- **Targeted Email Harvester (Smart Filter):** Overhauled the junk filtering logic. Introduced a Target Override feature that natively protects target-specific emails from being discarded. Whitelisted legitimate third-party developer services (e.g., Sentry, Wixpress) to prevent false negatives during deep intel gathering.
- **Dynamic Directory Fuzzer (Pathing Fix):** Hardened execution context reliability. Replaced fragile relative pathing with absolute path resolution. The fuzzer now flawlessly locates and loads custom wordlists regardless of the terminal's working directory or cronjob environment.
- **Tech Stack Analyzer (Thread Safety):** Resolved a critical asynchronous race condition. Eliminated global socket timeout modifications that previously caused thread collisions across the entire scanner suite. The module now relies exclusively on safe, isolated `asyncio.wait_for` mechanics for flawless multi-threading.
- **High-Speed Port Fuzzer (Concurrency Tuning):** Tactically tuned the asynchronous concurrency limit, reducing the active semaphore from 1000 down to 500. This optimization prevents localized network saturation and minimizes packet drops, significantly increasing the accuracy of open-port detection against strict stateful firewalls.

## [v1.0.1] - 2026-03-13
### ⚡ Precision Intelligence & Tactical Evasion Update

- **Subdomain Takeover Sniper (Overhaul):** Deprecated superficial HTTP checks for the takeover module. Integrated direct signature-based error matching for **10+ major cloud providers** (AWS S3, GitHub Pages, Heroku, Azure, etc.) to definitively identify unclaimed CNAME records and potential takeover vectors.
- **GitHub Intelligence Engine (Rate-Limit Evasion):** Added a dynamic evasion mechanism to bypass strict API rate limits. The engine now reads `Retry-After` and `X-RateLimit-Reset` headers to tactically enter sleep mode instead of crashing. Maximized data extraction by implementing `per_page=100` pagination.
- **Dynamic Directory Fuzzer (Protocol Upgrade):** Transitioned the fuzzer to enforce **HTTPS** by default for modern target compatibility. Mandated URL encoding (`urllib.parse.quote`) to prevent custom wordlist payload crashes. Introduced a Dynamic Concurrency Engine (150/20 threads) that automatically shifts gears between speed and stealth modes to prevent target DoS.
- **DNS Architecture Analysis (Precision Patch):** Fixed a critical API index-shifting bug that misparsed MX record priorities and exchange servers. Purged residual quotation marks from TXT/SPF records to ensure pristine, enterprise-grade reporting output.
  
## [1.0.0] - Initial Release (Ghost Protocol Edition)

### 🚀 Added (The Arsenal)
- **Asynchronous Core Engine**: Built heavily on `asyncio` and `aiohttp` for blazing fast, concurrent reconnaissance.
- **11 Heavy-Duty Modules**: 
  - `SubdomainScanner` (crt.sh integration)
  - `WafDetector` (Asynchronous Wafw00f wrapper)
  - `GithubDorker` (Token-authenticated secret hunting)
  - `TechAnalyzer` (BuiltWith stack fingerprinting)
  - `PortScanner` (Deep scan capabilities up to 65k ports)
  - `SSLAnalyzer` (Certificate extraction)
  - `DirScanner` (Concurrent directory brute-forcing)
  - `DnsScanner` (Spoofing & SPF vulnerability checks)
  - `EmailHarvester` (Surface-level scraping)
  - `ArchiveScanner` (Wayback Machine historical URL extraction)
  - `TakeoverScanner` (Dangling DNS detection)
- **Ghost Mode (`-q`) & Tactical Delay (`--delay`)**: Intelligent request throttling, sleep intervals, and random jittering to bypass strict WAFs without burning your IP.
- **Custom Wordlist Loader (`-w`)**: Dynamically load massive `.txt` wordlists into the `DirScanner`. Includes an optimized built-in fallback list.
- **Global Proxy Routing (`-x`)**: Funnel all HTTP/S traffic through Tor, Burp Suite, or any custom proxy.
- **Smart Input Parsing**: Automatically sanitizes target inputs (strips `http://` and `https://` to prevent DNS/Port scanner resolution crashes).
- **Dynamic User-Agent Rotation**: Every HTTP request sent by the `AsyncClient` uses a randomized, modern User-Agent to avoid basic fingerprinting traps.
- **Aggressive Timeouts**: Adjusted internal connection timeouts down to 5 seconds to prevent the engine from stalling on dead endpoints.
- **Unified Reporting**: Clean, structured terminal output blocks for each module with the ability to export the full report to a text file (`-o`).
- **Kaslı Terminal Logosu**: Custom ASCII art banner integrated directly into the help (`-h`) menu and engine startup.