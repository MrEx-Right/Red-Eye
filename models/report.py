from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Tuple

# Every scanner returns one of these. They are the single source of truth
# for result shapes AND for how a result is shown: each class knows its
# panel title, its panel lines (lines) and its verdict (summarize). Adding a
# module means adding a scanner, a result class here and one registry line.

# Severity levels, most severe first. A module's verdict takes the worst
# severity among its findings; modules without findings keep their own status.
CRITICAL, WARN, INFO, OK, UNKNOWN = "critical", "warn", "info", "ok", "unknown"
SEVERITY_RANK = {CRITICAL: 0, WARN: 1, INFO: 2, OK: 3, UNKNOWN: 4}

# The terminal shows this many list items per section; the -o report gets all of them.
PREVIEW_LIMIT = 10

# JS findings that are real credentials, not just noisy matches or endpoints.
JS_CREDENTIALS = ("AWS Access Key", "Google API Key", "Stripe Standard API", "Mailgun API Key")

Finding = Tuple[str, str]           # (severity, text)
Flag = Callable[[str, str], None]   # flag(severity, text) records a finding


def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def list_lines(items: Iterable[Any], full: bool, limit: int = PREVIEW_LIMIT, prefix: str = "  -> ") -> List[str]:
    items = list(items)
    shown = items if full else items[:limit]
    lines = [f"{prefix}{item}" for item in shown]
    if not full and len(items) > limit:
        lines.append(f"  ... and {len(items) - limit} more (full list in the -o report).")
    return lines


def strip_marker(text: str) -> str:
    for marker in ("CRITICAL - ", "CRITICAL: "):
        if text.startswith(marker):
            return text[len(marker):]
    return text


class ScanResult:
    """
    Behaviour shared by every result dataclass.

    lines(full)      -> panel body. full=False trims long lists for the terminal,
                        full=True is used for the saved report.
    summarize(flag)  -> (status, one-line summary); findings are recorded by
                        calling flag(severity, text).
    assess()         -> (severity, summary, findings) — what the dashboard,
                        the findings panel and the JSON report consume.
    """

    TITLE = ""

    def title(self) -> str:
        return f"Source: {self.TITLE or type(self).__name__}"

    def lines(self, full: bool = False) -> List[str]:
        return [str(self)]

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, type(self).__name__

    def assess(self) -> Tuple[str, str, List[Finding]]:
        findings: List[Finding] = []
        status, summary = self.summarize(lambda sev, text: findings.append((sev, text)))
        if findings:
            status = min((sev for sev, _ in findings), key=SEVERITY_RANK.__getitem__)
        return status, summary, findings

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SubdomainResult(ScanResult):
    target_domain: str
    discovered_subdomains: List[str]
    source: str
    error: str = ""

    def title(self) -> str:
        return f"Source: {self.source}"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if self.error:
            out.append(f"Lookup failed: {self.error}")
        out.append(f"Total Subdomains Found: {len(self.discovered_subdomains)}")
        out.extend(list_lines(self.discovered_subdomains, full))
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        if self.error and not self.discovered_subdomains:
            return UNKNOWN, f"lookup failed — {self.error}"
        return INFO, plural(len(self.discovered_subdomains), "subdomain")


@dataclass
class WafResult(ScanResult):
    target_domain: str
    has_waf: bool
    waf_name: str

    TITLE = "WAF Detector"

    def lines(self, full: bool = False) -> List[str]:
        return [
            f"Target: {self.target_domain}",
            f"Protected by WAF: {self.has_waf}",
            f"WAF Provider: {self.waf_name}",
        ]

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, self.waf_name if self.has_waf else "no WAF detected"


@dataclass
class GithubResult(ScanResult):
    target_domain: str
    leaks_found: int = 0
    sample_urls: List[str] = field(default_factory=list)
    total_hits: int = 0
    skipped_reason: str = ""

    TITLE = "GitHub Dorker"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if self.skipped_reason:
            out.append(f"Skipped: {self.skipped_reason}")
        else:
            out.append(f"Potential Leaks Found: {self.leaks_found} (GitHub reports {self.total_hits} total hits)")
            if self.sample_urls:
                out.append("Leak URLs:")
                out.extend(list_lines(self.sample_urls, full))
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        if self.skipped_reason:
            return UNKNOWN, f"skipped — {self.skipped_reason}"
        if self.leaks_found:
            flag(WARN, f"{plural(self.leaks_found, 'potential code leak')} on GitHub")
            return INFO, plural(self.leaks_found, "potential leak")
        return OK, "no leaks"


@dataclass
class TechResult(ScanResult):
    target_domain: str
    technologies: List[str]

    TITLE = "Tech Analyzer"

    def lines(self, full: bool = False) -> List[str]:
        return [
            f"Target: {self.target_domain}",
            f"Detected Stack: {', '.join(self.technologies) if self.technologies else 'Unknown'}",
        ]

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        tech = self.technologies
        if not tech:
            return UNKNOWN, "stack unknown"
        return INFO, ", ".join(tech[:4]) + (f" +{len(tech) - 4}" if len(tech) > 4 else "")


@dataclass
class PortResult(ScanResult):
    target_domain: str
    open_ports: List[int]

    TITLE = "Port Scanner"

    def lines(self, full: bool = False) -> List[str]:
        return [
            f"Target: {self.target_domain}",
            f"Open Ports Found: {', '.join(map(str, self.open_ports)) if self.open_ports else 'None'}",
        ]

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        ports = self.open_ports
        if not ports:
            return INFO, "no open ports"
        return INFO, "open: " + ", ".join(map(str, ports[:8])) + (f" +{len(ports) - 8}" if len(ports) > 8 else "")


@dataclass
class SSLResult(ScanResult):
    target_domain: str
    is_valid: bool
    issuer: str
    days_until_expiry: int
    subject_alt_names: List[str]
    error: str = ""

    TITLE = "SSL/TLS Analyzer"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}", f"Certificate Valid: {self.is_valid}"]
        if self.is_valid:
            out.append(f"Issuer: {self.issuer}")
            soon = " [EXPIRING SOON]" if self.days_until_expiry <= 14 else ""
            out.append(f"Expires In: {self.days_until_expiry} days{soon}")
            out.append(f"Subject Alternative Names: {len(self.subject_alt_names)}")
            out.extend(list_lines(self.subject_alt_names, full))
        elif self.error:
            out.append(f"Reason: {self.error}")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        if not self.is_valid:
            flag(WARN, "TLS certificate invalid" + (f": {self.error}" if self.error else ""))
            return WARN, "invalid" + (f" — {self.error}" if self.error else "")
        if self.days_until_expiry <= 14:
            flag(WARN, f"TLS certificate expires in {self.days_until_expiry} days")
            return INFO, f"expires in {self.days_until_expiry}d · {self.issuer}"
        return OK, f"valid · {self.days_until_expiry}d left · {self.issuer}"


@dataclass
class DirResult(ScanResult):
    target_domain: str
    found_directories: List[str]

    TITLE = "Directory Scanner"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}", f"Discovered Paths: {len(self.found_directories)}"]
        out.extend(list_lines(self.found_directories, full))
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, plural(len(self.found_directories), "path")


@dataclass
class DnsResult(ScanResult):
    target_domain: str
    a_records: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    ns_records: List[str] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    cname_records: List[str] = field(default_factory=list)
    caa_records: List[str] = field(default_factory=list)
    # Security posture. A check that could not be performed stays False in
    # its *_checked flag and is never reported as a vulnerability.
    spf_checked: bool = False
    is_spoofable: bool = False
    dmarc_checked: bool = False
    has_dmarc: bool = False
    dmarc_policy: str = "none"
    has_dkim: bool = False
    dkim_selector: str = ""
    zone_transfer_checked: bool = False
    zone_transfer_vulnerable: bool = False
    zone_transfer_data: List[str] = field(default_factory=list)
    vulnerabilities: List[str] = field(default_factory=list)
    info: List[str] = field(default_factory=list)

    TITLE = "DNS Recon (Extended)"

    def lines(self, full: bool = False) -> List[str]:
        out = [
            f"Target: {self.target_domain}",
            f"A Records: {', '.join(self.a_records) if self.a_records else 'None'}",
            f"NS Records: {', '.join(self.ns_records) if self.ns_records else 'None'}",
            f"MX Records: {', '.join(self.mx_records) if self.mx_records else 'None'}",
        ]
        if self.caa_records:
            out.append(f"CAA Records: {', '.join(self.caa_records)}")
        if not self.spf_checked:
            out.append("SPF Protected: Unknown (lookup failed)")
        else:
            out.append(f"SPF Protected: {'No — VULNERABLE' if self.is_spoofable else 'Yes'}")
        if not self.dmarc_checked:
            out.append("DMARC Policy: Unknown (lookup failed)")
        else:
            out.append(f"DMARC Policy: {'p=' + self.dmarc_policy if self.has_dmarc else 'MISSING — VULNERABLE'}")
        out.append(f"DKIM Detected: {'Yes (selector: ' + self.dkim_selector + ')' if self.has_dkim else 'Not found on common selectors'}")
        if self.zone_transfer_vulnerable:
            out.append("ZONE TRANSFER (AXFR): VULNERABLE — Full zone exposed!")
            out.extend(list_lines(self.zone_transfer_data, full))
        elif self.zone_transfer_checked:
            out.append("Zone Transfer (AXFR): Protected")
        else:
            out.append("Zone Transfer (AXFR): Unknown (check unavailable)")
        if self.vulnerabilities:
            out.append("Vulnerabilities:")
            out.extend(f"  [!] {v}" for v in self.vulnerabilities)
        if self.info:
            out.append("Notes:")
            out.extend(f"  [i] {i}" for i in self.info)
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        summary = f"{len(self.a_records)} A · {len(self.mx_records)} MX · {len(self.ns_records)} NS"
        for v in self.vulnerabilities:
            flag(CRITICAL if v.startswith("ZONE TRANSFER") or "+all" in v else WARN, v)
        if self.vulnerabilities:
            return INFO, summary + f" · {plural(len(self.vulnerabilities), 'issue')}"
        if self.spf_checked and self.dmarc_checked:
            return OK, summary
        return UNKNOWN, summary + " · SPF/DMARC unknown"


@dataclass
class EmailResult(ScanResult):
    target_domain: str
    harvested_emails: List[str]

    TITLE = "Email Harvester"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}", f"Emails Harvested: {len(self.harvested_emails)}"]
        out.extend(list_lines(self.harvested_emails, full))
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, plural(len(self.harvested_emails), "email")


@dataclass
class ArchiveResult(ScanResult):
    target_domain: str
    total_urls_found: int
    interesting_urls: List[str]

    TITLE = "Wayback Machine Archive"

    def lines(self, full: bool = False) -> List[str]:
        out = [
            f"Target: {self.target_domain}",
            f"Historical URLs: {self.total_urls_found}",
            f"Juicy URLs Found: {len(self.interesting_urls)}",
        ]
        out.extend(list_lines(self.interesting_urls, full))
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, f"{len(self.interesting_urls)} juicy of {plural(self.total_urls_found, 'URL')}"


@dataclass
class TakeoverResult(ScanResult):
    target_domain: str
    vulnerable_subdomains: List[str]
    checked_cnames: int = 0
    hosts_checked: int = 0
    host_source: str = ""

    TITLE = "Subdomain Takeover"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if self.hosts_checked:
            out.append(f"Hosts Checked: {self.hosts_checked}" + (f" ({self.host_source})" if self.host_source else ""))
        out.append(f"CNAME'd Subdomains Checked: {self.checked_cnames}")
        out.append(f"Status: {'VULNERABLE' if self.vulnerable_subdomains else 'Secure'}")
        out.extend(list_lines(self.vulnerable_subdomains, full))
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        for sub in self.vulnerable_subdomains:
            flag(CRITICAL, f"Subdomain takeover: {sub}")
        summary = f"{plural(self.checked_cnames, 'CNAME')} checked"
        if self.hosts_checked:
            summary = f"{plural(self.hosts_checked, 'host')} · " + summary
        return (INFO if self.vulnerable_subdomains else OK), summary


@dataclass
class JsResult(ScanResult):
    target_domain: str
    js_files_scanned: int
    secrets_found: dict = field(default_factory=dict)

    TITLE = "JavaScript Analyzer"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}", f"JS Files Scanned: {self.js_files_scanned}"]
        if self.secrets_found:
            out.append("Exposed Secrets & Endpoints:")
            for secret_type, items in self.secrets_found.items():
                out.append(f"  [{secret_type}]")
                out.extend(list_lines(items, full, prefix="   -> "))
        else:
            out.append("No hardcoded secrets or internal endpoints found.")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        hits = sum(len(items) for items in self.secrets_found.values())
        for kind, items in self.secrets_found.items():
            if kind == "Internal API Endpoint":
                continue
            flag(CRITICAL if kind in JS_CREDENTIALS else WARN, f"{kind} in JavaScript ({len(items)} found)")
        return INFO, f"{plural(self.js_files_scanned, 'file')} · {plural(hits, 'hit')}"


@dataclass
class SmResult(ScanResult):
    target_domain: str
    platform_mentions: dict = field(default_factory=dict)

    TITLE = "Social Media & OSINT"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if self.platform_mentions:
            out.append("Platform Mentions Found:")
            for platform, urls in self.platform_mentions.items():
                out.append(f"  [{platform}]")
                out.extend(list_lines(urls, full, prefix="   -> "))
        else:
            out.append("No platform mentions detected.")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, plural(len(self.platform_mentions), "platform")


@dataclass
class BackupResult(ScanResult):
    target_domain: str
    found_backups: List[str]

    TITLE = "Backup & Archive Hunter"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if self.found_backups:
            out.append(f"CRITICAL - Exposed Files Found ({len(self.found_backups)}):")
            out.extend(list_lines(self.found_backups, full, limit=20, prefix="   -> "))
        else:
            out.append("No exposed backups or configuration files found.")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        for path in self.found_backups:
            flag(CRITICAL, f"Exposed file: {path}")
        return (INFO if self.found_backups else OK), plural(len(self.found_backups), "exposed file")


@dataclass
class RobotsResult(ScanResult):
    target_domain: str
    extracted_paths: List[str]

    TITLE = "Robots & Sitemap Scanner"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}", f"Extracted Paths: {len(self.extracted_paths)}"]
        if self.extracted_paths:
            out.extend(list_lines(self.extracted_paths, full))
        else:
            out.append("No paths found.")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        return INFO, plural(len(self.extracted_paths), "path")


@dataclass
class CloudResult(ScanResult):
    target_domain: str
    primary_provider: str
    is_cloudflare: bool
    s3_buckets_found: List[str]

    TITLE = "Cloud Infrastructure & S3 Hunter"

    def lines(self, full: bool = False) -> List[str]:
        out = [
            f"Target: {self.target_domain}",
            f"Primary Provider: {self.primary_provider}",
            f"Behind Cloudflare: {'Yes' if self.is_cloudflare else 'No'}",
        ]
        if self.s3_buckets_found:
            out.append("S3 Buckets Matching the Target's Name (verify ownership):")
            out.extend(list_lines(self.s3_buckets_found, full))
        else:
            out.append("S3 Buckets: None found.")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        for bucket in self.s3_buckets_found:
            flag(WARN, f"S3 bucket matching target name: {bucket}")
        return INFO, self.primary_provider + (" · Cloudflare" if self.is_cloudflare else "")


@dataclass
class BreachResult(ScanResult):
    target_domain: str
    total_leaks: int = 0
    breaches_found: List[str] = field(default_factory=list)
    lookup_ok: bool = False
    error: str = ""

    TITLE = "Breach & Leak Intelligence"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if not self.lookup_ok:
            out.append(f"Lookup failed: {self.error or 'unknown error'} — breach status unknown.")
        elif self.total_leaks > 0:
            out.append(f"CRITICAL - Historical Breaches Found: {self.total_leaks}")
            out.extend(list_lines(self.breaches_found, full, prefix="   -> "))
        else:
            out.append("Clean: No public breaches recorded (Have I Been Pwned).")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        if not self.lookup_ok:
            return UNKNOWN, "lookup failed" + (f" — {self.error}" if self.error else "")
        if self.total_leaks:
            flag(CRITICAL, f"{plural(self.total_leaks, 'historical breach')} (Have I Been Pwned)")
            return INFO, plural(self.total_leaks, "breach")
        return OK, "no public breaches"


@dataclass
class ShodanResult(ScanResult):
    target_domain: str
    ip_address: str = "Unknown"
    organization: str = "Unknown"
    country: str = "Unknown"
    isp: str = "Unknown"
    asn: str = "Unknown"
    open_ports: List[int] = field(default_factory=list)
    banners: List[str] = field(default_factory=list)
    vulns: List[str] = field(default_factory=list)
    hostnames: List[str] = field(default_factory=list)
    os: str = "Unknown"
    tags: List[str] = field(default_factory=list)

    TITLE = "Shodan Intelligence"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}", f"IP Address: {self.ip_address}"]
        if self.organization != "Unknown":
            out.append(f"Organization: {self.organization}")
        if self.country != "Unknown":
            out.append(f"Country: {self.country} | ISP: {self.isp}")
        if self.asn != "Unknown":
            out.append(f"ASN: {self.asn}")
        if self.open_ports:
            out.append(f"Open Ports: {', '.join(map(str, self.open_ports))}")
        else:
            out.append("Open Ports: None detected by InternetDB")
        if self.vulns:
            vulns = self.vulns if full else self.vulns[:PREVIEW_LIMIT]
            out.append(f"CRITICAL - Known CVEs/Vulns: {', '.join(vulns)}")
        else:
            out.append("CVEs: None listed in Shodan InternetDB")
        if self.tags:
            out.append(f"Tags: {', '.join(self.tags)}")
        if self.hostnames:
            hostnames = self.hostnames if full else self.hostnames[:5]
            out.append(f"Hostnames: {', '.join(hostnames)}")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        summary = f"{self.ip_address} · {plural(len(self.open_ports), 'port')}"
        if self.vulns:
            summary += f" · {plural(len(self.vulns), 'CVE')}"
            shown = ", ".join(self.vulns[:5]) + (f" +{len(self.vulns) - 5}" if len(self.vulns) > 5 else "")
            flag(CRITICAL, f"Known CVEs on {self.ip_address}: {shown}")
        return INFO, summary


@dataclass
class HeaderResult(ScanResult):
    target_domain: str
    url_scanned: str = ""
    reachable: bool = False
    security_score: int = 0
    grade: str = "F"
    present_headers: dict = field(default_factory=dict)
    missing_headers: dict = field(default_factory=dict)
    misconfigured_headers: dict = field(default_factory=dict)
    info_leak_headers: dict = field(default_factory=dict)

    TITLE = "HTTP Security Headers"

    def lines(self, full: bool = False) -> List[str]:
        if not self.reachable:
            return [f"Target: {self.target_domain}", "Target unreachable — headers not analyzed."]
        out = [f"Target: {self.url_scanned}", f"Security Grade: {self.grade} ({self.security_score}/100)"]
        if self.missing_headers:
            out.append(f"Missing Headers ({len(self.missing_headers)}):")
            for hdr, meta in self.missing_headers.items():
                out.append(f"  [MISSING/{meta['risk']}] {hdr} — {meta['desc']}")
        if self.misconfigured_headers:
            out.append(f"Misconfigured Headers ({len(self.misconfigured_headers)}):")
            for hdr, val in self.misconfigured_headers.items():
                out.append(f"  [MISCFG] {hdr}: {val}")
        if self.info_leak_headers:
            out.append(f"Info Disclosure Headers ({len(self.info_leak_headers)}):")
            for hdr, val in self.info_leak_headers.items():
                out.append(f"  [LEAK] {hdr}: {val}")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        if not self.reachable:
            return UNKNOWN, "unreachable"
        summary = f"grade {self.grade} ({self.security_score}/100)"
        if self.grade in ("D", "E", "F"):
            flag(WARN, f"Weak security headers: grade {self.grade}, {len(self.missing_headers)} missing")
        elif self.grade in ("A", "A+", "B"):
            return OK, summary
        return INFO, summary


@dataclass
class WhoisResult(ScanResult):
    target_domain: str
    registrar: str = "Unknown"
    registrant_org: str = "Unknown"
    registrant_country: str = "Unknown"
    creation_date: str = "Unknown"
    expiry_date: str = "Unknown"
    updated_date: str = "Unknown"
    name_servers: List[str] = field(default_factory=list)
    status: List[str] = field(default_factory=list)
    dnssec: str = "Unknown"
    is_expired: bool = False
    is_expiring_soon: bool = False
    privacy_protected: bool = False
    source: str = ""
    raw_whois: str = ""

    TITLE = "WHOIS Intelligence"

    def lines(self, full: bool = False) -> List[str]:
        out = [f"Target: {self.target_domain}"]
        if not self.source:
            out.append("No WHOIS data — all sources failed.")
            return out
        out += [
            f"Data Source: {self.source}",
            f"Registrar: {self.registrar}",
            f"Organization: {self.registrant_org}",
            f"Country: {self.registrant_country}",
            f"Created: {self.creation_date}",
        ]
        expiry = f"Expires: {self.expiry_date}"
        if self.is_expired:
            expiry += " [EXPIRED!]"
        elif self.is_expiring_soon:
            expiry += " [EXPIRING SOON — <30 days]"
        out.append(expiry)
        out.append(f"Updated: {self.updated_date}")
        out.append(f"DNSSEC: {self.dnssec}")
        out.append(f"Privacy Protected: {'Yes' if self.privacy_protected else 'No'}")
        if self.name_servers:
            out.append(f"Name Servers: {', '.join(self.name_servers if full else self.name_servers[:4])}")
        if self.status:
            out.append(f"Status: {', '.join(self.status if full else self.status[:3])}")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        if not self.source:
            return UNKNOWN, "no WHOIS data"
        if self.is_expired:
            flag(CRITICAL, f"Domain registration expired ({self.expiry_date})")
        elif self.is_expiring_soon:
            flag(WARN, f"Domain registration expires soon ({self.expiry_date})")
        return INFO, f"{self.registrar} · expires {self.expiry_date[:10]}"


@dataclass
class CdnBypassResult(ScanResult):
    target_domain: str
    main_ip: str
    behind_cdn: bool
    cdn_indicator: str
    mx_hostname: str
    mx_ip: str
    mx_ip_differs: bool
    candidate_origin_ips: List[str] = field(default_factory=list)
    cdn_edge_ips: List[str] = field(default_factory=list)
    confirmed_origin_ip: str = ""
    confirmed_via: str = ""
    hosts_checked: int = 0
    host_source: str = ""

    TITLE = "Origin IP / CDN Bypass Finder"

    def lines(self, full: bool = False) -> List[str]:
        out = [
            f"Target: {self.target_domain}",
            f"Main IP: {self.main_ip}",
            f"Behind CDN/WAF: {'Yes (' + self.cdn_indicator + ')' if self.behind_cdn else 'No'}",
            f"MX Host: {self.mx_hostname} -> {self.mx_ip}" + (" [Differs from main IP]" if self.mx_ip_differs else ""),
        ]
        if self.hosts_checked:
            out.append(f"Hosts Swept: {self.hosts_checked}" + (f" ({self.host_source})" if self.host_source else ""))
        if self.candidate_origin_ips:
            out.append(f"Candidate Origin IPs ({len(self.candidate_origin_ips)}):")
            out.extend(list_lines(self.candidate_origin_ips, full))
        else:
            out.append("Candidate Origin IPs: None found.")
        if self.cdn_edge_ips:
            edges = self.cdn_edge_ips if full else self.cdn_edge_ips[:PREVIEW_LIMIT]
            more = "" if full or len(self.cdn_edge_ips) <= PREVIEW_LIMIT else f" +{len(self.cdn_edge_ips) - PREVIEW_LIMIT} more"
            out.append(f"Ignored CDN Edge IPs: {', '.join(edges)}{more}")
        if self.confirmed_origin_ip:
            out.append(f"CRITICAL - BYPASS CONFIRMED: {self.confirmed_origin_ip} ({self.confirmed_via})")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        summary = f"behind {self.cdn_indicator}" if self.behind_cdn else "no CDN"
        if self.candidate_origin_ips:
            summary += f" · {plural(len(self.candidate_origin_ips), 'candidate')}"
        if self.confirmed_origin_ip:
            flag(CRITICAL, f"Origin IP exposed: {self.confirmed_origin_ip} ({self.confirmed_via})")
        elif self.behind_cdn and self.candidate_origin_ips:
            flag(WARN, f"{plural(len(self.candidate_origin_ips), 'candidate origin IP')} behind the CDN (unconfirmed)")
        return INFO, summary


@dataclass
class JwtResult(ScanResult):
    target_domain: str
    js_files_scanned: int
    tokens_found: int
    decoded_tokens: List[dict] = field(default_factory=list)
    vulnerabilities: List[str] = field(default_factory=list)

    TITLE = "JWT Decoder & Vulnerability Analyzer"

    def lines(self, full: bool = False) -> List[str]:
        out = [
            f"Target: {self.target_domain}",
            f"JS Files Scanned: {self.js_files_scanned}",
            f"JWTs Found: {self.tokens_found}",
        ]
        for token in self.decoded_tokens:
            out.append(f"  [{token['token_preview']}] alg={token['alg']}" + (", EXPIRED" if token['expired'] else ""))
            if token['sensitive_claims']:
                out.append(f"    Sensitive claims exposed: {', '.join(token['sensitive_claims'])}")
            if token.get('privilege_claims'):
                out.append(f"    Privilege claims (tamper targets): {', '.join(token['privilege_claims'])}")
        if self.vulnerabilities:
            out.append("Vulnerabilities:")
            out.extend(f"  [!] {v}" for v in self.vulnerabilities)
        elif self.tokens_found > 0:
            out.append("No vulnerabilities flagged on discovered tokens.")
        return out

    def summarize(self, flag: Flag) -> Tuple[str, str]:
        for v in self.vulnerabilities:
            flag(CRITICAL, strip_marker(v))
        return INFO, f"{plural(self.tokens_found, 'token')} in {plural(self.js_files_scanned, 'file')}"
