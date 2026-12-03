import asyncio
import argparse
import contextlib
import io
import sys
import time
from datetime import datetime, timezone
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

# Windows: Set stdout to UTF-8 for Unicode banner (cp1254 compatibility)
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError, ValueError):
        pass

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

# Bound to the real stdout so the dashboard keeps drawing while scanner
# chatter (plain print calls) is captured with redirect_stdout.
console = Console(file=sys.stdout)

from core.context import ScanContext
from models.report import ScanResult
from utils.domain import normalize_target
from utils.export import build_json_report, is_json_path, redact_proxy, write_json_report
from utils.ui import ScanDashboard, collect_findings, findings_report, render_banner, render_findings, render_header

# Importing our newly forged scanners!
from scanners.subdomain_scanner import SubdomainScanner
from scanners.waf_detector import WafDetector
from scanners.github_dorker import GithubDorker
from scanners.tech_analyzer import TechAnalyzer
from scanners.port_scanner import PortScanner
from scanners.ssl_analyzer import SSLAnalyzer
from scanners.dir_scanner import DirScanner
from scanners.dns_scanner import DnsScanner
from scanners.email_harvester import EmailHarvester
from scanners.archive_scanner import ArchiveScanner
from scanners.takeover_scanner import TakeoverScanner
from scanners.js_analyzer import JsAnalyzer
from scanners.sm_scanner import SmScanner
from scanners.backup_scanner import BackupScanner
from scanners.robots_scanner import RobotsScanner
from scanners.cloud_detector import CloudDetector
from scanners.breach_scanner import BreachScanner
from scanners.shodan_scanner import ShodanScanner
from scanners.header_analyzer import HeaderAnalyzer
from scanners.whois_scanner import WhoisScanner
from scanners.origin_scanner import OriginIPFinder
from scanners.jwt_scanner import JwtDecoder

VERSION = "1.8.0"

# --- THE CORE SCANNER DICTIONARY ---
ALL_SCANNERS = {
    "subdomain": SubdomainScanner,
    "waf": WafDetector,
    "github": GithubDorker,
    "tech": TechAnalyzer,
    "port": PortScanner,
    "ssl": SSLAnalyzer,
    "dir": DirScanner,
    "dns": DnsScanner,
    "email": EmailHarvester,
    "archive": ArchiveScanner,
    "takeover": TakeoverScanner,
    "js": JsAnalyzer,
    "sm": SmScanner,
    "backup": BackupScanner,
    "robots": RobotsScanner,
    "cloud": CloudDetector,
    "breach": BreachScanner,
    "shodan": ShodanScanner,
    "headers": HeaderAnalyzer,
    "whois": WhoisScanner,
    "origin": OriginIPFinder,
    "jwt": JwtDecoder,
}

CRITICAL_MARKERS = ("CRITICAL", "VULNERABILITY", "VULNERABLE")


def format_result(result, full: bool = False) -> Tuple[str, List[str]]:
    """
    Turns a scanner result into (title, lines). With full=False long lists are
    trimmed for the terminal; full=True is used for the saved report. Each
    result class renders itself (models/report.py).
    """
    if isinstance(result, ScanResult):
        return result.title(), result.lines(full)
    return f"Source: {type(result).__name__}", [str(result)]


def render_panel(title: str, lines: List[str]) -> None:
    body = "\n".join(lines)
    critical = any(marker in body for marker in CRITICAL_MARKERS)
    # Text(...) instead of a markup string: scan data like '/search[/q]' or
    # '[eyJ...]' must be printed literally, never parsed as Rich markup.
    console.print(Panel(
        Text(body),
        title=Text(title, style="bold red" if critical else "bold cyan"),
        border_style="red" if critical else "blue",
        expand=False,
    ))


async def run_engine(target: str, stealth: bool, output_file: Optional[str], selected_modules: Optional[str], proxy: Optional[str], delay: float, wordlist: Optional[str], github_token: Optional[str] = None, shodan_key: Optional[str] = None, verbose: bool = False):

    # --- LOGIC: Module Selection & Initialization ---
    notices: List[Text] = []
    explicit = bool(selected_modules)
    if explicit:
        module_names = []
        for m in (m.strip().lower() for m in selected_modules.split(",")):
            if not m:
                continue
            if m in ALL_SCANNERS:
                if m not in module_names:
                    module_names.append(m)
            else:
                notices.append(Text(f"⚠ Unknown module '{m}' skipped.", style="red"))
    else:
        module_names = list(ALL_SCANNERS)

    if proxy:
        direct = [m for m in module_names if ALL_SCANNERS[m].DIRECT_CONTACT]
        if direct and explicit:
            notices.append(Text(f"⚠ Modules {', '.join(direct)} open raw sockets to the target and BYPASS the proxy.", style="yellow"))
        elif direct:
            module_names = [m for m in module_names if m not in direct]
            notices.append(Text(f"⚠ Skipping {', '.join(direct)} in proxy mode (raw sockets cannot use an HTTP proxy). Request them with -m to run anyway.", style="yellow"))

    console.print(render_header(VERSION, target, len(module_names), stealth, proxy, delay, output_file))
    for notice in notices:
        console.print(notice)

    # One shared context per scan: modules that need the same index page, JS
    # files, subdomain list or DNS answers get them computed once. Lookups run
    # on demand, so any subset of modules works on its own.
    context = ScanContext(target, proxy=proxy, delay=delay, stealth=stealth)
    active_scanners = [
        (m, ALL_SCANNERS[m](target, stealth=stealth, proxy=proxy, delay=delay, wordlist=wordlist,
                            github_token=github_token, shodan_key=shodan_key, context=context))
        for m in module_names
    ]

    if not active_scanners:
        console.print("[bold red]✖ No valid modules selected. Aborting scan.[/bold red]")
        return

    # Executing the asynchronous tasks
    # return_exceptions=True: One failing scanner won't abort the others
    started_at = datetime.now(timezone.utc)
    dashboard = ScanDashboard(module_names)
    tasks = [dashboard.track(m, scanner.execute()) for m, scanner in active_scanners]

    # Scanners narrate with print(); keep that out of the dashboard unless -v.
    scanner_log = io.StringIO()
    quiet = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(scanner_log)
    console.print()
    with quiet, Live(dashboard, console=console, refresh_per_second=10, transient=True, redirect_stdout=verbose):
        try:
            results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            dashboard.stop()

    findings = collect_findings(module_names, results)

    full_report_text = f"RED EYE SCAN REPORT FOR: {target}\n"
    full_report_text += "=" * 50 + "\n\n"
    full_report_text += findings_report(findings) + "\n"

    # --- RESULT PROCESSING ---
    try:
        for (module, _), result in zip(active_scanners, results):
            # Catch and log scanner exceptions without breaking the flow
            if isinstance(result, BaseException):
                title = f"Scanner Error: {module}"
                preview = full = [f"{type(result).__name__}: {result}"]
            else:
                title, preview = format_result(result)
                _, full = format_result(result, full=True)

            full_report_text += f"--- [ {title} ] ---\n" + "\n".join(full) + "\n" + "-" * 40 + "\n"
            try:
                render_panel(title, preview)
            except Exception as e:
                # A rendering glitch must never cost the user the saved report
                console.print(Text(f"⚠ Could not render {module} result: {e}", style="red"))

        console.rule(Text("SCAN SUMMARY", style="bold"), style="red")
        console.print(dashboard)
        console.print()
        console.print(render_findings(findings))
    finally:
        if output_file:
            log = scanner_log.getvalue()
            try:
                if is_json_path(output_file):
                    now = time.monotonic()
                    report = build_json_report(
                        version=VERSION,
                        target=target,
                        modules=module_names,
                        results=results,
                        durations={m: row.elapsed(now) for m, row in dashboard.rows.items()},
                        findings=findings,
                        options={
                            "modules": module_names,
                            "stealth": stealth,
                            "delay": delay,
                            "proxy": redact_proxy(proxy),
                            "wordlist": wordlist,
                            "github_token": bool(github_token),
                            "shodan_key": bool(shodan_key),
                        },
                        started_at=started_at,
                        finished_at=datetime.now(timezone.utc),
                        log=log,
                    )
                    write_json_report(output_file, report)
                    kind = "JSON report"
                else:
                    if log:
                        full_report_text += "\nSCANNER LOG\n" + "=" * 50 + "\n" + log
                    with open(output_file, "w", encoding="utf-8") as f:
                        f.write(full_report_text)
                    kind = "Full scan report"
                console.print(Text(f"✔ {kind} saved to: {output_file}", style="bold green"))
            except Exception as e:
                console.print(Text(f"✖ Could not save report. Error: {e}", style="bold red"))

    elapsed = dashboard.finished - dashboard.started
    console.print(Text(f"✔ {len(active_scanners)} module(s) finished in {elapsed:.2f}s.", style="bold green"))


def validate_proxy(proxy: str) -> str:
    parts = urlsplit(proxy)
    if parts.scheme in ("socks4", "socks5", "socks5h"):
        raise ValueError("SOCKS proxies are not supported by aiohttp. Use an HTTP proxy (e.g. Burp on http://127.0.0.1:8080, or Tor through an HTTP bridge such as Privoxy).")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("proxy must look like http://host:port")
    return proxy


def main():

    if len(sys.argv) == 1 or any(a in ("-h", "--help") for a in sys.argv[1:]):
        console.print(render_banner(VERSION))

    parser = argparse.ArgumentParser(
        description="Red Eye - Advanced OSINT & Reconnaissance Framework",
        formatter_class=argparse.RawTextHelpFormatter
    )

    target_group = parser.add_argument_group("Target Specification")
    target_group.add_argument("-t", "--target", help="Single target domain or URL (e.g., target.com, https://target.com, target.com:8443)", required=True)

    scan_group = parser.add_argument_group("Scan Configuration")
    scan_group.add_argument("-m", "--modules", help=f"Comma-separated list of modules ({', '.join(ALL_SCANNERS)}).")
    scan_group.add_argument("-w", "--wordlist", default=None, help="Wordlist name without .txt (e.g., 'common' or 'dir')")
    scan_group.add_argument("-g", "--github-token", default=None, help="GitHub Personal Access Token (required by the github module)")
    scan_group.add_argument("--shodan-key", default=None, help="Shodan API key for full host data (or set SHODAN_API_KEY)")

    perf_group = parser.add_argument_group("Performance & Stealth")
    perf_group.add_argument("-q", "--quiet", action="store_true", help="Stealth mode: Slower requests")
    perf_group.add_argument("-x", "--proxy", help="HTTP/S proxy URL (e.g., http://127.0.0.1:8080)")
    perf_group.add_argument("-d", "--delay", type=float, default=0.0, help="Delay between requests in seconds")

    out_group = parser.add_argument_group("Output Options")
    out_group.add_argument("-o", "--output", help="Save the results to a file: plain text, or JSON when the name ends in .json")
    out_group.add_argument("-v", "--verbose", action="store_true", help="Show live scanner logs above the dashboard")

    args = parser.parse_args()

    # Auto-clean the target: 'https://Example.com/path?x=1' -> 'example.com'
    try:
        clean_target = normalize_target(args.target)
        proxy = validate_proxy(args.proxy) if args.proxy else None
        if args.delay < 0:
            raise ValueError("delay cannot be negative")
    except ValueError as e:
        console.print(Text(f"[!] Invalid argument: {e}", style="bold red"))
        sys.exit(2)

    try:
        asyncio.run(run_engine(
            clean_target,
            args.quiet,
            args.output,
            args.modules,
            proxy,
            args.delay,
            args.wordlist,
            args.github_token,
            args.shodan_key,
            args.verbose,
        ))
    except KeyboardInterrupt:
        console.print("\n[bold red]✖ Engine aborted by user. Exiting cleanly...[/bold red]")
        sys.exit(1)

if __name__ == "__main__":
    main()
