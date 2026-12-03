import asyncio
import difflib
import re
import socket
import ssl
from typing import List, Optional, Set
from core.base import BaseScanner
from core.context import Page, candidate_hosts
from utils.client import AsyncClient
from utils.cdn import cdn_from_headers, is_cloudflare_ip
from utils.domain import is_ip
from models.report import CdnBypassResult

# Common "leaky" prefixes that admins often forget to route through the CDN/WAF.
LEAKY_PREFIXES = [
    "direct", "origin", "origin-www", "ftp", "cpanel", "mail",
    "dev", "staging", "api", "portal", "webmail", "autodiscover",
]

# Hosts swept per scan (prefix guesses + crt.sh names) and candidate IPs
# that get the TLS + HTTP confirmation pass.
MAX_HOSTS = 300
MAX_CONFIRM = 60

_TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def page_title(html: Optional[str]) -> str:
    match = _TITLE.search(html or "")
    return " ".join(match.group(1).split()).lower() if match else ""


def same_site(reference: Optional[Page], status: int, body: Optional[str]) -> bool:
    """
    Does a direct answer look like the site the CDN serves? A wildcard
    certificate makes every server of the organisation pass the TLS check,
    so the page itself has to match too: same <title>, or, for title-less
    pages, the same status and a near-identical body.
    """
    if status in (0, 408) or body is None:
        return False
    if reference is None or not reference.reachable:
        return True  # nothing to compare against; the TLS + CDN checks decide
    title = page_title(reference.text)
    if title:
        return page_title(body) == title
    return status == reference.status and difflib.SequenceMatcher(None, reference.text[:4096], body[:4096]).quick_ratio() > 0.8


class OriginIPFinder(BaseScanner):
    """
    Hunts for a target's real origin server IP even when it's hidden behind
    a CDN/WAF (Cloudflare, Akamai, etc). DNS resolution of likely-leaky
    hostnames produces candidates; each candidate is then confirmed with a
    direct TLS handshake (SNI forced to the real domain) and an HTTP request
    proving the answer does not come from yet another CDN edge and serves
    the same site.

    Hostnames swept are the common leaky prefixes plus the subdomains found
    in Certificate Transparency logs (shared with the subdomain module).
    """

    DIRECT_CONTACT = True  # TLS handshakes go straight to candidate IPs

    async def _resolve_ipv4(self, client: AsyncClient, hostname: str) -> List[str]:
        answer = await self.ctx.resolve(client, hostname, "A")
        if answer is not None:
            return answer.records
        # DoH unreachable: fall back to the system resolver
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(hostname, None, family=socket.AF_INET)
            return sorted({info[4][0] for info in infos})
        except Exception:
            return []

    async def _get_mx_hostname(self, client: AsyncClient) -> str:
        """Grabs the highest-priority MX exchange hostname."""
        answer = await self.ctx.resolve(client, self.zone, "MX")
        if not answer or not answer.records:
            return ""
        best = None
        for record in answer.records:
            priority, _, exchange = record.partition(" ")
            if not exchange:
                continue  # Null MX ('0 .') — domain accepts no mail
            key = int(priority) if priority.isdigit() else 65535
            if best is None or key < best[0]:
                best = (key, exchange)
        return best[1] if best else ""

    async def _confirm_via_cert(self, candidate_ip: str) -> bool:
        """
        Connects directly to candidate_ip on port 443 but forces SNI to the
        real target domain. A successful, chain-validated handshake proves
        this IP holds a valid certificate for the target.
        """
        def fetch_cert():
            ctx = ssl.create_default_context()
            with socket.create_connection((candidate_ip, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                    return ssock.getpeercert()

        try:
            cert = await asyncio.to_thread(fetch_cert)
            return bool(cert)
        except Exception:
            return False

    async def _probe_direct(self, client: AsyncClient, candidate_ip: str):
        """Asks the IP itself for the site (Host header + SNI set to the target)."""
        return await client.fetch(
            f"https://{candidate_ip}/", headers={"Host": self.host},
            server_hostname=self.host, return_type="text", allow_redirects=False, max_bytes=65536
        )

    async def execute(self) -> CdnBypassResult:
        print(f"[*] OriginIPFinder: Hunting for the real origin IP behind {self.host}...")

        async with AsyncClient(timeout=8, proxy=self.proxy) as client:
            main_ips: Set[str] = set(await self._resolve_ipv4(client, self.host))
            main_ip = sorted(main_ips)[0] if main_ips else ""

            page = await self.ctx.index_page()
            cdn_indicator = cdn_from_headers(page.headers if page else None)
            if not cdn_indicator and main_ips and all(is_cloudflare_ip(ip) for ip in main_ips):
                cdn_indicator = "Cloudflare (IP range)"
            behind_cdn = cdn_indicator is not None

            if self.delay > 0:
                await asyncio.sleep(self.delay)

            # --- Lead 1: MX exchange often sits outside the CDN ---
            mx_hostname = await self._get_mx_hostname(client)
            mx_ips = await self._resolve_ipv4(client, mx_hostname) if mx_hostname else []
            mx_ip = mx_ips[0] if mx_ips else ""
            mx_differs = bool(mx_ip and main_ips and mx_ip not in main_ips)

            # --- Lead 2: sweep leaky prefixes + CT-log subdomains concurrently ---
            hosts: List[str] = []
            host_source = ""
            if not is_ip(self.host):
                plan = candidate_hosts(await self.ctx.subdomains(), self.zone, LEAKY_PREFIXES, MAX_HOSTS)
                hosts = [h for h in plan.hosts if h != self.host]
                host_source = plan.source
                print(f"[*] OriginIPFinder: Sweeping {len(hosts)} hostnames ({plan.source})...")

            candidate_ips: Set[str] = set()
            semaphore = asyncio.Semaphore(8)

            async def check_host(hostname: str):
                async with semaphore:
                    if self.delay > 0:
                        await asyncio.sleep(self.delay)
                    for sub_ip in await self._resolve_ipv4(client, hostname):
                        if sub_ip not in main_ips:
                            candidate_ips.add(sub_ip)

            await asyncio.gather(*(check_host(h) for h in hosts))

            if mx_differs:
                candidate_ips.add(mx_ip)

            # Other Cloudflare anycast IPs are just more edges, not origins
            cdn_edges = sorted(ip for ip in candidate_ips if is_cloudflare_ip(ip))
            candidate_ips -= set(cdn_edges)

            # --- Confirmation pass: valid cert for the target, no CDN in front,
            # and the same site as the CDN serves. Only meaningful behind a CDN.
            confirmed: List[str] = []
            if behind_cdn and candidate_ips:
                confirm_semaphore = asyncio.Semaphore(10)

                async def confirm(ip: str) -> None:
                    async with confirm_semaphore:
                        if not await self._confirm_via_cert(ip):
                            return
                        status, body, headers = await self._probe_direct(client, ip)
                        if cdn_from_headers(headers):
                            cdn_edges.append(ip)
                        elif same_site(page, status, body):
                            confirmed.append(ip)

                to_confirm = sorted(candidate_ips)[:MAX_CONFIRM]
                print(f"[*] OriginIPFinder: Verifying {len(to_confirm)} candidate IP(s) over TLS...")
                await asyncio.gather(*(confirm(ip) for ip in to_confirm))
            candidate_ips -= set(cdn_edges)

        confirmed_ip = sorted(confirmed)[0] if confirmed else ""
        confirmed_via = (f"valid TLS certificate for {self.host} served directly by {confirmed_ip}, "
                         "no CDN headers, same page as the CDN") if confirmed_ip else ""

        if confirmed_ip:
            print(f"[+] OriginIPFinder: BYPASS CONFIRMED! Real origin is {confirmed_ip}.")
        elif candidate_ips:
            print(f"[+] OriginIPFinder: Found {len(candidate_ips)} candidate IP(s), none confirmed behind a CDN.")
        else:
            print("[-] OriginIPFinder: No origin bypass candidates found. Target may be fully proxied.")

        return CdnBypassResult(
            target_domain=self.host,
            main_ip=main_ip or "Unresolved",
            behind_cdn=behind_cdn,
            cdn_indicator=cdn_indicator or "None detected",
            mx_hostname=mx_hostname or "None found",
            mx_ip=mx_ip or "Unresolved",
            mx_ip_differs=mx_differs,
            candidate_origin_ips=sorted(candidate_ips),
            cdn_edge_ips=sorted(set(cdn_edges)),
            # A "bypass" only means something when there is a CDN to bypass
            confirmed_origin_ip=confirmed_ip,
            confirmed_via=confirmed_via,
            hosts_checked=len(hosts),
            host_source=host_source,
        )
