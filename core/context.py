"""
Shared, per-scan state that lets modules feed each other.

Every expensive lookup more than one module needs (the reachable base URL,
the index page, the index page's JavaScript, the crt.sh subdomain list, DNS
answers) is computed at most once per scan, on first demand, and every other
module that asks awaits the same result.

Nothing here depends on which modules were selected: a resource is produced
by whichever module asks for it first. `-m takeover` alone still enumerates
subdomains for itself; with `-m subdomain,takeover` both share one crt.sh
query. So module selection can never leave a consumer without its input.
"""
import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Hashable, List, Optional

from urllib.parse import urljoin

from utils.client import AsyncClient
from utils.dns import DnsAnswer, resolve as doh_resolve
from utils.domain import is_ip, registered_domain, split_target

SCRIPT_SRC = re.compile(r'(?i)src=["\']([^"\']+\.js[^"\']*)["\']')

INDEX_MAX_BYTES = 5_000_000
JS_MAX_BYTES = 10_000_000
JS_CONCURRENCY = 10

# Shared web lookups feed many modules, so they retry once on a dropped
# connection or timeout before giving up for all of them.
SHARED_ATTEMPTS = 2
RETRY_PAUSE = 1.0

CRT_SH_URL = "https://crt.sh/?q=%25.{zone}&output=json"


@dataclass
class Page:
    """The target's index page as served through its base URL (redirects followed)."""
    url: str
    status: int
    text: str
    headers: Any  # aiohttp's CIMultiDictProxy, or None when nothing answered

    @property
    def reachable(self) -> bool:
        return self.status not in (0, 408) and self.headers is not None


@dataclass
class JsBundle:
    """Script URLs referenced by the index page and the bodies that downloaded."""
    urls: List[str] = field(default_factory=list)
    contents: Dict[str, str] = field(default_factory=dict)


@dataclass
class SubdomainLookup:
    names: List[str] = field(default_factory=list)
    source: str = "crt.sh"
    error: str = ""


@dataclass
class HostPlan:
    """The hosts a sweep will check and where they came from."""
    hosts: List[str]
    source: str
    skipped: int = 0


class ScanContext:
    """
    Memoises shared lookups for one scan. Each lookup runs as its own task, so
    a module that gets cancelled never cancels the lookup for the others
    (consumers await it through asyncio.shield).
    """

    def __init__(self, target: str, proxy: Optional[str] = None, delay: float = 0.0, stealth: bool = False):
        self.target = target
        self.host, self.port = split_target(target)
        self.zone = self.host if is_ip(self.host) else registered_domain(self.host)
        self.proxy = proxy
        self.delay = delay
        self.stealth = stealth
        self._tasks: Dict[Hashable, asyncio.Task] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    # ── memoisation ──────────────────────────────────────────────────────
    async def _shared(self, key: Hashable, factory: Callable[[], Awaitable[Any]], cache_failures: bool = True) -> Any:
        loop = asyncio.get_running_loop()
        if loop is not self._loop:
            # Tasks are bound to their event loop; a new asyncio.run starts clean.
            self._loop, self._tasks = loop, {}
        task = self._tasks.get(key)
        if task is None:
            task = loop.create_task(factory())
            self._tasks[key] = task
            if not cache_failures:
                task.add_done_callback(lambda t, k=key: self._forget_if_failed(k, t))
        return await asyncio.shield(task)

    def _forget_if_failed(self, key: Hashable, task: asyncio.Task) -> None:
        failed = task.cancelled() or task.exception() is not None or task.result() is None
        if failed and self._tasks.get(key) is task:
            del self._tasks[key]

    # ── web ──────────────────────────────────────────────────────────────
    async def base_url(self) -> Optional[str]:
        """'https://target' or 'http://target', or None when neither answers."""
        return await self._shared("base_url", self._detect_base_url)

    async def _detect_base_url(self) -> Optional[str]:
        # Every web module depends on this one probe, so a single dropped
        # connection must not mark the whole site unreachable: try twice.
        async with AsyncClient(timeout=10, proxy=self.proxy) as client:
            for attempt in range(SHARED_ATTEMPTS):
                base_url = await client.detect_base_url(self.target)
                if base_url or attempt == SHARED_ATTEMPTS - 1:
                    return base_url
                await asyncio.sleep(RETRY_PAUSE)
        return None

    async def index_page(self) -> Optional[Page]:
        """The index page, or None when the target serves no web site at all."""
        return await self._shared("index_page", self._fetch_index_page)

    async def _fetch_index_page(self) -> Optional[Page]:
        base_url = await self.base_url()
        if not base_url:
            return None
        if self.delay > 0:
            await asyncio.sleep(self.delay)
        async with AsyncClient(timeout=15, proxy=self.proxy) as client:
            for attempt in range(SHARED_ATTEMPTS):
                status, text, headers = await client.fetch(base_url, return_type="text", max_bytes=INDEX_MAX_BYTES)
                if status not in (0, 408) or attempt == SHARED_ATTEMPTS - 1:
                    break
                # Six modules read this page; one transient failure must not blind them all
                await asyncio.sleep(RETRY_PAUSE)
        return Page(url=base_url, status=status, text=text or "", headers=headers)

    async def js_files(self) -> JsBundle:
        """Every <script src> on the index page, downloaded once for js and jwt."""
        return await self._shared("js_files", self._fetch_js_files)

    async def _fetch_js_files(self) -> JsBundle:
        page = await self.index_page()
        if page is None or not page.text:
            return JsBundle()
        urls = sorted({urljoin(page.url, link) for link in SCRIPT_SRC.findall(page.text)})
        bundle = JsBundle(urls=urls)
        if not urls:
            return bundle

        print(f"[*] Shared: downloading {len(urls)} JS file(s) referenced by {page.url}...")
        semaphore = asyncio.Semaphore(JS_CONCURRENCY)
        async with AsyncClient(timeout=10, proxy=self.proxy) as client:
            async def grab(url: str) -> None:
                async with semaphore:
                    if self.delay > 0:
                        await asyncio.sleep(self.delay)
                    status, body, _ = await client.fetch(url, return_type="text", max_bytes=JS_MAX_BYTES)
                if status == 200 and body:
                    bundle.contents[url] = body

            await asyncio.gather(*(grab(url) for url in urls))
        return bundle

    # ── subdomains ───────────────────────────────────────────────────────
    async def subdomains(self) -> SubdomainLookup:
        """Names under the registered domain seen in Certificate Transparency logs."""
        return await self._shared("subdomains", self._enumerate_subdomains)

    async def _enumerate_subdomains(self) -> SubdomainLookup:
        if is_ip(self.zone):
            return SubdomainLookup(error="target is an IP address")
        print(f"[*] Shared: querying crt.sh for *.{self.zone}...")
        url = CRT_SH_URL.format(zone=self.zone)

        # crt.sh is slow and flaky (frequent 502/504), so it gets a long timeout and one retry
        client = AsyncClient(timeout=45, proxy=self.proxy)
        status, data = 0, None
        for attempt in range(2):
            status, data, _ = await client.fetch(url, return_type="json")
            if status == 200:
                break
            if attempt == 0:
                await asyncio.sleep(3)

        if status != 200:
            reason = "timed out" if status == 408 else ("unreachable" if status == 0 else f"HTTP {status}")
            print(f"[!] Shared: crt.sh {reason} for {self.zone}")
            return SubdomainLookup(error=f"crt.sh {reason}")
        if not isinstance(data, list):
            print(f"[!] Shared: could not parse crt.sh JSON for {self.zone}")
            return SubdomainLookup(error="crt.sh returned unparseable data")

        discovered = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            # A certificate can list several names separated by newlines
            for name in str(entry.get("name_value", "")).split("\n"):
                name = name.strip().lower().rstrip(".")
                if name.startswith("*."):
                    name = name[2:]
                # Skip e-mail SANs and names belonging to other domains
                if "@" in name or not (name == self.zone or name.endswith(f".{self.zone}")):
                    continue
                discovered.add(name)
        print(f"[+] Shared: crt.sh lists {len(discovered)} unique names under {self.zone}.")
        return SubdomainLookup(names=sorted(discovered))

    # ── DNS ──────────────────────────────────────────────────────────────
    async def resolve(self, client: AsyncClient, name: str, rtype: str) -> Optional[DnsAnswer]:
        """
        DoH lookup shared across modules (dns, origin and takeover ask for the
        same MX/A records). A failed lookup (None) is not cached, so the next
        caller retries instead of inheriting the failure.
        """
        key = ("dns", name.lower().rstrip("."), rtype)
        return await self._shared(key, lambda: doh_resolve(client, name, rtype), cache_failures=False)


def candidate_hosts(lookup: SubdomainLookup, zone: str, prefixes: List[str], limit: int) -> HostPlan:
    """
    Hosts a sweep should check: names from the subdomain lookup plus the
    module's own guessed prefixes (which also cover a failed lookup). The
    guesses always fit; discovered names fill the rest of `limit`.
    """
    guessed = [f"{p}.{zone}" for p in prefixes]
    discovered = [n for n in lookup.names if n != zone and n not in guessed]
    room = max(0, limit - len(guessed))
    hosts = discovered[:room] + guessed
    if lookup.error:
        source = f"{len(guessed)} common prefixes; {lookup.source} unavailable ({lookup.error})"
    else:
        source = f"{len(discovered[:room])} from {lookup.source} + {len(guessed)} common prefixes"
    skipped = max(0, len(discovered) - room)
    if skipped:
        source += f", {skipped} more skipped (limit {limit})"
    return HostPlan(hosts=hosts, source=source, skipped=skipped)
