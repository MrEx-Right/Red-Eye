"""
Offline tests for the 1.8.0 pipeline: the shared ScanContext, module
selection (any subset must work on its own), and the JSON report.
"""
import asyncio
import base64
import contextlib
import dataclasses
import io
import json
import os
import tempfile
import threading
import unittest
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rich.console import Console

import models.report as report_models
from core.context import ScanContext, SubdomainLookup, candidate_hosts
from models.report import CRITICAL, ScanResult
from scanners.js_analyzer import JsAnalyzer
from scanners.jwt_scanner import JwtDecoder
from scanners.origin_scanner import page_title, same_site
from scanners.takeover_scanner import COMMON_PREFIXES, TakeoverScanner
from core.context import Page
from utils.dns import DnsAnswer
from utils.export import redact_proxy
import redeye


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# alg:none token embedded in the site's JavaScript
NONE_JWT = ".".join([
    b64(json.dumps({"alg": "none", "typ": "JWT"}).encode()),
    b64(json.dumps({"sub": "1", "role": "admin"}).encode()),
    "",
])

ROUTES = {
    "/": (200, "text/html", b'<html><head><title>Acme</title><script src="/static/app.js"></script>'
                            b'<script src="vendor.js"></script></head><body>Home</body></html>'),
    "/static/app.js": (200, "application/javascript",
                       f'const token = "{NONE_JWT}"; fetch("/api/v1/users");'.encode()),
    "/vendor.js": (200, "application/javascript", b"var AWS='AKIAABCDEFGHIJKLMNOP';"),
    "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /private\n"),
}


class _CountingServer:
    def __init__(self):
        self.hits = Counter()
        hits = self.hits

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path.split("?")[0]
                hits[path] += 1
                status, ctype, body = ROUTES.get(path, (404, "text/html", b"<html>404</html>"))
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.target = f"127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def run_quietly(coro):
    with contextlib.redirect_stdout(io.StringIO()):
        return asyncio.run(coro)


def run_engine_quietly(target: str, output: str, modules: str):
    original = redeye.console
    redeye.console = Console(file=io.StringIO(), width=160, color_system=None)
    try:
        run_quietly(redeye.run_engine(target, False, output, modules, None, 0.0, None))
    finally:
        redeye.console = original


class SharedContextTests(unittest.TestCase):
    def setUp(self):
        self.server = _CountingServer()

    def tearDown(self):
        self.server.close()

    def test_js_and_jwt_share_one_download(self):
        async def go():
            ctx = ScanContext(self.server.target)
            js, jwt = await asyncio.gather(
                JsAnalyzer(self.server.target, context=ctx).execute(),
                JwtDecoder(self.server.target, context=ctx).execute(),
            )
            return js, jwt

        js, jwt = run_quietly(go())
        self.assertEqual(self.server.hits["/static/app.js"], 1)
        self.assertEqual(self.server.hits["/vendor.js"], 1)
        # base URL probe + index page, never one per module
        self.assertLessEqual(self.server.hits["/"], 2)
        self.assertEqual(js.js_files_scanned, 2)
        self.assertIn("AKIAABCDEFGHIJKLMNOP", js.secrets_found["AWS Access Key"])
        self.assertEqual(jwt.tokens_found, 1)
        self.assertTrue(any("alg:none" in v for v in jwt.vulnerabilities))

    def test_each_module_works_alone(self):
        # No shared context passed: every scanner builds its own and still finds everything
        jwt = run_quietly(JwtDecoder(self.server.target).execute())
        js = run_quietly(JsAnalyzer(self.server.target).execute())
        self.assertEqual(jwt.tokens_found, 1)
        self.assertEqual(js.js_files_scanned, 2)

    def test_engine_runs_any_module_subset(self):
        for modules in ("jwt", "js", "headers,tech", "js,jwt,headers,tech,robots"):
            fd, path = tempfile.mkstemp(suffix=".json")
            os.close(fd)
            try:
                run_engine_quietly(self.server.target, path, modules)
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            finally:
                os.remove(path)
            self.assertEqual(list(data["modules"]), modules.split(","), modules)
            for name, entry in data["modules"].items():
                self.assertEqual(entry["status"], "done", f"{modules}: {name} -> {entry.get('error')}")


class ContextUnitTests(unittest.TestCase):
    def test_lookup_runs_once_for_concurrent_callers(self):
        calls = []

        async def go():
            ctx = ScanContext("acme.com")

            async def fake():
                calls.append(1)
                await asyncio.sleep(0.01)
                return SubdomainLookup(names=["a.acme.com"])

            ctx._enumerate_subdomains = fake
            return await asyncio.gather(*(ctx.subdomains() for _ in range(5)))

        results = asyncio.run(go())
        self.assertEqual(len(calls), 1)
        self.assertTrue(all(r.names == ["a.acme.com"] for r in results))

    def test_failed_dns_answer_is_retried(self):
        answers = [None, DnsAnswer(rcode=0, records=["1.2.3.4"])]

        async def go():
            import core.context as context_module
            original = context_module.doh_resolve

            async def fake(client, name, rtype):
                return answers.pop(0)

            context_module.doh_resolve = fake
            try:
                ctx = ScanContext("acme.com")
                first = await ctx.resolve(None, "acme.com", "A")
                second = await ctx.resolve(None, "acme.com", "A")
                third = await ctx.resolve(None, "ACME.com.", "A")  # cached, normalised key
            finally:
                context_module.doh_resolve = original
            return first, second, third

        first, second, third = asyncio.run(go())
        self.assertIsNone(first)
        self.assertEqual(second.records, ["1.2.3.4"])
        self.assertIs(second, third)

    def test_cancelled_consumer_does_not_cancel_shared_lookup(self):
        async def go():
            ctx = ScanContext("acme.com")

            async def slow():
                await asyncio.sleep(0.05)
                return SubdomainLookup(names=["x.acme.com"])

            ctx._enumerate_subdomains = slow
            impatient = asyncio.ensure_future(ctx.subdomains())
            await asyncio.sleep(0)
            impatient.cancel()
            return await ctx.subdomains()

        self.assertEqual(asyncio.run(go()).names, ["x.acme.com"])

    def test_shared_index_fetch_retries_a_dropped_connection(self):
        import core.context as context_module
        calls = []

        class FlakyClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return None

            async def detect_base_url(self, target):
                calls.append("probe")
                return None if calls.count("probe") == 1 else f"http://{target}"

            async def fetch(self, url, **kwargs):
                calls.append("fetch")
                return (0, None, None) if calls.count("fetch") == 1 else (200, "<html>ok</html>", {})

        original, original_pause = context_module.AsyncClient, context_module.RETRY_PAUSE
        context_module.AsyncClient, context_module.RETRY_PAUSE = FlakyClient, 0
        try:
            page = asyncio.run(ScanContext("acme.com").index_page())
        finally:
            context_module.AsyncClient, context_module.RETRY_PAUSE = original, original_pause
        self.assertEqual(page.status, 200)
        self.assertEqual(page.text, "<html>ok</html>")
        self.assertEqual(calls.count("probe"), 2)
        self.assertEqual(calls.count("fetch"), 2)

    def test_candidate_hosts_merge_and_limit(self):
        lookup = SubdomainLookup(names=["acme.com", "shop.acme.com", "vpn.acme.com", "www.acme.com"])
        plan = candidate_hosts(lookup, "acme.com", ["www", "dev"], limit=10)
        self.assertEqual(plan.hosts, ["shop.acme.com", "vpn.acme.com", "www.acme.com", "dev.acme.com"])
        self.assertIn("2 from crt.sh", plan.source)

        tight = candidate_hosts(lookup, "acme.com", ["www", "dev"], limit=3)
        self.assertEqual(tight.hosts, ["shop.acme.com", "www.acme.com", "dev.acme.com"])
        self.assertEqual(tight.skipped, 1)

        failed = candidate_hosts(SubdomainLookup(error="crt.sh timed out"), "acme.com", ["www"], limit=10)
        self.assertEqual(failed.hosts, ["www.acme.com"])
        self.assertIn("unavailable", failed.source)

    def test_takeover_sweeps_ct_names_and_survives_lookup_failure(self):
        checked = []

        async def go(lookup):
            ctx = ScanContext("acme.com")

            async def fake_subdomains():
                return lookup

            async def fake_resolve(client, name, rtype):
                checked.append(name)
                return DnsAnswer(rcode=3)

            ctx.subdomains = fake_subdomains
            ctx.resolve = fake_resolve
            return await TakeoverScanner("acme.com", context=ctx).execute()

        result = run_quietly(go(SubdomainLookup(names=["legacy-shop.acme.com"])))
        self.assertIn("legacy-shop.acme.com", checked)
        self.assertEqual(result.hosts_checked, len(COMMON_PREFIXES) + 1)

        checked.clear()
        result = run_quietly(go(SubdomainLookup(error="crt.sh unreachable")))
        self.assertEqual(result.hosts_checked, len(COMMON_PREFIXES))
        self.assertIn("unavailable", result.host_source)

    def test_origin_confirmation_requires_same_page(self):
        cdn_page = Page(url="https://acme.com", status=200, text="<title> Acme  Shop </title>", headers={})
        self.assertTrue(same_site(cdn_page, 200, "<html><title>Acme Shop</title>"))
        self.assertFalse(same_site(cdn_page, 200, "<title>Acme Mail Login</title>"))
        self.assertFalse(same_site(cdn_page, 0, None))
        self.assertEqual(page_title("<TITLE>\n Hi \n</TITLE>"), "hi")


class JsonReportTests(unittest.TestCase):
    def test_every_result_class_is_json_serialisable(self):
        classes = [c for c in vars(report_models).values()
                   if isinstance(c, type) and issubclass(c, ScanResult) and c is not ScanResult]
        self.assertEqual(len(classes), 22)
        for cls in classes:
            required = {f.name: [] if "List" in str(f.type) else ("" if f.type is str or f.type == "str" else 0)
                        for f in dataclasses.fields(cls)
                        if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING}
            instance = cls(**required)
            json.dumps(instance.to_dict())
            instance.lines(full=True)
            instance.assess()

    def test_engine_writes_json_report(self):
        server = _CountingServer()
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            run_engine_quietly(server.target, path, "jwt,robots")
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        finally:
            os.remove(path)
            server.close()

        self.assertEqual(data["tool"], "Red Eye")
        self.assertEqual(data["version"], redeye.VERSION)
        self.assertEqual(data["target"], server.target)
        self.assertEqual(data["options"]["modules"], ["jwt", "robots"])
        self.assertEqual(data["modules"]["robots"]["data"]["extracted_paths"], ["/private"])
        self.assertEqual(data["modules"]["jwt"]["result_type"], "JwtResult")
        self.assertEqual(data["summary"]["critical"], 1)
        self.assertEqual(data["findings"][0]["severity"], CRITICAL)
        self.assertEqual(data["findings"][0]["module"], "jwt")
        self.assertIsInstance(data["scanner_log"], list)

    def test_text_report_is_unchanged_for_other_extensions(self):
        server = _CountingServer()
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        try:
            run_engine_quietly(server.target, path, "robots")
            with open(path, encoding="utf-8") as f:
                text = f.read()
        finally:
            os.remove(path)
            server.close()
        self.assertTrue(text.startswith("RED EYE SCAN REPORT FOR:"))
        self.assertIn("/private", text)

    def test_proxy_credentials_are_redacted(self):
        self.assertEqual(redact_proxy("http://user:pw@127.0.0.1:8080"), "http://***@127.0.0.1:8080")
        self.assertEqual(redact_proxy("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertIsNone(redact_proxy(None))


if __name__ == "__main__":
    unittest.main()
