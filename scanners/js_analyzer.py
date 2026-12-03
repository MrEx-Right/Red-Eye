import re
from collections import defaultdict
from core.base import BaseScanner
from models.report import JsResult

# Secret hunting regex arsenal
REGEX_ARSENAL = {
    "AWS Access Key": re.compile(r'AKIA[0-9A-Z]{16}'),
    "Google API Key": re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
    "Stripe Standard API": re.compile(r'[sr]k_live_[0-9a-zA-Z]{24}'),
    "Mailgun API Key": re.compile(r'key-[0-9a-zA-Z]{32}'),
    "Generic Secret/Token": re.compile(r'(?i)(?:secret|token|api_key|password)["\'\s:=]+([a-zA-Z0-9\-_=]{16,64})'),
    "Internal API Endpoint": re.compile(r'(?i)["\'](\/api\/[a-zA-Z0-9\-\/v_]+)["\']'),
}

class JsAnalyzer(BaseScanner):
    """
    Statically analyzes the JavaScript files referenced by the target's index
    page for hardcoded secrets, API keys and hidden internal endpoints.
    The files are downloaded once per scan by the shared context (the jwt
    module reads the same bundle).
    """
    async def execute(self) -> JsResult:
        print(f"[*] JsAnalyzer: Hunting for hardcoded secrets in JS files on {self.target}...")

        page = await self.ctx.index_page()
        if page is None or not page.text:
            print(f"[-] JsAnalyzer: Could not fetch main page for {self.target}. Aborting JS scan.")
            return JsResult(target_domain=self.target, js_files_scanned=0)

        bundle = await self.ctx.js_files()
        if not bundle.urls:
            print("[-] JsAnalyzer: No external JS files found on the index page.")
            return JsResult(target_domain=self.target, js_files_scanned=0)

        print(f"[*] JsAnalyzer: Scanning {len(bundle.contents)} of {len(bundle.urls)} JS files that downloaded...")

        found_secrets = defaultdict(set)
        for js_content in bundle.contents.values():
            for secret_name, pattern in REGEX_ARSENAL.items():
                for match in pattern.findall(js_content):
                    # If regex has groups, match is a string. If not, match is the whole matched string.
                    clean_match = match.strip() if isinstance(match, str) else match[0].strip()
                    # Basic false positive filter for generic tokens
                    if len(clean_match) >= 8 and not clean_match.isnumeric():
                        found_secrets[secret_name].add(clean_match)

        total_secrets = sum(len(v) for v in found_secrets.values())

        if total_secrets > 0:
            print(f"[+] JsAnalyzer: BINGO! Uncovered {total_secrets} potential secrets/endpoints across {len(bundle.urls)} JS files.")
        else:
            print("[-] JsAnalyzer: JS files look clean. No obvious hardcoded secrets found.")

        # Convert sets to sorted lists for the final report
        report_secrets = {k: sorted(v) for k, v in found_secrets.items()}

        return JsResult(
            target_domain=self.target,
            js_files_scanned=len(bundle.urls),
            secrets_found=report_secrets
        )
