from core.base import BaseScanner
from models.report import SubdomainResult


class SubdomainScanner(BaseScanner):
    """
    Scans for subdomains using Certificate Transparency logs (crt.sh).

    The lookup itself lives in the shared ScanContext: takeover and origin
    consume the same list, and whichever module asks first runs the query.
    """

    async def execute(self) -> SubdomainResult:
        print(f"[*] SubdomainScanner: Collecting subdomains of {self.zone}...")
        lookup = await self.ctx.subdomains()

        if lookup.error:
            print(f"[!] SubdomainScanner: {lookup.error}")
        else:
            print(f"[+] SubdomainScanner: Found {len(lookup.names)} unique subdomains.")

        return SubdomainResult(
            target_domain=self.zone,
            discovered_subdomains=list(lookup.names),
            source=lookup.source,
            error=lookup.error,
        )
