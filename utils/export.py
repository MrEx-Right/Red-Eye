"""
Machine-readable scan report (-o report.json).

The layout is stable and flat enough for jq:
    .findings[]                 every critical/warn/info finding, worst first
    .modules.<name>.status      "done" | "error"
    .modules.<name>.data        the module's result dataclass, field by field
"""
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from models.report import CRITICAL, INFO, WARN, ScanResult

SCHEMA_VERSION = 1


def is_json_path(path: Optional[str]) -> bool:
    return bool(path) and path.lower().endswith(".json")


def redact_proxy(proxy: Optional[str]) -> Optional[str]:
    """Drops credentials from a proxy URL before it is written to disk."""
    if not proxy:
        return None
    parts = urlsplit(proxy)
    if not (parts.username or parts.password):
        return proxy
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"***@{host}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def iso(timestamp: datetime) -> str:
    return timestamp.astimezone(timezone.utc).isoformat(timespec="seconds")


def build_json_report(
    *,
    version: str,
    target: str,
    modules: Sequence[str],
    results: Sequence[Any],
    durations: Dict[str, Optional[float]],
    findings: List[Tuple[str, str, str]],
    options: Dict[str, Any],
    started_at: datetime,
    finished_at: datetime,
    log: str = "",
) -> Dict[str, Any]:
    module_reports: Dict[str, Any] = {}
    failed = 0
    for module, result in zip(modules, results):
        duration = durations.get(module)
        entry: Dict[str, Any] = {"duration_seconds": round(duration, 3) if duration is not None else None}
        if isinstance(result, BaseException):
            failed += 1
            entry.update(status="error", error=f"{type(result).__name__}: {result}")
        elif isinstance(result, ScanResult):
            severity, summary, _ = result.assess()
            entry.update(status="done", severity=severity, summary=summary,
                         result_type=type(result).__name__, data=result.to_dict())
        else:
            entry.update(status="done", severity=INFO, summary=type(result).__name__,
                         result_type=type(result).__name__, data=str(result))
        module_reports[module] = entry

    return {
        "tool": "Red Eye",
        "version": version,
        "schema_version": SCHEMA_VERSION,
        "target": target,
        "started_at": iso(started_at),
        "finished_at": iso(finished_at),
        "duration_seconds": round((finished_at - started_at).total_seconds(), 3),
        "options": options,
        "summary": {
            "modules": len(modules),
            "failed_modules": failed,
            "critical": sum(f[0] == CRITICAL for f in findings),
            "warnings": sum(f[0] == WARN for f in findings),
        },
        "findings": [{"severity": sev, "module": module, "message": text} for sev, module, text in findings],
        "modules": module_reports,
        "scanner_log": log.splitlines(),
    }


def write_json_report(path: str, report: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        # default=str: aiohttp header proxies or datetimes inside a result never break the dump
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        f.write("\n")
