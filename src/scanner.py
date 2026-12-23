"""Static scanner for 2027 SaaS Auth & API deprecations."""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .catalog import (
    CATALOG_LAST_VERIFIED,
    DEPRECATION_CATALOG,
    PLATFORM_LABELS,
    DeprecationEntry,
)

_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}


def _compile_entry(entry: DeprecationEntry) -> Dict[str, Any]:
    return {
        "entry": entry,
        "pattern": re.compile(entry.pattern) if entry.pattern else None,
        "require_file": re.compile(entry.require_file_pattern) if entry.require_file_pattern else None,
        "exclude_line": re.compile(entry.exclude_line_pattern) if entry.exclude_line_pattern else None,
        "match_path": re.compile(entry.match_path_pattern) if entry.match_path_pattern else None,
    }


_COMPILED_RULES = [_compile_entry(entry) for entry in DEPRECATION_CATALOG]


def parse_reference_date(value: Optional[str] = None) -> dt.date:
    if value:
        return dt.date.fromisoformat(value.strip()[:10])
    return dt.datetime.now(dt.timezone.utc).date()


def classify_urgency(days_until: int, base_severity: str = "MEDIUM") -> Tuple[str, str]:
    if days_until < 0:
        return "PASSED", "CRITICAL"
    if days_until <= 30:
        return "IMMINENT", "CRITICAL"
    if days_until <= 60:
        sev = "HIGH" if _SEVERITY_RANK.get(base_severity, 2) < _SEVERITY_RANK["HIGH"] else base_severity
        return "DEPRECATED", sev
    if days_until <= 120:
        return "DEPRECATED", base_severity
    return "UPCOMING", "LOW"


def _normalize_platforms(platforms: Optional[Sequence[str]]) -> Optional[set[str]]:
    if not platforms:
        return None
    normalized = {p.strip().lower().replace("-", "_").replace(" ", "_") for p in platforms if p and p.strip()}
    return normalized or None


def scan_text(
    path: str,
    content: str,
    reference_date: dt.date,
    days_ahead: int = 0,
    include_already_shutdown: bool = True,
    platforms: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    platform_filter = _normalize_platforms(platforms)

    norm_path = path.replace("\\", "/")
    lines = content.splitlines() if content else []

    for rule in _COMPILED_RULES:
        entry: DeprecationEntry = rule["entry"]
        if platform_filter and entry.platform not in platform_filter:
            continue

        shutdown_dt = dt.date.fromisoformat(entry.shutdown_date)
        days_until = (shutdown_dt - reference_date).days
        if not include_already_shutdown and days_until < 0:
            continue
        if days_ahead > 0 and days_until > days_ahead:
            continue

        status, severity = classify_urgency(days_until, entry.base_severity)

        if rule["match_path"] is not None:
            if rule["match_path"].search(norm_path):
                findings.append(
                    {
                        "file": path,
                        "line": 1,
                        "column": 1,
                        "platform": entry.platform,
                        "platformLabel": PLATFORM_LABELS.get(entry.platform, entry.platform),
                        "matchedText": norm_path.rsplit("/", 1)[-1],
                        "canonicalId": entry.id,
                        "kind": entry.kind,
                        "category": entry.category,
                        "status": status,
                        "severity": severity,
                        "noticeDate": entry.notice_date,
                        "shutdownDate": entry.shutdown_date,
                        "daysUntilShutdown": days_until,
                        "recommendedReplacement": entry.recommended_replacement,
                        "migrationNote": entry.migration_note,
                        "sourceUrl": entry.source_url,
                        "milestones": list(entry.milestones),
                        "snippet": f"File descriptor detected: {norm_path}",
                    }
                )
            continue

        if not content or rule["pattern"] is None:
            continue

        if rule["require_file"] is not None and not rule["require_file"].search(content):
            continue

        for line_no, line in enumerate(lines, start=1):
            if rule["exclude_line"] is not None and rule["exclude_line"].search(line):
                continue
            for match in rule["pattern"].finditer(line):
                findings.append(
                    {
                        "file": path,
                        "line": line_no,
                        "column": match.start() + 1,
                        "platform": entry.platform,
                        "platformLabel": PLATFORM_LABELS.get(entry.platform, entry.platform),
                        "matchedText": match.group(0)[:120],
                        "canonicalId": entry.id,
                        "kind": entry.kind,
                        "category": entry.category,
                        "status": status,
                        "severity": severity,
                        "noticeDate": entry.notice_date,
                        "shutdownDate": entry.shutdown_date,
                        "daysUntilShutdown": days_until,
                        "recommendedReplacement": entry.recommended_replacement,
                        "migrationNote": entry.migration_note,
                        "sourceUrl": entry.source_url,
                        "milestones": list(entry.milestones),
                        "snippet": line.strip()[:240],
                    }
                )

    return findings


def build_migration_checklist(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for f in findings:
        key = (f["shutdownDate"], f["canonicalId"])
        if key not in grouped:
            grouped[key] = {
                "shutdownDate": f["shutdownDate"],
                "daysUntilShutdown": f["daysUntilShutdown"],
                "platform": f["platform"],
                "platformLabel": f["platformLabel"],
                "status": f["status"],
                "severity": f["severity"],
                "canonicalId": f["canonicalId"],
                "kind": f["kind"],
                "category": f["category"],
                "recommendedReplacement": f["recommendedReplacement"],
                "migrationNote": f["migrationNote"],
                "sourceUrl": f["sourceUrl"],
                "occurrences": 0,
                "files": set(),
            }
        grouped[key]["occurrences"] += 1
        grouped[key]["files"].add(f["file"])

    return [
        {**item, "files": sorted(item["files"])}
        for item in sorted(grouped.values(), key=lambda x: (x["shutdownDate"], x["platform"], x["canonicalId"]))
    ]


def audit_files(
    files: Iterable[Tuple[str, str]],
    source: str,
    reference_date: Optional[str] = None,
    days_ahead: int = 0,
    include_already_shutdown: bool = True,
    platforms: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    ref_date = parse_reference_date(reference_date)
    all_findings: List[Dict[str, Any]] = []
    files_scanned = 0
    files_with_findings: set[str] = set()

    for path, content in files:
        files_scanned += 1
        hits = scan_text(
            path=path,
            content=content,
            reference_date=ref_date,
            days_ahead=days_ahead,
            include_already_shutdown=include_already_shutdown,
            platforms=platforms,
        )
        if hits:
            files_with_findings.add(path)
            all_findings.extend(hits)

    all_findings.sort(key=lambda x: (x["shutdownDate"], x["platform"], x["file"], x["line"]))

    severity_counts = Counter(f["severity"] for f in all_findings)
    platform_counts = Counter(f["platform"] for f in all_findings)
    date_counts = Counter(f["shutdownDate"] for f in all_findings)
    rule_counts = Counter(f["canonicalId"] for f in all_findings)
    checklist = build_migration_checklist(all_findings)

    overall_urgency = "NONE"
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if severity_counts.get(level, 0) > 0:
            overall_urgency = level
            break

    return {
        "source": source,
        "referenceDate": ref_date.isoformat(),
        "catalogLastVerified": CATALOG_LAST_VERIFIED,
        "rulesLoaded": len(DEPRECATION_CATALOG),
        "platformsCovered": sorted(PLATFORM_LABELS.keys()),
        "overallUrgency": overall_urgency,
        "filesScanned": files_scanned,
        "filesWithFindings": len(files_with_findings),
        "totalFindings": len(all_findings),
        "countsBySeverity": dict(severity_counts),
        "countsByPlatform": dict(platform_counts.most_common()),
        "countsByShutdownDate": dict(sorted(date_counts.items())),
        "countsByRule": dict(rule_counts.most_common()),
        "migrationChecklist": checklist,
        "findings": all_findings,
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    lines = [
        f"# 2027 SaaS Auth & API Deprecation Audit — `{report['source']}`",
        "",
        f"- **Reference date:** {report['referenceDate']}",
        f"- **Overall urgency:** **{report['overallUrgency']}**",
        f"- **Files scanned:** {report['filesScanned']} ({report['filesWithFindings']} impacted)",
        f"- **Total findings:** {report['totalFindings']}",
        f"- **Catalog verified:** {report['catalogLastVerified']} ({report['rulesLoaded']} rules across {len(report['platformsCovered'])} platforms)",
        "",
    ]

    if not report["migrationChecklist"]:
        lines.append("No 2027 SaaS auth or API deprecation risks were detected in the scanned files.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Prioritized Migration Checklist",
            "",
            "| Cutoff Date | Days Left | Severity | Platform | Rule ID | Recommended Replacement | Hits | Files |",
            "| --- | ---: | --- | --- | --- | --- | ---: | ---: |",
        ]
    )
    for item in report["migrationChecklist"]:
        days_label = (
            f"{item['daysUntilShutdown']}d"
            if item["daysUntilShutdown"] >= 0
            else f"PASSED ({abs(item['daysUntilShutdown'])}d ago)"
        )
        lines.append(
            f"| {item['shutdownDate']} | {days_label} | {item['severity']} | {item['platformLabel']} | "
            f"`{item['canonicalId']}` | {item['recommendedReplacement']} | {item['occurrences']} | {len(item['files'])} |"
        )

    lines.extend(["", "## Migration Guidance & Sources", ""])
    for item in report["migrationChecklist"]:
        lines.append(
            f"- **`{item['canonicalId']}`** ({item['platformLabel']}, {item['shutdownDate']}): "
            f"{item['migrationNote']} [Official docs]({item['sourceUrl']})"
        )

    return "\n".join(lines) + "\n"
