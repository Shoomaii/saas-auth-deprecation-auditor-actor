"""Apify Actor + standalone CLI entrypoint for 2027 SaaS Auth & API Deprecation Auditor."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .github_fetcher import fetch_github_repo_files
from .scanner import audit_files, render_markdown_report


async def run_audit(actor_input: Dict[str, Any], log_fn=None) -> Tuple[Dict[str, Any], str, List[Dict[str, Any]]]:
    def _log(msg: str) -> None:
        if log_fn:
            log_fn(msg)

    repo_url = (actor_input.get("repoUrl") or "").strip()
    branch = (actor_input.get("branch") or "").strip() or None
    github_token = (actor_input.get("githubToken") or "").strip() or None
    max_files = int(actor_input.get("maxFiles") or 150)
    snippets = actor_input.get("snippets") or []
    platforms = actor_input.get("platforms") or None
    days_ahead = int(actor_input.get("daysAhead") or 0)
    include_already_shutdown = bool(actor_input.get("includeAlreadyShutdown", True))
    reference_date = (actor_input.get("referenceDate") or "").strip() or None

    if not repo_url and not snippets:
        raise ValueError("Provide at least one of 'repoUrl' or 'snippets' in input.")

    all_files: List[Tuple[str, str]] = []
    source_labels: List[str] = []

    if repo_url:
        _log(f"Fetching scannable files from {repo_url} (maxFiles={max_files})...")
        label, _resolved_branch, repo_files = await fetch_github_repo_files(
            repo_url=repo_url,
            branch=branch,
            github_token=github_token,
            max_files=max_files,
        )
        _log(f"Fetched {len(repo_files)} files from {label}.")
        all_files.extend(repo_files)
        source_labels.append(label)

    if snippets:
        for idx, item in enumerate(snippets, start=1):
            if isinstance(item, dict):
                path = str(item.get("path") or f"snippet_{idx}.txt")
                content = str(item.get("content") or "")
                all_files.append((path, content))
        source_labels.append(f"inline-snippets({len(snippets)})")

    source = " + ".join(source_labels)
    report = audit_files(
        files=all_files,
        source=source,
        reference_date=reference_date,
        days_ahead=days_ahead,
        include_already_shutdown=include_already_shutdown,
        platforms=platforms,
    )
    markdown = render_markdown_report(report)
    dataset_rows = report["findings"] or [
        {
            "source": report["source"],
            "referenceDate": report["referenceDate"],
            "overallUrgency": "NONE",
            "filesScanned": report["filesScanned"],
            "totalFindings": 0,
            "message": "No 2027 SaaS auth or API deprecations found.",
        }
    ]
    return report, markdown, dataset_rows


async def actor_main() -> None:
    from apify import Actor

    async with Actor:
        actor_input = await Actor.get_input() or {}
        report, markdown, dataset_rows = await run_audit(actor_input, log_fn=Actor.log.info)

        await Actor.set_value("OUTPUT", report)
        await Actor.set_value("REPORT.md", markdown, content_type="text/markdown; charset=utf-8")
        await Actor.push_data(dataset_rows)

        Actor.log.info(
            f"Audit complete: urgency={report['overallUrgency']}, "
            f"filesScanned={report['filesScanned']}, "
            f"findings={report['totalFindings']}."
        )


def _parse_cli_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="2027 SaaS Auth & API Deprecation Auditor (CLI / Apify Actor)",
    )
    parser.add_argument("--cli", action="store_true", help="Run in standalone CLI mode without Apify SDK.")
    parser.add_argument("--input", dest="input_file", help="Path to JSON input file.")
    parser.add_argument("--repo", dest="repo_url", help="Public GitHub repository URL to scan.")
    parser.add_argument("--branch", help="Optional Git branch/tag/commit.")
    parser.add_argument("--max-files", type=int, default=150, help="Max files to fetch from GitHub.")
    parser.add_argument("--platforms", help="Comma-separated platform filter.")
    parser.add_argument("--days-ahead", type=int, default=0, help="Only include cutoffs within N days (0=all).")
    parser.add_argument("--reference-date", help="ISO reference date YYYY-MM-DD.")
    parser.add_argument("--output-dir", help="Write OUTPUT.json, REPORT.md, and dataset.json to this directory.")
    return parser.parse_args(argv)


async def cli_main(args: argparse.Namespace) -> int:
    actor_input: Dict[str, Any] = {}
    if args.input_file:
        actor_input = json.loads(Path(args.input_file).read_text(encoding="utf-8"))
    if args.repo_url:
        actor_input["repoUrl"] = args.repo_url
    if args.branch:
        actor_input["branch"] = args.branch
    if args.max_files:
        actor_input["maxFiles"] = args.max_files
    if args.platforms:
        actor_input["platforms"] = [p.strip() for p in args.platforms.split(",") if p.strip()]
    if args.days_ahead:
        actor_input["daysAhead"] = args.days_ahead
    if args.reference_date:
        actor_input["referenceDate"] = args.reference_date

    report, markdown, dataset_rows = await run_audit(actor_input)

    if args.output_dir:
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "OUTPUT.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (out_dir / "REPORT.md").write_text(markdown, encoding="utf-8")
        (out_dir / "dataset.json").write_text(json.dumps(dataset_rows, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    import sys

    raw_args = list(sys.argv[1:] if argv is None else argv)
    if any(flag in raw_args for flag in ("--cli", "--input", "--repo", "--output-dir", "-h", "--help")):
        args = _parse_cli_args(raw_args)
        return asyncio.run(cli_main(args))

    asyncio.run(actor_main())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
