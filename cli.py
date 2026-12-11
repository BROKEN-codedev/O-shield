"""Analyze built-in fixtures or locally supplied observations."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import NoReturn

from scanner.batch import InvalidManifest, compare_batch
from scanner.batch_text import format_batch
from scanner.engine import ComparisonReport, ScanReport, compare_scans, list_scenarios, run_scan
from scanner.observations import InvalidObservation, ReversedCaptureOrder, compare_observation_files, scan_file
from scanner.scoring import Score
from scanner.validators import UnknownScenario


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid command or arguments. Use --help for usage.\n")


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="o-shield",
        description="Audit response metadata offline. Scan commands use fixtures or a local file.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="List built-in fixture scenarios")

    scan = commands.add_parser("scan", help="Analyze a built-in fixture")
    scan.add_argument("scenario_id", help="A fixture ID from the list command")

    local_scan = commands.add_parser("scan-file", help="Analyze a local JSON observation")
    local_scan.add_argument("path", type=Path, help="Path to an observation JSON file")

    compare = commands.add_parser("compare", help="Compare findings from two fixtures")
    compare.add_argument("before_id", help="Baseline fixture ID")
    compare.add_argument("after_id", help="Comparison fixture ID")

    local_compare = commands.add_parser("compare-files", help="Compare two local JSON observations")
    local_compare.add_argument("before", type=Path, help="Path to the baseline observation")
    local_compare.add_argument("after", type=Path, help="Path to the follow-up observation")

    batch = commands.add_parser("compare-batch", help="Compare endpoint pairs from a local JSON manifest")
    batch.add_argument("manifest", type=Path, help="Path to the batch manifest")
    batch.add_argument("--fail-on-regression", action="store_true", help="Exit 3 for a complete batch with regressions")

    for command in (scan, local_scan, compare, local_compare, batch):
        command.add_argument("--json", action="store_true", help="Print a structured JSON report")

    serve = commands.add_parser("serve", help="Serve the fixture dashboard on 127.0.0.1")
    serve.add_argument("--port", type=int, default=8000, help="Loopback port (default 8000)")
    return parser


def _format_score(score: Score) -> str:
    value = f"{score.value}/100" if score.value is not None else "unavailable"
    return f"{value} ({score.assessed}/{score.total} checks assessed)"


def _print_scan(report: ScanReport) -> None:
    print(f"{report.scenario.title} [{report.observation_mode}]")
    print(f"Score: {_format_score(report.score)}")
    for finding in report.findings:
        print(f"- {finding.title}: {finding.status} ({finding.severity})")
        print(f"  {finding.evidence}")
        if finding.remediation:
            print(f"  Remediation: {finding.remediation}")


def _print_comparison(report: ComparisonReport) -> None:
    print("Fixture comparison" if report.before.observation_mode == "fixture" else "Local capture comparison")
    for label, side in (("Before", report.before), ("After", report.after)):
        print(f"{label}: {side.scenario.title} at {side.observed_at}, score {_format_score(side.score)}")
    if not report.changes:
        print("No finding status changed.")
    for change in report.changes:
        before = change.before_status or "not in report"
        after = change.after_status or "not in report"
        print(f"- {change.title}: {before} -> {after} ({change.kind.replace('_', ' ')})")


def _run_batch(path: Path, *, json_output: bool, fail_on_regression: bool) -> int:
    try:
        report = compare_batch(path)
    except InvalidManifest:
        print("Invalid or unreadable batch manifest.", file=sys.stderr)
        return 2

    print(json.dumps(asdict(report), indent=2) if json_output else format_batch(report))
    if report.run_status == "incomplete":
        print("Batch incomplete. See the report for endpoints that were not compared.", file=sys.stderr)
        return 1
    if fail_on_regression and report.totals.regressed:
        return 3
    return 0


def _serve(port: int) -> None:
    import uvicorn

    uvicorn.run(
        "api.main:app",
        host="127.0.0.1",
        port=port,
        workers=1,
        limit_concurrency=32,
        proxy_headers=False,
        access_log=False,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        if not 1 <= args.port <= 65535:
            parser.error("invalid port")
        _serve(args.port)
        return 0

    if args.command == "list":
        for scenario in list_scenarios():
            print(f"{scenario.id}\t{scenario.title}\t{scenario.description}")
        return 0

    if args.command == "compare-batch":
        return _run_batch(args.manifest, json_output=args.json, fail_on_regression=args.fail_on_regression)

    report: ScanReport | ComparisonReport
    try:
        if args.command == "compare":
            report = compare_scans(args.before_id, args.after_id)
        elif args.command == "compare-files":
            report = compare_observation_files(args.before, args.after)
        elif args.command == "scan-file":
            report = scan_file(args.path)
        else:
            report = run_scan(args.scenario_id)
    except UnknownScenario:
        print("Unknown fixture scenario. Run 'o-shield list' to see available IDs.", file=sys.stderr)
        return 2
    except ReversedCaptureOrder as error:
        print(error, file=sys.stderr)
        return 2
    except InvalidObservation:
        print("Invalid observation file.", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(asdict(report), indent=2))
    elif isinstance(report, ComparisonReport):
        _print_comparison(report)
    else:
        _print_scan(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
