"""Operator CLI for offline SCA scans, evidence and intelligence provisioning."""

import argparse
import json
import os
from pathlib import Path
import sys
from typing import TYPE_CHECKING, TextIO

from . import ScanConfig, ScanRequest, compare, load_result, scan
from .evidence import export_sbom
from .intelligence import IntelligenceError, refresh

if TYPE_CHECKING:
    from .reporting import ReportExport

_CHECKOUT = Path(__file__).resolve().parents[2]
_DEFAULT_REPORT_FORMATS = ("pdf", "docx")
_REPORT_FORMATS = (*_DEFAULT_REPORT_FORMATS, "json")


def _default_state() -> Path:
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "it2527-sca"
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "it2527-sca"


def _report_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--report-dir", type=Path, help="Private destination for the exported documents")
    parser.add_argument("--format", dest="report_formats", action="append", choices=_REPORT_FORMATS,
                        help="Document format, repeatable (default: PDF and DOCX)")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local software composition analysis")
    parser.add_argument("--state-dir", type=Path, default=_default_state())
    commands = parser.add_subparsers(dest="command", required=True)
    execute = commands.add_parser("scan", help="Assess an approved directory using a provisioned local database")
    execute.add_argument("--target", type=Path, required=True)
    execute.add_argument("--approved-root", type=Path, required=True)
    execute.add_argument("--asset", required=True)
    execute.add_argument("--scope", default="asset-repository")
    execute.add_argument("--trivy", type=Path)
    execute.add_argument("--trivy-cache", type=Path)
    execute.add_argument("--timeout", type=float, default=300)
    execute.add_argument("--report", action="store_true", help="Export reports for the stored scan")
    _report_arguments(execute)
    execute.add_argument("--json", action="store_true", help="Keep JSON output when exporting reports")
    commands.add_parser("show", help="Read a run and verify artifact digests").add_argument("scan_id")
    difference = commands.add_parser("compare", help="Compare two recorded runs of the same asset")
    difference.add_argument("baseline")
    difference.add_argument("follow_up")
    sbom = commands.add_parser("export-sbom", help="Write a validated CycloneDX SBOM to stdout")
    sbom.add_argument("scan_id")
    intelligence = commands.add_parser("refresh-intel", help="Download and validate a public intelligence dataset")
    intelligence.add_argument("source", choices=["epss", "kev"])
    report = commands.add_parser("report", help="Export reports from verified stored evidence")
    reports = report.add_subparsers(dest="report_kind", required=True)
    scan_report = reports.add_parser("scan", help="Export a report for an existing scan")
    scan_report.add_argument("scan_id")
    _report_arguments(scan_report)
    remediation = reports.add_parser("compare", help="Export a remediation comparison report")
    remediation.add_argument("baseline")
    remediation.add_argument("follow_up")
    _report_arguments(remediation)
    return parser


def _report_formats(arguments: argparse.Namespace) -> tuple[str, ...]:
    return tuple(dict.fromkeys(arguments.report_formats)) if arguments.report_formats else _DEFAULT_REPORT_FORMATS


def _report_summary(export: "ReportExport", stream: TextIO | None = None) -> None:
    print(f"Exported report for {', '.join(export.scan_ids)}", file=stream)
    for report_format, path in export.paths.items():
        print(f"{report_format.upper()} {path}", file=stream)


def _write_json(result: dict) -> None:
    print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))


def _scan_with_report(arguments: argparse.Namespace, state: Path, cache: Path, result: dict) -> int:
    if arguments.json:
        _write_json(result)
    else:
        print(f"Scan {result['scan_id']} {result['status']} with {len(result['findings'])} findings "
              f"and {result['coverage']['status']} coverage.")
    if result["status"] != "succeeded":
        if not arguments.json and result.get("error"):
            print(result["error"]["message"], file=sys.stderr)
        return 1

    from .reporting import ReportError, generate_scan_report

    try:
        export = generate_scan_report(
            state, result["scan_id"], output_dir=arguments.report_dir, formats=_report_formats(arguments),
            protected_roots=(arguments.approved_root, cache),
        )
    except ReportError as exc:
        print(f"Report export failed. {exc}", file=sys.stderr)
        return 3
    _report_summary(export, stream=sys.stderr if arguments.json else None)
    return 0


def _existing_report(arguments: argparse.Namespace, state: Path) -> int:
    from .reporting import ReportError, generate_remediation_report, generate_scan_report

    formats = _report_formats(arguments)
    try:
        if arguments.report_kind == "scan":
            export = generate_scan_report(state, arguments.scan_id, output_dir=arguments.report_dir, formats=formats)
        else:
            export = generate_remediation_report(
                state, arguments.baseline, arguments.follow_up, output_dir=arguments.report_dir, formats=formats,
            )
    except ReportError as exc:
        print(f"Report export failed. {exc}", file=sys.stderr)
        return 3
    _report_summary(export)
    return 0


def main() -> int:
    parser = _parser()
    arguments = parser.parse_args()
    if arguments.command == "scan" and not arguments.report and (arguments.report_dir or arguments.report_formats):
        parser.error("--report-dir and --format require --report when scanning")
    try:
        state = arguments.state_dir.resolve()
        if state.is_relative_to(_CHECKOUT):
            raise ValueError("Use a private state directory outside the checkout.")
        command = arguments.command
        if command == "export-sbom":
            export_sbom(state, arguments.scan_id, sys.stdout.buffer)
            return 0
        if command == "scan":
            cache = arguments.trivy_cache or state / "trivy"
            result = scan(
                ScanRequest(arguments.asset, arguments.target, arguments.scope),
                ScanConfig(
                    arguments.approved_root, state, cache,
                    executable=arguments.trivy, timeout_seconds=arguments.timeout,
                ),
            )
            if arguments.report:
                return _scan_with_report(arguments, state, cache, result)
        elif command == "show":
            result = load_result(state, arguments.scan_id)
        elif command == "compare":
            baseline = load_result(state, arguments.baseline)
            follow_up = load_result(state, arguments.follow_up)
            result = compare(baseline, follow_up)
        elif command == "report":
            return _existing_report(arguments, state)
        else:
            result = refresh(state / "intelligence", arguments.source)
    except (ValueError, IntelligenceError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError:
        print("The local scanner workspace could not be accessed.", file=sys.stderr)
        return 2
    _write_json(result)
    return 1 if command == "scan" and result["status"] != "succeeded" else 0


if __name__ == "__main__":
    raise SystemExit(main())
