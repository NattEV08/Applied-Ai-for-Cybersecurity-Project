"""Operator CLI for offline SCA scans, evidence and intelligence provisioning."""

import argparse
import json
import os
from pathlib import Path
import sys

from . import ScanConfig, ScanRequest, compare, load_result, scan
from .evidence import export_sbom
from .intelligence import IntelligenceError, refresh

_CHECKOUT = Path(__file__).resolve().parents[2]


def _default_state() -> Path:
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "it2527-sca"
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "it2527-sca"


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
    commands.add_parser("show", help="Read a run and verify artifact digests").add_argument("scan_id")
    difference = commands.add_parser("compare", help="Compare two recorded runs of the same asset")
    difference.add_argument("baseline")
    difference.add_argument("follow_up")
    sbom = commands.add_parser("export-sbom", help="Write a validated CycloneDX SBOM to stdout")
    sbom.add_argument("scan_id")
    intelligence = commands.add_parser("refresh-intel", help="Download and validate a public intelligence dataset")
    intelligence.add_argument("source", choices=["epss", "kev"])
    return parser


def main() -> int:
    parser = _parser()
    arguments = parser.parse_args()
    try:
        state = arguments.state_dir.resolve()
        if state.is_relative_to(_CHECKOUT):
            raise ValueError("Use a private state directory outside the checkout.")
        command = arguments.command
        if command == "export-sbom":
            export_sbom(state, arguments.scan_id, sys.stdout.buffer)
            return 0
        if command == "scan":
            result = scan(
                ScanRequest(arguments.asset, arguments.target, arguments.scope),
                ScanConfig(
                    arguments.approved_root, state, arguments.trivy_cache or state / "trivy",
                    executable=arguments.trivy, timeout_seconds=arguments.timeout,
                ),
            )
        elif command == "show":
            result = load_result(state, arguments.scan_id)
        elif command == "compare":
            baseline = load_result(state, arguments.baseline)
            follow_up = load_result(state, arguments.follow_up)
            result = compare(baseline, follow_up)
        else:
            result = refresh(state / "intelligence", arguments.source)
    except (ValueError, IntelligenceError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError:
        print("The local scanner workspace could not be accessed.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    return 1 if command == "scan" and result["status"] != "succeeded" else 0


if __name__ == "__main__":
    raise SystemExit(main())
