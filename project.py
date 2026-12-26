"""Portable CLI entrypoint. All scanning is explicit and locally initiated."""
import argparse
import json
from pathlib import Path

from app.db import create_scan, fetch, finish_scan, ingest, initialize
from app.normalize import normalize_bandit, normalize_trivy
from app.risk import add_priority
from app.sast_rules import run_custom_sast_rules
from app.scans import DEFAULT_BANDIT_TIMEOUT, resolve_authorized_repo, run_bandit, run_trivy

from app.aidb.database import insert

BASE = Path(__file__).resolve().parent


def load(path):
    return json.loads(Path(path).read_text(encoding='utf8'))


def _resolve_scan_inputs(args):
    if getattr(args, 'repo', None):
        repo, resolved_target = resolve_authorized_repo(args.repo, allowed_root=BASE)
        return resolved_target, repo['asset_id'], repo['repo_id']
    if not args.target or not args.asset:
        raise SystemExit('Provide either --repo <REPO_ID> or both --target <DIR> and --asset <ASSET_ID>.')
    return args.target, args.asset, None


def main():
    parser = argparse.ArgumentParser(description='IT2527 baseline: CLI SAST, SCA, SQLite, risk')
    sub = parser.add_subparsers(dest='action', required=True)
    for action in ('init', 'ingest-samples'):
        sub.add_parser(action)
    summary_cmd = sub.add_parser('summary')
    summary_cmd.add_argument('--scan-id', type=int, default=None, help='Filter summary to a specific scan_id')

    sca_cmd = sub.add_parser('scan-sca')
    sca_cmd.add_argument('--repo', help='Allowlisted repository ID from SQLite (e.g., REPO-ECOM-DEMO)')
    sca_cmd.add_argument('--target', help='Authorized local source repository path')
    sca_cmd.add_argument('--asset', choices=['AST-ECOM', 'AST-POS', 'AST-TRAIN'])

    sast_cmd = sub.add_parser('scan-sast')
    sast_cmd.add_argument('--repo', help='Allowlisted repository ID from SQLite (e.g., REPO-POS-DEMO)')
    sast_cmd.add_argument('--target', help='Authorized local source repository path')
    sast_cmd.add_argument('--asset', choices=['AST-ECOM', 'AST-POS', 'AST-TRAIN'])
    sast_cmd.add_argument('--min-severity', choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])
    sast_cmd.add_argument('--min-confidence', choices=['LOW', 'MEDIUM', 'HIGH'])
    sast_cmd.add_argument('--timeout', type=int, default=DEFAULT_BANDIT_TIMEOUT)
    sast_cmd.add_argument('--no-custom-rules', action='store_true', help='Skip custom AST CWE-798 checks')

    args = parser.parse_args()
    initialize()

    if args.action == 'init':
        print('Database schema, business assets, and allowlisted demo repositories initialized.')
        return

    if args.action == 'ingest-samples':
        records = normalize_trivy(load(BASE / 'fixtures' / 'trivy_sample.json'), 'AST-ECOM')
        records += normalize_bandit(load(BASE / 'fixtures' / 'bandit_sample.json'), 'AST-POS')
        print(f'Imported {ingest(records)} clearly synthetic sample finding(s).')
        return

    if args.action in ('scan-sca', 'scan-sast'):
        target, asset_id, repo_id = _resolve_scan_inputs(args)
        scanner_name = 'SCA-Trivy' if args.action == 'scan-sca' else 'SAST-Bandit'
        scan_id = create_scan(asset_id=asset_id, scanner=scanner_name, repo_id=repo_id)
        output = BASE / 'reports' / ('trivy_live.json' if args.action == 'scan-sca' else 'bandit_live.json')
        try:
            if args.action == 'scan-sca':
                filename = run_trivy(target, output)
                report = load(filename)
                records = normalize_trivy(report, asset_id, scan_id=scan_id)
            else:
                allowed_root = BASE if repo_id else None
                filename = run_bandit(target, output, timeout=args.timeout, allowed_root=allowed_root)
                report = load(filename)
                records = normalize_bandit(
                    report,
                    asset_id,
                    min_severity=args.min_severity,
                    min_confidence=args.min_confidence,
                    scan_id=scan_id,
                )
                if not args.no_custom_rules:
                    records += run_custom_sast_rules(
                        target,
                        asset_id,
                        scan_id=scan_id,
                        allowed_root=allowed_root,
                    )
            inserted = ingest(records)
            insert(records)
            finish_scan(scan_id, 'completed', finding_count=inserted)
            print(
                f'Scan #{scan_id} saved to {filename}. '
                f'Normalized {len(records)} findings, stored {inserted}.'
            )
        except Exception as exc:
            finish_scan(scan_id, 'failed', finding_count=0, error_message=str(exc))
            raise
        return

    for f in sorted((add_priority(x) for x in fetch(scan_id=args.scan_id)), key=lambda r: r['priority_score'], reverse=True):
        print(
            f"{f['asset_id']:10} {f['scanner']:12} {f['finding_id']:19} "
            f"{f['priority_label']:8} {f['priority_score']:>4} "
            f"CVSS={f['cvss_score']!s:5} owner={f['stakeholder']}"
        )


if __name__ == '__main__':
    main()
