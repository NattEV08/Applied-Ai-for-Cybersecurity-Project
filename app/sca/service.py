"""Local SCA orchestration, independent of Flask, SQLite and Ollama."""

from datetime import datetime, timezone
import math
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from uuid import uuid4

from app.scan_contracts import SCHEMA_VERSION, Assessment, ScanConfig, ScanRequest, ScanResult

from .coverage import build_coverage
from .evidence import publish
from .intelligence import load_intelligence
from .normalize import parse_report
from .sbom import validate_sbom
from .trivy import TrivyError, run_scan
from .workspace import TargetError, approved_target, snapshot

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_CHECKOUT = Path(__file__).resolve().parents[2]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _private_state(config: ScanConfig) -> Path:
    state = config.state_dir.resolve()
    if state.is_relative_to(_CHECKOUT) or state.is_relative_to(config.approved_root.resolve()):
        raise ValueError("Choose a private state directory outside both the checkout and the approved root.")
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    return state


def scan(request: ScanRequest, config: ScanConfig) -> ScanResult:
    """Assess one approved repository snapshot and publish a schema v1 scan record."""
    if not isinstance(request.asset_id, str) or not _ID.fullmatch(request.asset_id):
        raise ValueError("Use an explicit asset ID of 1 to 128 identifier characters.")
    if not isinstance(request.scope, str) or not _ID.fullmatch(request.scope):
        raise ValueError("Use a stable scope of 1 to 128 identifier characters.")
    if not math.isfinite(config.timeout_seconds) or config.timeout_seconds <= 0:
        raise ValueError("The scanner timeout must be a positive finite number.")
    limits = (config.max_entries, config.max_target_bytes, config.max_report_bytes)
    if any(type(value) is not int or value <= 0 for value in limits):
        raise ValueError("Scan resource limits must be positive integers.")
    state = _private_state(config)
    record: ScanResult = {
        "schema_version": SCHEMA_VERSION,
        "scan_id": str(uuid4()),
        "asset_id": request.asset_id,
        "scope": request.scope,
        "started_at": _utc_now(),
        "finished_at": "",
        "status": "failed",
        "assessment": "not_assessed",
        "error": None,
        "scanner": {"name": "SCA-Trivy", "version": None, "databases": {}, "options": {}},
        "coverage": {"status": "unknown", "files": [], "component_count": None, "limitations": []},
        "sbom": {"status": "unavailable"},
        "intelligence": {},
        "findings": [],
        "artifacts": {},
    }
    with TemporaryDirectory(prefix="work-", dir=state) as temporary:
        scratch = Path(temporary)
        artifacts: dict[str, Path] = {}
        try:
            target, root = approved_target(request.target, config.approved_root)
            candidates = snapshot(
                target, scratch / "target", max_entries=config.max_entries,
                max_bytes=config.max_target_bytes,
            )
        except (TargetError, OSError) as exc:
            message = str(exc) if isinstance(exc, TargetError) else "The target snapshot could not be read."
            record.update(status="rejected", error={"code": "invalid_target", "message": message})
        else:
            _assess(record, candidates, scratch, state, root, config, artifacts)
        record["finished_at"] = _utc_now()
        publish(state, record, artifacts, config.max_report_bytes)
    return record


def _assess(record: ScanResult, candidates: list[dict], scratch: Path, state: Path,
            approved_root: Path, config: ScanConfig, artifacts: dict[str, Path]) -> None:
    execution = scratch / "execution"
    execution.mkdir(mode=0o700)
    record["coverage"]["files"] = [
        {**candidate, "status": "unsupported" if candidate["support"] == "unsupported" else "not_confirmed",
         "component_count": None, "components": []}
        for candidate in candidates
    ]
    cache = config.trivy_cache_dir.resolve()
    if cache.is_relative_to(approved_root):
        record.update(status="rejected", error={
            "code": "invalid_cache", "message": "Use an operator-managed Trivy cache outside the approved root.",
        })
        return
    try:
        scanned = run_scan(
            scratch / "target", execution, cache,
            executable=config.executable, timeout_seconds=config.timeout_seconds,
            max_output_bytes=config.max_report_bytes, forbidden_roots=(approved_root,),
        )
    except TrivyError as exc:
        status = exc.code if exc.code in {"timed_out", "unavailable"} else "failed"
        record.update(status=status, error={"code": exc.code, "message": str(exc)})
        record["coverage"]["limitations"].append("Trivy did not complete the vulnerability assessment.")
        return

    record["scanner"].update(version=scanned.scanner_version, databases=scanned.databases, options=scanned.options)
    artifacts["trivy.json"] = scanned.report
    try:
        document, findings = parse_report(
            scanned.report, scan_id=record["scan_id"], asset_id=record["asset_id"],
            scanner_version=scanned.scanner_version, scanned_at=_utc_now(),
            max_bytes=config.max_report_bytes,
        )
    except ValueError:
        record["error"] = {"code": "invalid_output", "message": "Trivy vulnerability output failed validation."}
        record["coverage"]["limitations"].append("Invalid scanner output cannot establish coverage.")
        return

    sbom = None
    if scanned.sbom is not None:
        artifacts["sbom.cdx.json"] = scanned.sbom
        try:
            sbom = validate_sbom(scanned.sbom, max_bytes=config.max_report_bytes)
        except ValueError as exc:
            record["sbom"] = {"status": "invalid", "message": str(exc)}
        else:
            record["sbom"] = {
                "status": "validated", "spec_version": sbom["specVersion"],
                "component_count": len(sbom.get("components", [])),
            }
    elif scanned.sbom_error is not None:
        record["sbom"] = {"status": "failed", "code": scanned.sbom_error}

    intelligence = load_intelligence(state / "intelligence")
    for finding in findings:
        finding["intelligence"] = intelligence.lookup(finding["cve_id"])
    record["intelligence"] = intelligence.metadata
    coverage = build_coverage(candidates, document, sbom)
    if sbom is None:
        coverage["limitations"].append("A validated CycloneDX inventory is unavailable.")
    database = scanned.databases.get("vulnerability")
    coverage["vulnerability_db_freshness"] = _freshness(database)
    record.update(
        status="succeeded", assessment=_assessment(coverage["status"], bool(findings)),
        findings=findings, coverage=coverage,
    )


def _assessment(coverage_status: str, has_findings: bool) -> Assessment:
    if has_findings:
        return "findings_detected"
    if coverage_status == "adequate":
        return "no_findings_detected"
    if coverage_status == "unsupported":
        return "unsupported"
    return "inconclusive"


def _freshness(database: dict | None) -> str:
    if not database or not isinstance(database.get("next_update"), str):
        return "unknown"
    try:
        expiry = datetime.fromisoformat(database["next_update"].replace("Z", "+00:00"))
    except ValueError:
        return "unknown"
    if expiry.tzinfo is None:
        return "unknown"
    return "stale" if expiry <= datetime.now(timezone.utc) else "fresh"
