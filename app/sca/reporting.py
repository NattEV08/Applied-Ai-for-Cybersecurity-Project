"""Generate analyst reports from integrity-checked SCA records."""
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .evidence import EvidenceError, load_result
from .verify import compare
from .workspace import is_link

_FORMATS = {"pdf", "docx", "json"}
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_CHECKOUT = Path(__file__).resolve().parents[2]
Sections = list[tuple[str, list[str]]]


class ReportError(ValueError):
    """A report could not be generated safely."""


@dataclass(frozen=True)
class ReportExport:
    paths: dict[str, Path]
    scan_ids: tuple[str, ...]
    verified: bool


def generate_scan_report(
    state_dir: Path, scan_id: str, *, output_dir: Path | None = None,
    formats: tuple[str, ...] = ("pdf", "docx"), protected_roots: tuple[Path, ...] = (),
) -> ReportExport:
    """Verify and export one stored scan without running Trivy."""
    record = _load_verified(state_dir, scan_id)
    sections = _scan_sections(record, "Scan")
    sections.append(("Remediation verification", ["Not applicable to a single scan."]))
    for finding in record["findings"]:
        sections.append((_finding_title(finding), _finding_details(finding)))
    return _publish(
        state_dir, output_dir, formats, protected_roots, (scan_id,),
        "Vulnerability Assessment Report", sections, record,
    )


def generate_remediation_report(
    state_dir: Path, baseline_id: str, follow_up_id: str, *, output_dir: Path | None = None,
    formats: tuple[str, ...] = ("pdf", "docx"), protected_roots: tuple[Path, ...] = (),
) -> ReportExport:
    """Verify two stored scans and export the existing comparison result."""
    before = _load_verified(state_dir, baseline_id)
    after = _load_verified(state_dir, follow_up_id)
    try:
        result = compare(before, after)
    except ValueError as exc:
        raise ReportError(str(exc)) from exc
    compatibility = result["compatibility"]
    sections: Sections = [("Executive summary", [
        f"Asset: {result['asset_id']}. Baseline findings: {len(before['findings'])}. "
        f"Follow-up findings: {len(after['findings'])}.",
        _counts(result["counts"]),
        f"Comparison compatibility: {compatibility['status']}.",
        *[f"Compatibility reason: {reason}" for reason in compatibility["reasons"]],
        "No longer detected means the finding was absent within comparable scan coverage.",
    ])]
    sections.extend(_scan_sections(before, "Baseline"))
    sections.extend(_scan_sections(after, "Follow-up"))
    sections.append(("Remediation verification", [
        _counts(result["counts"]),
        "Each entry includes the comparison outcome and the evidence from each available scan.",
    ]))
    for row in result["results"]:
        finding = row["after"] or row["before"]
        detail = [f"Outcome: {row['status']}. Reason: {row['reason']}."]
        for label, key in (("Baseline", "before"), ("Follow-up", "after")):
            entry = row[key]
            if entry is None:
                detail.append(f"{label}: No matching finding in the comparison output.")
            else:
                detail.append(f"{label} finding")
                detail.extend(_finding_details(entry))
        sections.append((_finding_title(finding), detail))
    return _publish(
        state_dir, output_dir, formats, protected_roots, (baseline_id, follow_up_id),
        "Remediation Verification Report", sections, result,
    )


def _load_verified(state_dir: Path, scan_id: str) -> dict:
    try:
        return load_result(state_dir, scan_id)
    except EvidenceError as exc:
        raise ReportError(f"Evidence verification failed. {exc}") from exc


def _value(value: object) -> str:
    return "Unavailable" if value is None or value == "" else str(value)


def _counts(counts: dict) -> str:
    return " | ".join(f"{key.replace('_', ' ').capitalize()}: {value}" for key, value in counts.items())


def _scan_sections(record: dict, label: str) -> Sections:
    findings = record["findings"]
    coverage = record["coverage"]
    scanner = record["scanner"]
    sbom = record["sbom"]
    severity_counts = Counter(finding.get("severity") for finding in findings)
    known = {severity: severity_counts[severity] for severity in _SEVERITIES}
    known["UNKNOWN"] += len(findings) - sum(known.values())
    summary = [
        f"Findings: {len(findings)}. Execution: {record['status']}. "
        f"Assessment: {record.get('assessment', 'unavailable')}. Coverage: {coverage['status']}.",
    ]
    if not findings and record.get("assessment") == "no_findings_detected":
        summary.append("No findings were detected within the assessed coverage.")
    elif not findings:
        summary.append("The available evidence does not establish that the target is free of vulnerabilities.")
    if error := record.get("error"):
        summary.append(f"Scan issue: {_value(error.get('code'))}. {_value(error.get('message'))}")
    databases = [
        f"{name.capitalize()} database: version {_value(db.get('version'))}; updated "
        f"{_value(db.get('updated_at'))}; SHA-256 {_value(db.get('sha256'))}."
        if db else f"{name.capitalize()} database: Unavailable."
        for name, db in scanner.get("databases", {}).items()
    ]
    return [
        ("Executive summary" if label == "Scan" else f"{label} summary", summary),
        (f"{label} metadata", [
            f"Asset: {_value(record.get('asset_id'))} | Scope: {_value(record.get('scope'))}",
            f"Scan ID: {record['scan_id']}",
            f"Started: {_value(record.get('started_at'))} | Finished: {_value(record.get('finished_at'))}",
            f"Scanner: {_value(scanner.get('name'))} | Version: {_value(scanner.get('version'))}",
            *databases,
        ]),
        (f"{label} severity breakdown", [_counts(known)]),
        (f"{label} coverage and limitations", [
            f"Coverage: {coverage['status']} | Dependency components: {_value(coverage.get('component_count'))}",
            f"Detected ecosystems: {', '.join(coverage.get('detected_ecosystems', [])) or 'Unavailable'}",
            f"Scanned ecosystems: {', '.join(coverage.get('scanned_ecosystems', [])) or 'Unavailable'}",
            f"Vulnerability database freshness: {_value(coverage.get('vulnerability_db_freshness'))}",
            *[f"{row['path']}: {row['status']}" + (f" ({row['reason']})" if row.get("reason") else "")
              for row in coverage.get("files", [])],
            *coverage.get("limitations", []),
        ]),
        (f"{label} SBOM and threat intelligence", [
            f"SBOM status: {_value(sbom.get('status'))} | CycloneDX version: {_value(sbom.get('spec_version'))} "
            f"| SBOM component entries: {_value(sbom.get('component_count'))}",
            *[f"{source.upper()}: {info.get('status', 'unavailable')}; dataset date "
              f"{_value(info.get('dataset_date'))}; retrieved {_value(info.get('retrieved_at'))}."
              for source, info in record.get("intelligence", {}).items()],
        ]),
        (f"{label} evidence integrity", [
            "Verified: the saved scan result and its recorded artifacts passed digest checks.",
            *[f"{name}: {entry['bytes']} bytes | SHA-256 {entry['sha256']}"
              for name, entry in record["artifacts"].items()],
            *([] if record["artifacts"] else ["This scan has no recorded scanner artifacts."]),
        ]),
    ]


def _finding_title(finding: dict) -> str:
    return f"{_value(finding.get('finding_id'))}: {_value(finding.get('package'))}"


def _finding_details(finding: dict) -> list[str]:
    intel = finding.get("intelligence") or {}
    cwes = finding.get("cwe_ids") or ([finding["cwe_id"]] if finding.get("cwe_id") else [])
    kev = {True: "Listed in recorded catalog", False: "Absent from recorded catalog"}.get(
        intel.get("kev_listed"), "Unavailable"
    )
    details = [
        f"Severity: {_value(finding.get('severity'))} | CVE: {_value(finding.get('cve_id'))} "
        f"| CWE: {', '.join(cwes) or 'Unavailable'}",
        f"CVSS: {_value(finding.get('cvss_score'))} | Source: {_value(finding.get('cvss_source'))} "
        f"| Version: {_value(finding.get('cvss_version'))}",
        f"Package: {_value(finding.get('package'))} | Installed: {_value(finding.get('installed_version'))} "
        f"| Reported fixed version(s): {_value(finding.get('fixed_version'))}",
        f"Dependency file: {_value(finding.get('file_path'))}",
        f"EPSS probability: {_value(intel.get('epss_probability'))} | Percentile: "
        f"{_value(intel.get('epss_percentile'))} | CISA KEV: {kev}",
    ]
    if kev_info := intel.get("kev_metadata"):
        details.append(
            f"KEV date added: {_value(kev_info.get('dateAdded'))} | "
            f"Required action: {_value(kev_info.get('requiredAction'))} | Due date: {_value(kev_info.get('dueDate'))}"
        )
    for rating in finding.get("cvss_ratings") or []:
        details.append(
            f"Recorded CVSS rating: {_value(rating.get('source'))} | {_value(rating.get('version'))} "
            f"| {_value(rating.get('score'))} | {_value(rating.get('vector'))}"
        )
    if description := finding.get("description"):
        details.append(description)
    refs = dict.fromkeys([finding.get("reference_url"), *(finding.get("references") or [])])
    details.extend(f"Advisory reference: {reference}" for reference in refs if reference)
    return details


def _export_root(state_dir: Path, output_dir: Path | None, protected_roots: tuple[Path, ...]) -> Path:
    state = state_dir.resolve()
    destination = (output_dir if output_dir is not None else state / "reports").absolute()
    if ".." in destination.parts:
        raise ReportError("Report paths must not contain parent traversal.")
    for part in reversed((destination, *destination.parents)):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if is_link(info) or not part.is_dir():
            raise ReportError("Report paths must use real directories without links or reparse points.")
    destination = destination.resolve()
    if destination.is_relative_to(state) and not destination.is_relative_to(state / "reports"):
        raise ReportError("Choose an export directory outside scan state or under its reports folder.")
    if any(destination.is_relative_to(path.resolve()) for path in (_CHECKOUT, *protected_roots)):
        raise ReportError("Choose an export directory outside the checkout, approved targets and scanner cache.")
    return destination


def _publish(
    state_dir: Path, output_dir: Path | None, formats: tuple[str, ...],
    protected_roots: tuple[Path, ...], scan_ids: tuple[str, ...],
    title: str, sections: Sections, record: dict,
) -> ReportExport:
    if not formats or any(fmt not in _FORMATS for fmt in formats):
        raise ReportError("Select at least one report format: pdf, docx or json.")
    try:
        root = _export_root(state_dir, output_dir, protected_roots)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        name = "assessment" if len(scan_ids) == 1 else "remediation"
        # Keep Windows paths short even when using a nested private export directory.
        destination = root / f"{name}-{scan_ids[-1][:8]}-{uuid4().hex}"
        names = {fmt: f"{name}.{fmt}" for fmt in formats}
        with TemporaryDirectory(prefix=".report-", dir=root) as temporary:
            bundle = Path(temporary) / "bundle"
            bundle.mkdir(mode=0o700)
            for fmt, name in names.items():
                _render(fmt, bundle / name, title, sections, record)
            if destination.exists():
                raise ReportError("Report destination already exists.")
            bundle.rename(destination)
    except OSError as exc:
        raise ReportError("Could not write the report bundle to the selected directory.") from exc
    return ReportExport({fmt: destination / name for fmt, name in names.items()}, scan_ids, True)


def _render(fmt: str, path: Path, title: str, sections: Sections, record: dict) -> None:
    try:
        if fmt == "json":
            path.write_text(json.dumps(record, indent=2, ensure_ascii=True, allow_nan=False) + "\n", encoding="utf-8")
        elif fmt == "pdf":
            from .report_pdf import render
            render(path, title, sections)
        else:
            from .report_docx import render
            render(path, title, sections)
    except ImportError as exc:
        raise ReportError("Install requirements-sca-report.txt to generate PDF or Word reports.") from exc
    except Exception as exc:
        raise ReportError(f"Could not generate the {fmt.upper()} report.") from exc
