# Scan integration contracts

`app.scan_contracts` exposes version 1 request and result types. Member 2’s Python entry points are `app.sca.scan`, `app.sca.load_result`, and `app.sca.compare`. They depend on local state, Trivy, and the optional CycloneDX validator.

```python
from pathlib import Path
from app.sca import ScanConfig, ScanRequest, scan

request = ScanRequest("AST-ECOM", Path("/approved/storefront/before"), scope="storefront")
config = ScanConfig(
    approved_root=Path("/approved"),
    state_dir=Path("/private/sca"),
    trivy_cache_dir=Path("/private/trivy"),
)
result = scan(request, config)
```

## Run record

| Field | Meaning |
|---|---|
| `schema_version`, `scan_id` | Contract version and generated opaque UUIDv4. |
| `asset_id`, `scope` | Caller-assigned asset and stable logical project scope. |
| `started_at`, `finished_at` | UTC ISO 8601 timestamps for this request. |
| `status`, `error` | Execution state and optional error object with stable `code` and bounded `message`. States are `succeeded`, `failed`, `timed_out`, `unavailable` and `rejected`. Misconfigured or inaccessible state can raise an input/storage error before publication. |
| `assessment` | `findings_detected`, `no_findings_detected`, `unsupported`, `inconclusive` or `not_assessed`. An adequate, empty assessment means zero observed findings in the recorded coverage. |
| `scanner` | Scanner name, detected version, effective options, and database metadata (version, timestamps and SHA-256 when available). |
| `coverage` | `adequate`, `partial`, `unsupported` or `unknown`, plus discovered and assessed ecosystems, relative file records, component counts and limitations when observed. File state is `assessed`, `not_confirmed` or `unsupported`. A file record can include identified components, versions and companion paths. |
| `sbom`, `artifacts` | SBOM outcome and schema version when validated. The manifest maps private artifact names to their size and SHA-256. |
| `intelligence`, `findings` | Source-specific cache provenance and the independently normalised findings. |

The normalized finding preserves the legacy keys `asset_id`, `scanner`, `finding_id`, `severity`, `cve_id`, `cwe_id`, `cvss_score`, `package`, `installed_version`, `fixed_version`, `file_path`, `description`, and `reference_url`. Rich records also carry scan IDs and time, package identity/PURL, advisory references and aliases where present, CVSS source, version and available ratings, ecosystem, and raw result/vulnerability indices. `finding_id` identifies the source advisory. `occurrence_key` identifies an observed advisory in its package and file context across scans when that context is unambiguous. An unresolved field may be null.

EPSS probability and percentile range from 0 to 1. KEV listing is true, false, or unavailable (null). Follow the source-level date and status before using a value. Member 3 owns risk scoring and can import the evidence through its storage adapter. Current legacy SQLite ingestion selects its existing fields. It does not persist scans, coverage or SBOM.

Member 1 can project SAST results onto the common finding keys. Keep CWE as the weakness identifier and carry CVE or CVSS only when the source supplies it. Member 4 should invoke `scan` in a worker after access checks, translate safe errors to its API, and call `load_result` for a completed run. The service is synchronous. A queue, a job status model, and statuses for unavailable teammate services belong to the integrating component.

## Comparison

Use `compare(before, after)` on records read from trusted integrity-checked storage. It rejects different assets or an identical run ID. Supply the records in chronological order. The output includes the two run IDs, compatibility reasons, outcome counts, and paired before/after evidence. Outcomes are `newly_detected`, `persistent`, `no_longer_detected`, and `unverified`. Reasons explain which evidence supports the classification or which requirement was missing. A result for a matched occurrence can remain persistent even when changed provenance prevents classification from absence. Keep the richer records for comparison and export.

## Report export

Install `requirements-sca-report.txt` when PDF or DOCX export is needed. Import either function from `app.sca` and call it with the same private state directory used for scanning and the authorized scan IDs. Install and operating instructions are in the [SCA runbook](sca.md#pdf-and-word-reports).

```python
def generate_scan_report(
    state_dir: Path,
    scan_id: str,
    *,
    output_dir: Path | None = None,
    formats: tuple[str, ...] = ("pdf", "docx"),
    protected_roots: tuple[Path, ...] = (),
) -> ReportExport: ...

def generate_remediation_report(
    state_dir: Path,
    baseline_id: str,
    follow_up_id: str,
    *,
    output_dir: Path | None = None,
    formats: tuple[str, ...] = ("pdf", "docx"),
    protected_roots: tuple[Path, ...] = (),
) -> ReportExport: ...
```

Use `ReportExport.paths` to access each generated file by format and `ReportExport.scan_ids` to associate the bundle with the underlying records. `ReportExport.verified` refers to integrity checking on the input evidence. The comparison outcome and its reasons determine what can be concluded about remediation.

An omitted destination writes a unique bundle under `STATE/reports`. A custom directory inside state must be within that reports tree. Keep custom destinations outside the checkout and pass the approved target roots and external scanner caches in `protected_roots` so the report service can protect those directories. Member 4 should authorize access to each source scan and choose output locations within trusted storage. Generated reports are derived artifacts. Retain the saved records and raw evidence for independent review.
