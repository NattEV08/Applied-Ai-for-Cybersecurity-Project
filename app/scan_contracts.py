"""Versioned public inputs for local scanner integrations."""

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypedDict

SCHEMA_VERSION = 1

ExecutionStatus = Literal["succeeded", "failed", "timed_out", "unavailable", "rejected"]
CoverageStatus = Literal["adequate", "partial", "unsupported", "unknown"]
VerificationStatus = Literal["newly_detected", "persistent", "no_longer_detected", "unverified"]


Assessment = Literal[
    "findings_detected", "no_findings_detected", "unsupported", "inconclusive", "not_assessed"
]


class ScanError(TypedDict):
    code: str
    message: str


class ScanResult(TypedDict):
    schema_version: int
    scan_id: str
    asset_id: str
    scope: str
    started_at: str
    finished_at: str
    status: ExecutionStatus
    assessment: Assessment
    error: ScanError | None
    scanner: dict
    coverage: dict
    sbom: dict
    intelligence: dict
    findings: list[dict]
    artifacts: dict


@dataclass(frozen=True)
class ScanRequest:
    asset_id: str
    target: Path
    scope: str = "asset-repository"


@dataclass(frozen=True)
class ScanConfig:
    approved_root: Path
    state_dir: Path
    trivy_cache_dir: Path
    executable: Path | None = None
    timeout_seconds: float = 300
    max_entries: int = 50_000
    max_target_bytes: int = 512 * 1024**2
    max_report_bytes: int = 32 * 1024**2
