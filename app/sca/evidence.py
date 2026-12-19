"""Atomic private per-scan evidence storage."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from typing import BinaryIO
from uuid import UUID

from .workspace import is_link

MAX_RESULT_BYTES = 128 * 1024**2
ARTIFACT_NAMES = {"trivy.json", "sbom.cdx.json"}


class EvidenceError(ValueError):
    """Evidence could not be stored or verified."""


def _run_id(value: str) -> str:
    try:
        identifier = UUID(value)
        if identifier.version == 4 and str(identifier) == value:
            return value
    except (TypeError, ValueError, AttributeError):
        pass
    raise EvidenceError("The scan ID must be a canonical UUIDv4.")


def _transfer(source: BinaryIO, limit: int, output: BinaryIO | None = None) -> dict:
    digest = hashlib.sha256()
    size = 0
    while chunk := source.read(min(1024**2, limit - size + 1)):
        size += len(chunk)
        if size > limit:
            raise EvidenceError("An evidence artifact exceeds its size limit.")
        digest.update(chunk)
        if output is not None:
            output.write(chunk)
    return {"sha256": digest.hexdigest(), "bytes": size}


def _checked_file(path: Path) -> Path:
    if is_link(path.lstat()) or not path.is_file():
        raise EvidenceError("An evidence artifact is not a regular file.")
    return path


def _runs_dir(state_dir: Path) -> Path:
    root = state_dir / "runs"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if is_link(info) or not root.is_dir() or (os.name == "posix" and info.st_mode & 0o077):
        raise EvidenceError("The run directory must be private and must not be a link.")
    return root


def publish(state_dir: Path, result: dict, artifacts: dict[str, Path], max_artifact_bytes: int) -> None:
    """Write a complete run and make it visible via one directory rename."""
    try:
        runs = _runs_dir(state_dir)
        destination = runs / _run_id(result["scan_id"])
        with TemporaryDirectory(prefix=".pending-", dir=runs) as pending:
            run = Path(pending) / "run"
            run.mkdir(mode=0o700)
            manifest = {}
            for name, path in artifacts.items():
                if name not in ARTIFACT_NAMES:
                    raise EvidenceError("Unrecognised evidence artifact.")
                with _checked_file(path).open("rb") as source, (run / name).open("xb") as output:
                    manifest[name] = _transfer(source, max_artifact_bytes, output)
            document = json.dumps({**result, "artifacts": manifest}, ensure_ascii=True, allow_nan=False)
            data = document.encode("utf-8")
            if len(data) > MAX_RESULT_BYTES:
                raise EvidenceError("The scan result exceeds its size limit.")
            (run / "result.json").write_bytes(data)
            (run / "result.sha256").write_text(hashlib.sha256(data).hexdigest(), encoding="ascii")
            if destination.exists():
                raise EvidenceError("This scan ID is already in use.")
            run.rename(destination)
            result["artifacts"] = manifest
    except OSError as exc:
        raise EvidenceError("The scan result could not be written to private storage.") from exc


def load_result(state_dir: Path, scan_id: str) -> dict:
    """Load a published result and verify the result and each scanner artifact."""
    try:
        runs = state_dir / "runs"
        run = runs / _run_id(scan_id)
        if is_link(runs.lstat()) or is_link(run.lstat()) or not run.is_dir():
            raise EvidenceError("The scan directory is invalid.")
        with _checked_file(run / "result.json").open("rb") as record:
            data = record.read(MAX_RESULT_BYTES + 1)
        with _checked_file(run / "result.sha256").open("r", encoding="ascii") as record:
            expected = record.read(65)
        if len(data) > MAX_RESULT_BYTES or not hmac.compare_digest(expected, hashlib.sha256(data).hexdigest()):
            raise EvidenceError("The scan result digest does not match.")
        result = json.loads(data)
        if not isinstance(result, dict) or result.get("schema_version") != 1 or result.get("scan_id") != scan_id:
            raise EvidenceError("The stored scan result is invalid or unsupported.")
        manifest = result.get("artifacts")
        if not isinstance(manifest, dict) or not set(manifest) <= ARTIFACT_NAMES:
            raise EvidenceError("The artifact manifest is invalid.")
        for name, recorded in manifest.items():
            if not isinstance(recorded, dict) or type(recorded.get("bytes")) is not int or recorded["bytes"] < 0:
                raise EvidenceError("The artifact manifest is invalid.")
            path = _checked_file(run / name)
            if path.stat().st_size != recorded["bytes"]:
                raise EvidenceError("An artifact size does not match its manifest.")
            with path.open("rb") as artifact:
                actual = _transfer(artifact, recorded["bytes"])
            if actual != recorded:
                raise EvidenceError("An artifact digest does not match its manifest.")
        return result
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvidenceError("The scan result is missing or unreadable.") from exc


def export_sbom(state_dir: Path, scan_id: str, output: BinaryIO) -> None:
    result = load_result(state_dir, scan_id)
    if result.get("sbom", {}).get("status") != "validated" or "sbom.cdx.json" not in result["artifacts"]:
        raise EvidenceError("This scan has no validated SBOM.")
    with (state_dir / "runs" / scan_id / "sbom.cdx.json").open("rb") as source:
        shutil.copyfileobj(source, output)
