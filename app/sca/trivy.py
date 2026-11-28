"""Run Trivy against a private local snapshot using a pre-provisioned cache."""

import hashlib
import json
import math
import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread


class TrivyError(RuntimeError):
    """A scanner failure with a message safe for clients and logs."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class TrivyRun:
    report: Path
    sbom: Path | None
    scanner_version: str
    databases: dict
    options: dict
    sbom_error: str | None


_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]{1,64})?")
_DATABASES = {
    "vulnerability": ("VulnerabilityDB", "db/trivy.db"),
    "java": ("JavaDB", "java-db/trivy-java.db"),
}
_SCAN_FLAGS = (
    "--cache-backend", "memory",
    "--pkg-types", "library",
    "--ignorefile=",
    "--skip-db-update",
    "--skip-java-db-update",
    "--skip-check-update",
    "--offline-scan",
    "--skip-version-check",
    "--disable-telemetry",
    "--parallel", "1",
)
_OPTIONS = {
    "list_all_pkgs": True,
    "parallel": 1,
    "offline_scan": True,
    "skip_db_update": True,
    "skip_java_db_update": True,
    "skip_check_update": True,
    "skip_version_check": True,
    "disable_telemetry": True,
    "configuration": "built-in defaults with explicit flags; no project config or ignore file",
}


def _find_executable(executable: Path | None, forbidden: tuple[Path, ...]) -> Path:
    if executable is not None and not executable.is_absolute():
        raise TrivyError("unavailable", "Configure Trivy with an absolute executable path.")

    if executable is not None:
        candidates = [executable]
    else:
        name = "trivy.exe" if os.name == "nt" else "trivy"
        candidates = [
            Path(directory) / name
            for directory in os.get_exec_path()
            if Path(directory).is_absolute()
        ]
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
            candidate_path = Path(os.path.abspath(candidate))
            resolved_parents = {parent.resolve() for parent in candidate_path.parents}
            if any(
                candidate_path.is_relative_to(root) or resolved.is_relative_to(root) or root in resolved_parents
                for root in forbidden
            ):
                continue
            if os.name == "nt" and (candidate.suffix.lower() != ".exe" or resolved.suffix.lower() != ".exe"):
                continue
            if resolved.is_file() and os.access(resolved, os.X_OK):
                return resolved
        except (OSError, RuntimeError):
            continue
    raise TrivyError("unavailable", "Trivy is unavailable. Install a trusted executable outside the scan directories.")


def _scanner_env(directory: Path) -> dict[str, str]:
    # These Windows variables are needed by OS facilities. Credential, proxy,
    # loader, package manager and Trivy variables are intentionally excluded.
    result = {key: os.environ[key] for key in ("SystemRoot", "WINDIR") if key in os.environ}
    result.update({key: str(directory) for key in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR")})
    return result


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TrivyError("timed_out", "Trivy exceeded the scan time limit.")
    return remaining


def _terminate(process: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass
    process.wait()


def _capture(
    command: list[str], output: Path, cwd: Path, deadline: float, limit: int, *,
    version_probe: bool = False,
) -> None:
    """Bound file writes without retaining stdout/stderr in process memory."""
    _remaining(deadline)
    try:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        raise TrivyError("scanner_failed", "Could not create a private Trivy output file.") from None

    finished = Event()
    errors: list[TrivyError] = []
    try:
        with os.fdopen(fd, "wb") as destination:
            try:
                process = subprocess.Popen(
                    command, cwd=cwd, env=_scanner_env(cwd), shell=False,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    start_new_session=os.name == "posix",
                )
            except OSError:
                raise TrivyError("unavailable", "The trusted Trivy executable could not be started.") from None

            def read_output() -> None:
                remaining_bytes = limit
                try:
                    with process.stdout as stream:
                        while chunk := stream.read(min(65536, remaining_bytes + 1)):
                            if len(chunk) > remaining_bytes:
                                errors.append(TrivyError("output_limit", "Trivy exceeded the output size limit."))
                                return
                            destination.write(chunk)
                            remaining_bytes -= len(chunk)
                        destination.flush()
                except (OSError, ValueError):
                    errors.append(TrivyError("scanner_failed", "Could not capture Trivy output."))
                finally:
                    finished.set()

            reader = Thread(target=read_output, daemon=True)
            reader.start()
            try:
                if not finished.wait(_remaining(deadline)):
                    raise TrivyError("timed_out", "Trivy exceeded the scan time limit.")
                if errors:
                    raise errors[0]
                try:
                    return_code = process.wait(timeout=_remaining(deadline))
                except subprocess.TimeoutExpired:
                    raise TrivyError("timed_out", "Trivy exceeded the scan time limit.") from None
                if return_code != 0:
                    if version_probe:
                        raise TrivyError("unavailable", "Trivy did not provide its version information.")
                    raise TrivyError("scanner_failed", "Trivy exited unsuccessfully. Check the scanner and provisioned cache.")
            except BaseException:
                _terminate(process)
                reader.join(timeout=1.0)
                raise
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def _json_object(path: Path, label: str) -> dict:
    try:
        with path.open(encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError, RecursionError):
        raise TrivyError("invalid_output", f"Trivy returned invalid {label} JSON.") from None
    if not isinstance(document, dict):
        raise TrivyError("invalid_output", f"Trivy returned an invalid {label} document.")
    return document


def _timestamp(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return value if stamp.tzinfo is not None and stamp.year > 1 else None


def _file_signature(path: Path) -> tuple[int, int, int, int, int] | None:
    try:
        state = path.stat()
    except FileNotFoundError:
        return None
    return state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns, state.st_ctime_ns


def _database_info(document: dict, cache_dir: Path, deadline: float) -> dict:
    databases = {}
    for role, (metadata_key, filename) in _DATABASES.items():
        metadata = document.get(metadata_key)
        version = metadata.get("Version") if isinstance(metadata, dict) else None
        updated_at = _timestamp(metadata.get("UpdatedAt")) if isinstance(metadata, dict) else None
        database = cache_dir / filename
        if type(version) is not int or version <= 0 or updated_at is None or not database.is_file():
            databases[role] = None
            continue

        digest = hashlib.sha256()
        try:
            with database.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1048576), b""):
                    _remaining(deadline)
                    digest.update(chunk)
        except OSError:
            raise TrivyError("unavailable", "The provisioned Trivy database could not be read.") from None
        databases[role] = {
            "version": version,
            "updated_at": updated_at,
            "next_update": _timestamp(metadata.get("NextUpdate")),
            "downloaded_at": _timestamp(metadata.get("DownloadedAt")),
            "sha256": digest.hexdigest(),
        }
    return databases


def _cache_signatures(cache_dir: Path) -> dict:
    try:
        return {
            cache_dir / name: _file_signature(cache_dir / name)
            for _, filename in _DATABASES.values()
            for name in (filename, str(Path(filename).with_name("metadata.json")))
        }
    except OSError:
        raise TrivyError("unavailable", "Could not inspect the provisioned Trivy cache.") from None


def run_scan(
    target: Path, work_dir: Path, cache_dir: Path, *,
    executable: Path | None, timeout_seconds: float, max_output_bytes: int,
    forbidden_roots: tuple[Path, ...] = (),
) -> TrivyRun:
    """Scan an immutable target in a private work area with an operator-managed cache.

    The caller authorizes and isolates the target. Scan flags avoid supported
    update/lookup paths, and worker-level egress restrictions provide enforcement.
    """
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0 or max_output_bytes < 1:
        raise TrivyError("scanner_failed", "The scanner limits are invalid.")

    deadline = time.monotonic() + timeout_seconds
    target, work_dir, cache_dir = (Path(path).resolve() for path in (target, work_dir, cache_dir))
    excluded = (target, work_dir, *(Path(path).resolve() for path in forbidden_roots))
    exe = _find_executable(executable, excluded)
    base = [str(exe), "--config=", "--quiet", "--cache-dir", str(cache_dir)]
    original_cache = _cache_signatures(cache_dir)
    report = work_dir / "trivy.json"
    sbom = work_dir / "cyclonedx.json"
    sbom_error = None

    with TemporaryDirectory(prefix="trivy-control-", dir=work_dir) as control:
        cwd = Path(control)
        version_output = cwd / "version.json"
        _capture(
            [*base, "version", "--format", "json"], version_output, cwd,
            deadline, min(max_output_bytes, 16384), version_probe=True,
        )
        version_data = _json_object(version_output, "version")
        scanner_version = version_data.get("Version")
        if not isinstance(scanner_version, str) or not _VERSION.fullmatch(scanner_version):
            raise TrivyError("invalid_output", "Trivy returned invalid scanner version information.")
        databases = _database_info(version_data, cache_dir, deadline)
        if databases["vulnerability"] is None:
            raise TrivyError("unavailable", "Provision the Trivy vulnerability database before scanning offline.")

        scan = [*base, "fs", *_SCAN_FLAGS]
        _capture(
            [*scan, "--format", "json", "--scanners=vuln", "--list-all-pkgs", "--", str(target)],
            report, cwd, deadline, max_output_bytes,
        )
        document = _json_object(report, "scanner report")
        if type(document.get("SchemaVersion")) is not int or document["SchemaVersion"] != 2:
            raise TrivyError("invalid_output", "Trivy returned an unsupported scanner report schema.")

        try:
            _capture(
                [*scan, "--format", "cyclonedx", "--scanners=", "--", str(target)],
                sbom, cwd, deadline, max_output_bytes,
            )
            try:
                _json_object(sbom, "CycloneDX")
            except TrivyError:
                sbom.unlink(missing_ok=True)
                raise
        except TrivyError as exc:
            sbom_error = exc.code
            sbom = None

    if _cache_signatures(cache_dir) != original_cache:
        raise TrivyError("scanner_failed", "The Trivy database changed during scanning. Retry with a stable cache.")
    options = {**_OPTIONS, "scanners": ["vuln"], "pkg_types": ["library"]}
    return TrivyRun(report, sbom, scanner_version, databases, options, sbom_error)
