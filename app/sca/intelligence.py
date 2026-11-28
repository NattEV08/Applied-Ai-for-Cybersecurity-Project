"""Local snapshots of FIRST EPSS probabilities and the CISA KEV catalog."""

from __future__ import annotations

import copy
import csv
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Any
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zlib


_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_MAX_DOWNLOAD = 16 * 1024 * 1024
_MAX_EPSS_CSV = 64 * 1024 * 1024
_MAX_HEADER = 4096
_MAX_FUTURE_SKEW = timedelta(days=1)
_DOWNLOAD_TIMEOUT = 60


@dataclass(frozen=True)
class _Source:
    name: str
    url: str
    max_age: timedelta


_SOURCES = {
    "epss": _Source(
        "FIRST EPSS",
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        timedelta(days=3),
    ),
    "kev": _Source(
        "CISA KEV",
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
        timedelta(days=14),
    ),
}


class IntelligenceError(RuntimeError):
    """Refresh error suitable for reporting without underlying I/O details."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class _Dataset:
    records: dict[str, Any]
    published_at: datetime
    version: str


@dataclass(frozen=True)
class IntelligenceSnapshot:
    """A point-in-time view loaded without network access."""

    metadata: dict[str, dict[str, Any]]
    _epss: dict[str, tuple[float, float]]
    _kev: dict[str, dict[str, Any]]

    def lookup(self, cve_id: str | None) -> dict[str, Any]:
        """Return factual enrichment for a CVE, including unknown fields."""
        key = cve_id if isinstance(cve_id, str) and _CVE.fullmatch(cve_id) else None
        epss = self._epss.get(key) if key else None
        kev = self._kev.get(key) if key else None
        kev_available = self.metadata["kev"]["status"] in {"fresh", "stale"}
        return {
            "epss_probability": epss[0] if epss is not None else None,
            "epss_percentile": epss[1] if epss is not None else None,
            "kev_listed": kev is not None if key and kev_available else None,
            "kev_metadata": copy.deepcopy(kev),
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        if len(value) != 10:
            raise ValueError("Publication timestamps require a time zone")
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_epss(payload: bytes) -> _Dataset:
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as compressed:
        raw = compressed.read(_MAX_EPSS_CSV + 1)
    if len(raw) > _MAX_EPSS_CSV:
        raise ValueError("EPSS CSV exceeds size limit")

    with io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8-sig", newline="") as stream:
        comment = stream.readline()
        if not comment.startswith("#"):
            raise ValueError("EPSS model and score date header is missing")
        keys = dict(part.split(":", 1) for part in comment[1:].strip().split(","))
        version = keys["model_version"].strip()
        published_at = _utc(keys["score_date"].strip())
        if not version or len(version) > 64:
            raise ValueError("Invalid EPSS model version")

        rows = csv.reader(stream, strict=True)
        if next(rows, None) != ["cve", "epss", "percentile"]:
            raise ValueError("Unexpected EPSS CSV columns")
        scores = {}
        for cve_id, probability, percentile in rows:
            score, rank = float(probability), float(percentile)
            if not _CVE.fullmatch(cve_id) or cve_id in scores:
                raise ValueError("Invalid or duplicate EPSS CVE")
            if not (0 <= score <= 1 and 0 <= rank <= 1):
                raise ValueError("Invalid EPSS probability or percentile")
            scores[cve_id] = (score, rank)
    if not scores:
        raise ValueError("Empty EPSS dataset")
    return _Dataset(scores, published_at, version)


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON number: {value}")


def _parse_kev(payload: bytes) -> _Dataset:
    document = json.loads(payload, parse_constant=_reject_constant)
    if not isinstance(document, dict):
        raise ValueError("KEV dataset must be an object")
    rows = document["vulnerabilities"]
    count = document["count"]
    version = document["catalogVersion"]
    published_at = _utc(document["dateReleased"])
    if type(count) is not int or not isinstance(rows, list) or not rows or count != len(rows):
        raise ValueError("Invalid KEV catalog count")
    if not isinstance(version, str) or not version.strip() or len(version) > 64:
        raise ValueError("Invalid KEV catalog version")

    entries = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid KEV entry")
        cve_id = row["cveID"]
        if not isinstance(cve_id, str) or not _CVE.fullmatch(cve_id) or cve_id in entries:
            raise ValueError("Invalid or duplicate KEV CVE")
        for field in ("vendorProject", "product", "vulnerabilityName", "shortDescription", "requiredAction"):
            if not isinstance(row[field], str):
                raise ValueError("Invalid KEV text field")
        date.fromisoformat(row["dateAdded"])
        date.fromisoformat(row["dueDate"])
        entries[cve_id] = row
    return _Dataset(entries, published_at, version)


def _parse(source: str, payload: bytes) -> _Dataset:
    try:
        return _parse_epss(payload) if source == "epss" else _parse_kev(payload)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OSError,
            EOFError, zlib.error, csv.Error) as exc:
        raise IntelligenceError("invalid_dataset", "The intelligence dataset failed validation.") from exc


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _download(source: _Source) -> bytes:
    request = Request(source.url, headers={"Accept-Encoding": "identity"})
    deadline = time.monotonic() + _DOWNLOAD_TIMEOUT
    try:
        with build_opener(_NoRedirect()).open(request, timeout=15) as response:
            data = bytearray()
            while len(data) <= _MAX_DOWNLOAD and time.monotonic() < deadline:
                chunk = response.read1(min(64 * 1024, _MAX_DOWNLOAD + 1 - len(data)))
                if not chunk:
                    return bytes(data)
                data.extend(chunk)
    except (URLError, OSError, http.client.HTTPException) as exc:
        raise IntelligenceError("download_failed", f"Could not download the {source.name} dataset.") from exc
    raise IntelligenceError("download_failed", f"The {source.name} download exceeded its time or size limit.")


def _cache_file(cache_dir: Path, source: str) -> Path:
    return cache_dir / f"{source}.cache"


def _metadata(
    source: str,
    dataset: _Dataset,
    retrieved_at: datetime,
    digest: str,
) -> dict[str, Any]:
    now = _now()
    if retrieved_at > now + _MAX_FUTURE_SKEW or dataset.published_at > retrieved_at + _MAX_FUTURE_SKEW:
        raise IntelligenceError("invalid_dataset", "The intelligence timestamp is in the future.")
    info = _SOURCES[source]
    stale = now - min(retrieved_at, dataset.published_at) > info.max_age
    return {
        "source": info.name,
        "source_url": info.url,
        "status": "stale" if stale else "fresh",
        "dataset_date": dataset.published_at.isoformat(),
        "dataset_version": dataset.version,
        "retrieved_at": retrieved_at.isoformat(),
        "sha256": digest,
        "count": len(dataset.records),
    }


def refresh(cache_dir: Path, source: str) -> dict[str, Any]:
    """Explicitly download one approved bulk feed and publish it atomically."""
    if source not in _SOURCES:
        raise IntelligenceError("invalid_source", "Select the epss or kev intelligence source.")
    payload = _download(_SOURCES[source])
    dataset = _parse(source, payload)
    retrieved_at = _now()
    header = {
        "format": 1,
        "source": source,
        "retrieved_at": retrieved_at.isoformat(),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    metadata = _metadata(source, dataset, retrieved_at, header["sha256"])
    temporary_path = None
    try:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(dir=cache_dir, prefix=f".{source}-", delete=False) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(json.dumps(header).encode("utf-8") + b"\n")
            temporary.write(payload)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, _cache_file(cache_dir, source))
    except OSError as exc:
        raise IntelligenceError("cache_write_failed", "Could not write the intelligence cache.") from exc
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
    return metadata


def _load_source(cache_dir: Path, source: str) -> tuple[dict[str, Any], dict[str, Any]]:
    info = _SOURCES[source]
    metadata = {
        "source": info.name,
        "source_url": info.url,
        "status": "unavailable",
        "dataset_date": None,
        "dataset_version": None,
        "retrieved_at": None,
        "sha256": None,
        "count": None,
    }
    try:
        path = _cache_file(cache_dir, source)
        if path.is_symlink():
            raise ValueError("Invalid symlink cache path")
        with path.open("rb") as cached:
            header_line = cached.readline(_MAX_HEADER + 1)
            if len(header_line) > _MAX_HEADER or not header_line.endswith(b"\n"):
                raise ValueError("Malformed cache header")
            header = json.loads(header_line)
            if header["format"] != 1 or header["source"] != source:
                raise ValueError("Unsupported cache format or source")
            payload = cached.read(_MAX_DOWNLOAD + 1)
            if len(payload) > _MAX_DOWNLOAD:
                raise ValueError("Cache payload exceeds size limit")
        digest = hashlib.sha256(payload).hexdigest()
        if header["sha256"] != digest:
            raise ValueError("Cache payload checksum mismatch")
        dataset = _parse(source, payload)
        return _metadata(source, dataset, _utc(header["retrieved_at"]), digest), dataset.records
    except FileNotFoundError:
        return metadata, {}
    except (ValueError, TypeError, KeyError, RecursionError, OSError, IntelligenceError):
        metadata["status"] = "invalid"
        return metadata, {}


def load_intelligence(cache_dir: Path) -> IntelligenceSnapshot:
    """Read validated local cache files and mark stale or unavailable sources."""
    epss_metadata, epss_records = _load_source(cache_dir, "epss")
    kev_metadata, kev_records = _load_source(cache_dir, "kev")
    return IntelligenceSnapshot({"epss": epss_metadata, "kev": kev_metadata}, epss_records, kev_records)
