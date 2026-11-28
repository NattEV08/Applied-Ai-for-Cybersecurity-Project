"""Validate Trivy filesystem report v2 and preserve advisory provenance."""

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path, PurePosixPath, PureWindowsPath


ECOSYSTEMS = {
    "pip": "python",
    "pipenv": "python",
    "poetry": "python",
    "uv": "python",
    "pylock": "python",
    "python-pkg": "python",
    "npm": "javascript",
    "yarn": "javascript",
    "pnpm": "javascript",
    "bun": "javascript",
    "node-pkg": "javascript",
    "pom": "java",
    "gradle": "java",
    "sbt": "java",
    "jar": "java",
    "gomod": "go",
    "gobinary": "go",
    "composer": "php",
    "composer-vendor": "php",
    "bundler": "ruby",
    "gemspec": "ruby",
    "cargo": "rust",
    "rustbinary": "rust",
    "nuget": "dotnet",
    "dotnet-core": "dotnet",
    "packages-props": "dotnet",
}
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
DEFAULT_MAX_REPORT_BYTES = 64 * 1024 * 1024


class InvalidReport(ValueError):
    """The scanner output cannot be interpreted safely as a scan result."""


def relative_path(value: str | None) -> str | None:
    """Accept a repository-relative path from POSIX or Windows scanner output."""
    if not value or any(ord(char) < 32 for char in value):
        return None
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or PureWindowsPath(value).drive or ".." in path.parts:
        return None
    if not path.parts or ":" in normalized:
        return None
    return path.as_posix()


def package_identity(
    ecosystem: str | None, name: str | None, purl: str | None
) -> str | None:
    """Return canonical package identity with the installed version removed."""
    if not ecosystem:
        return None
    if purl and purl.startswith("pkg:"):
        base, marker, subpath = purl.partition("#")
        core, query, qualifiers = base.partition("?")
        namespace, separator, leaf = core.rpartition("/")
        if separator and namespace[4:] and leaf:
            unversioned = leaf.split("@", 1)[0]
            if unversioned:
                return f"{namespace}/{unversioned}{query}{qualifiers}{marker}{subpath}"
    if not name:
        return None
    if ecosystem == "python":
        name = re.sub(r"[-_.]+", "-", name.lower())
    elif ecosystem == "dotnet":
        name = name.lower()
    return f"name:{name}"


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    data = {}
    for key, value in pairs:
        if key in data:
            raise InvalidReport("Trivy JSON contains duplicate object keys")
        data[key] = value
    return data


def _invalid_constant(_: str) -> None:
    raise InvalidReport("Trivy JSON contains an invalid number")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _invalid_constant(value)
    return number


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise InvalidReport("Trivy report contains an invalid object")
    return value


def _objects(value: object) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InvalidReport("Trivy report contains an invalid list of objects")
    return [_object(item) for item in value]


def _optional_object(value: object) -> dict:
    return {} if value is None else _object(value)


def _optional_text(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise InvalidReport("Trivy report contains an invalid text field")
    return value or None


def _strings(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InvalidReport("Trivy report contains an invalid list of strings")
    return value


def _cvss(value: object, severity_source: str | None) -> list[dict]:
    vendors = _optional_object(value)
    versions = (
        ("V40", "4.0"),
        ("V4", "4"),
        ("V3", "3"),
        ("V2", "2"),
    )
    order = list(dict.fromkeys([severity_source, "nvd", *sorted(vendors)]))
    ratings = []
    for source in order:
        if source not in vendors:
            continue
        metrics = _object(vendors[source])
        for prefix, version in versions:
            score = metrics.get(f"{prefix}Score")
            vector = _optional_text(metrics.get(f"{prefix}Vector"))
            if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
                raise InvalidReport("Trivy report contains an invalid CVSS score")
            if score is not None or vector is not None:
                # CVSS 3.0 and 3.1 share V3Score. A vector identifies the minor version.
                vector_version = re.match(r"CVSS:(\d+\.\d+)/", vector or "")
                ratings.append({
                    "source": source,
                    "version": vector_version[1] if vector_version else version,
                    "score": float(score) if score is not None else None,
                    "vector": vector,
                })
    return ratings


def _package_purl(package: dict, identifier_field: str) -> str | None:
    identifiers = _optional_object(package.get(identifier_field))
    return _optional_text(identifiers.get("PURL"))


def inventory_components(result: dict, ecosystem: str | None) -> list[dict]:
    """Extract scoped component occurrences from a validated result's Packages."""
    inventory = []
    for package in _objects(result.get("Packages")):
        name = _optional_text(package.get("Name"))
        purl = _package_purl(package, "Identifier")
        version = _optional_text(package.get("Version"))
        # Trivy can include the application itself as a versionless root.
        # It remains in the raw report and SBOM, outside the dependency count.
        if _optional_text(package.get("Relationship")) == "root":
            continue
        inventory.append({
            "identity": package_identity(ecosystem, name, purl),
            "package": name,
            "package_url": purl,
            "installed_version": version,
        })
    return inventory


def _finding(vulnerability: dict, target: str | None, ecosystem: str | None) -> dict:
    advisory_id = _optional_text(vulnerability.get("VulnerabilityID"))
    package = _optional_text(vulnerability.get("PkgName"))
    purl = _package_purl(vulnerability, "PkgIdentifier")
    if not (advisory_id or package or purl):
        raise InvalidReport("Trivy vulnerability record lacks identifying evidence")

    aliases = _strings(vulnerability.get("VendorIDs"))
    alias_cves = {alias for alias in aliases if CVE.fullmatch(alias)}
    cve_id = advisory_id if CVE.fullmatch(advisory_id or "") else None
    if cve_id is None and len(alias_cves) == 1:
        cve_id = next(iter(alias_cves))

    severity_source = _optional_text(vulnerability.get("SeveritySource"))
    ratings = _cvss(vulnerability.get("CVSS"), severity_source)
    selected = next((rating for rating in ratings if rating["score"] is not None), {})
    severity = (_optional_text(vulnerability.get("Severity")) or "").upper()
    cwes = _strings(vulnerability.get("CweIDs"))

    pkg_path_raw = _optional_text(vulnerability.get("PkgPath"))
    pkg_path = relative_path(pkg_path_raw)
    identity = package_identity(ecosystem, package, purl)
    occurrence_key = None
    if advisory_id and target and identity and (pkg_path_raw is None or pkg_path):
        fields = [advisory_id, ecosystem, target, identity, pkg_path]
        occurrence_key = hashlib.sha256(json.dumps(fields).encode()).hexdigest()

    data_source = _optional_object(vulnerability.get("DataSource"))
    title = _optional_text(vulnerability.get("Title"))
    description = _optional_text(vulnerability.get("Description"))
    return {
        "finding_id": advisory_id,
        "advisory_id": advisory_id,
        "advisory_aliases": aliases,
        "occurrence_key": occurrence_key,
        "cve_id": cve_id,
        "cwe_id": cwes[0] if len(cwes) == 1 else None,
        "cwe_ids": cwes,
        "severity": severity if severity in SEVERITIES else "UNKNOWN",
        "severity_source": severity_source,
        "cvss_score": selected.get("score"),
        "cvss_source": selected.get("source"),
        "cvss_version": selected.get("version"),
        "cvss_ratings": ratings,
        "title": title,
        "description": description or title,
        "package": package,
        "package_identity": identity,
        "package_url": purl,
        "installed_version": _optional_text(vulnerability.get("InstalledVersion")),
        "fixed_version": _optional_text(vulnerability.get("FixedVersion")),
        "ecosystem": ecosystem,
        "file_path": target,
        "package_path": pkg_path,
        "reference_url": _optional_text(vulnerability.get("PrimaryURL")),
        "references": _strings(vulnerability.get("References")),
        "data_source": {
            key: _optional_text(data_source.get(key)) for key in ("ID", "Name", "URL", "BaseID")
        } if data_source else None,
        "published_at": _optional_text(vulnerability.get("PublishedDate")),
        "advisory_modified_at": _optional_text(vulnerability.get("LastModifiedDate")),
    }


def parse_report(
    path: Path,
    *,
    scan_id: str,
    asset_id: str,
    scanner_version: str,
    scanned_at: str,
    max_bytes: int = DEFAULT_MAX_REPORT_BYTES,
) -> tuple[dict, list[dict]]:
    """Return the validated Trivy document and its normalized finding records.

    Raw reports may contain host paths. Keep the document private and expose
    only normalized paths, metadata and an evidence pointer to consumers.
    """
    if max_bytes <= 0:
        raise InvalidReport("Trivy report byte limit must be positive")
    try:
        with path.open("rb") as report:
            payload = report.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise InvalidReport("Trivy report exceeds the configured byte limit")
        document = _object(json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
            parse_float=_finite_float,
        ))
    except InvalidReport:
        raise
    except (OSError, ValueError, RecursionError):
        raise InvalidReport("Trivy report could not be read as JSON") from None
    if type(document.get("SchemaVersion")) is not int or document["SchemaVersion"] != 2:
        raise InvalidReport("Unsupported Trivy report schema version")
    if document.get("ArtifactType") != "filesystem" or not _optional_text(document.get("ArtifactName")):
        raise InvalidReport("Expected a Trivy filesystem report")

    records = []
    for result_index, result in enumerate(_objects(document.get("Results"))):
        raw_target = _optional_text(result.get("Target"))
        if raw_target is None:
            raise InvalidReport("Trivy report contains a result without a target")
        target = relative_path(raw_target)
        analyzer = _optional_text(result.get("Type"))
        _optional_text(result.get("Class"))
        ecosystem = ECOSYSTEMS.get(analyzer)
        inventory_components(result, ecosystem)
        for finding_index, vulnerability in enumerate(_objects(result.get("Vulnerabilities"))):
            record = _finding(vulnerability, target, ecosystem)
            record.update({
                "scanner": "SCA-Trivy",
                "scanner_version": scanner_version,
                "trivy_analyzer": analyzer,
                "scan_id": scan_id,
                "asset_id": asset_id,
                "scanned_at": scanned_at,
                "evidence": {
                    "result_index": result_index,
                    "vulnerability_index": finding_index,
                },
            })
            records.append(record)

    key_counts = Counter(record["occurrence_key"] for record in records)
    for record in records:
        if key_counts[record["occurrence_key"]] > 1:
            # Parallel versions or repeated evidence cannot be paired unambiguously.
            record["occurrence_key"] = None
    return document, records
