"""Compare two validated SCA scan records for the same asset and scope."""

import re
from collections import defaultdict
from dataclasses import dataclass

from app.scan_contracts import SCHEMA_VERSION, VerificationStatus


FileScope = tuple[str | None, str | None]
ComponentContext = tuple[str | None, str | None, str | None, str | None]
_SHA256 = re.compile(r"[0-9a-f]{64}")
_STATUSES: tuple[VerificationStatus, ...] = (
    "newly_detected", "persistent", "no_longer_detected", "unverified"
)


@dataclass(frozen=True)
class _AssessedFile:
    versions: dict[str, set[str]]
    inventory_complete: bool


Inventory = dict[FileScope, _AssessedFile]


def _file_scope(finding: dict) -> FileScope:
    return finding.get("file_path"), finding.get("ecosystem")


def _component_context(finding: dict) -> ComponentContext:
    return (*_file_scope(finding), finding.get("package_identity"), finding.get("finding_id"))


def _group_findings(record: dict) -> tuple[dict[str, list[dict]], list[dict]]:
    grouped = defaultdict(list)
    unkeyed = []
    for finding in record["findings"]:
        key = finding.get("occurrence_key")
        if key:
            grouped[key].append(finding)
        else:
            unkeyed.append(finding)
    return dict(grouped), unkeyed


def _inventory(record: dict) -> Inventory:
    if record["coverage"].get("status") not in {"adequate", "partial"}:
        return {}
    files: Inventory = {}
    seen = set()
    for file in record["coverage"].get("files", []):
        scope = (file.get("path"), file.get("ecosystem"))
        if scope in seen:
            files.pop(scope, None)
            continue
        seen.add(scope)
        if file.get("status") != "assessed" or not all(scope):
            continue
        components = file.get("components")
        if not isinstance(components, list) or len(components) != file.get("component_count"):
            continue
        versions = defaultdict(set)
        for component in components:
            identity, version = component.get("identity"), component.get("installed_version")
            if not identity or not version:
                break
            versions[identity].add(version)
        else:
            files[scope] = _AssessedFile(dict(versions), file.get("inventory_complete") is True)
    return files


def _database_identity(scanner: dict, kind: str) -> tuple[int, str, str] | None:
    metadata = (scanner.get("databases") or {}).get(kind) or {}
    version, update, digest = metadata.get("version"), metadata.get("updated_at"), metadata.get("sha256")
    if type(version) is int and update and isinstance(digest, str) and _SHA256.fullmatch(digest):
        return version, update, digest
    return None


def _database_issue(before: dict, after: dict, kind: str) -> str | None:
    previous, current = _database_identity(before, kind), _database_identity(after, kind)
    if previous is None or current is None:
        return f"{kind}_database_unavailable"
    if previous != current:
        return f"{kind}_database_changed"
    return None


def _compatibility_issues(before: dict, after: dict, *, common_inventory: bool) -> list[str]:
    issues = []
    if not before.get("scope") or before["scope"] != after.get("scope"):
        issues.append("scan_scope_mismatch")
    if before.get("status") != "succeeded" or after.get("status") != "succeeded":
        issues.append("execution_incomplete")
    previous, current = before.get("scanner") or {}, after.get("scanner") or {}
    for field in ("version", "options"):
        if not previous.get(field) or not current.get(field):
            issues.append(f"scanner_{field}_unavailable")
        elif previous[field] != current[field]:
            issues.append(f"scanner_{field}_changed")
    database_issue = _database_issue(previous, current, "vulnerability")
    if database_issue:
        issues.append(database_issue)
    if not common_inventory:
        issues.append("dependency_coverage_unverified")
    return issues


def _has_unkeyed_candidate(finding: dict, unkeyed: dict[FileScope, set[str | None]]) -> bool:
    path, ecosystem = _file_scope(finding)
    advisory = finding.get("finding_id")
    for scope in ((path, ecosystem), (path, None), (None, ecosystem), (None, None)):
        ids = unkeyed.get(scope, ())
        if None in ids or advisory in ids:
            return True
    return False


def _absence(
    finding: dict,
    present: Inventory,
    absent: Inventory,
    unkeyed: dict[FileScope, set[str | None]],
) -> tuple[bool, str]:
    scope = _file_scope(finding)
    if scope not in present or scope not in absent:
        return False, "dependency_coverage_unverified"
    if _has_unkeyed_candidate(finding, unkeyed):
        return False, "counterpart_identity_unverified"
    identity, version = finding.get("package_identity"), finding.get("installed_version")
    if not identity or not version or present[scope].versions.get(identity) != {version}:
        return False, "component_identity_unverified"
    other_versions = absent[scope].versions.get(identity, set())
    if len(other_versions) > 1:
        return False, "component_identity_unverified"
    if not other_versions:
        if absent[scope].inventory_complete:
            return True, "component_absent_from_compared_inventory"
        return False, "component_absence_unverified"
    if version not in other_versions:
        return True, "component_version_differs"
    return True, "same_component_version_observed"


def _multiple_versions(finding: dict, inventory: Inventory) -> bool:
    file = inventory.get(_file_scope(finding))
    return file is not None and len(file.versions.get(finding.get("package_identity"), ())) > 1


def _unkeyed_index(findings: list[dict]) -> dict[FileScope, set[str | None]]:
    indexed = defaultdict(set)
    for finding in findings:
        advisory = finding.get("finding_id")
        indexed[_file_scope(finding)].add(advisory if advisory and advisory != "UNKNOWN" else None)
    return dict(indexed)


def _context_index(grouped: dict[str, list[dict]]) -> set[ComponentContext]:
    return {_component_context(finding) for findings in grouped.values() for finding in findings}


def compare(before: dict, after: dict) -> dict:
    """Evaluate changes using scan records loaded from integrity-checked evidence.

    Baseline and follow-up order comes from the caller. Absence results apply to
    the assessed dependency file and the recorded scanner databases and options.
    """
    if before["asset_id"] != after["asset_id"]:
        raise ValueError("Remediation verification requires two scans of the same asset.")
    if before["scan_id"] == after["scan_id"]:
        raise ValueError("Remediation verification requires two distinct scans.")

    previous_inventory, current_inventory = _inventory(before), _inventory(after)
    java_issue = _database_issue(before.get("scanner") or {}, after.get("scanner") or {}, "java")
    common_inventory = previous_inventory.keys() & current_inventory.keys()
    issues = _compatibility_issues(before, after, common_inventory=bool(common_inventory))
    if java_issue and common_inventory and all(ecosystem == "java" for _, ecosystem in common_inventory):
        issues.append(java_issue)
    observation_issue = next((issue for issue in issues if issue in {"scan_scope_mismatch", "execution_incomplete"}), None)
    previous, previous_unkeyed = _group_findings(before)
    current, current_unkeyed = _group_findings(after)
    previous_contexts, current_contexts = _context_index(previous), _context_index(current)
    previous_unkeyed_index, current_unkeyed_index = _unkeyed_index(previous_unkeyed), _unkeyed_index(current_unkeyed)

    counts = dict.fromkeys(_STATUSES, 0)
    results = []

    def emit(status: VerificationStatus, reason: str, key: str | None, left: dict | None, right: dict | None) -> None:
        counts[status] += 1
        results.append({"status": status, "reason": reason, "occurrence_key": key, "before": left, "after": right})

    for finding in previous_unkeyed:
        emit("unverified", observation_issue or "missing_occurrence_identity", None, finding, None)
    for finding in current_unkeyed:
        emit("unverified", observation_issue or "missing_occurrence_identity", None, None, finding)

    for key in sorted(previous.keys() | current.keys()):
        left, right = previous.get(key, []), current.get(key, [])
        if len(left) > 1 or len(right) > 1:
            for finding in left:
                emit("unverified", "ambiguous_occurrence", key, finding, None)
            for finding in right:
                emit("unverified", "ambiguous_occurrence", key, None, finding)
            continue
        old, new = (left[0] if left else None), (right[0] if right else None)
        if observation_issue:
            emit("unverified", observation_issue, key, old, new)
            continue
        if old is not None and new is not None:
            if _multiple_versions(old, previous_inventory) or _multiple_versions(new, current_inventory):
                emit("unverified", "component_identity_unverified", key, old, new)
            else:
                emit("persistent", "observed_in_both_scans", key, old, new)
            continue

        finding = old if old is not None else new
        issue = issues[0] if issues else None
        if issue is None and finding.get("ecosystem") == "java":
            issue = java_issue
        if issue:
            emit("unverified", issue, key, old, new)
            continue
        counterpart_contexts = current_contexts if old is not None else previous_contexts
        if _component_context(finding) in counterpart_contexts:
            emit("unverified", "component_context_changed", key, old, new)
            continue
        if old is not None:
            comparable, reason = _absence(old, previous_inventory, current_inventory, current_unkeyed_index)
            emit("no_longer_detected" if comparable else "unverified", reason, key, old, None)
        else:
            comparable, reason = _absence(new, current_inventory, previous_inventory, previous_unkeyed_index)
            emit("newly_detected" if comparable else "unverified", reason, key, None, new)

    return {
        "schema_version": SCHEMA_VERSION,
        "asset_id": before["asset_id"],
        "scope": before.get("scope") if before.get("scope") == after.get("scope") else None,
        "baseline_scan_id": before["scan_id"],
        "follow_up_scan_id": after["scan_id"],
        "compatibility": {"status": "unverified" if issues else "comparable", "reasons": issues},
        "counts": counts,
        "results": results,
    }
