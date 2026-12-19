"""Separate candidate discovery from observed dependency assessment."""

import re
from pathlib import Path, PurePosixPath

from .normalize import ECOSYSTEMS, inventory_components, relative_path


# These names are discovery hints. Only a matching result from the installed
# version of Trivy can confirm that a specific dependency file was assessed.
CANDIDATES = {
    "requirements.txt": ("python", "pip"),
    "pipfile.lock": ("python", "pipenv"),
    "poetry.lock": ("python", "poetry"),
    "uv.lock": ("python", "uv"),
    "pylock.toml": ("python", "pylock"),
    "package-lock.json": ("javascript", "npm"),
    "yarn.lock": ("javascript", "yarn"),
    "pnpm-lock.yaml": ("javascript", "pnpm"),
    "bun.lock": ("javascript", "bun"),
    "pom.xml": ("java", "pom"),
    "go.mod": ("go", "gomod"),
    "composer.lock": ("php", "composer"),
    "gemfile.lock": ("ruby", "bundler"),
    "cargo.lock": ("rust", "cargo"),
    "packages.lock.json": ("dotnet", "nuget"),
    "packages.config": ("dotnet", "nuget"),
}
SUFFIXES = {
    "gradle.lockfile": ("java", "gradle"),
    ".sbt.lock": ("java", "sbt"),
    ".jar": ("java", "jar"),
    ".war": ("java", "jar"),
    ".ear": ("java", "jar"),
    ".par": ("java", "jar"),
    ".deps.json": ("dotnet", "dotnet-core"),
    "packages.props": ("dotnet", "packages-props"),
}
COMPANIONS = {
    "pyproject.toml": ("python", ("poetry", "uv", "pylock")),
    "pipfile": ("python", ("pipenv",)),
    "package.json": ("javascript", ("npm", "yarn", "pnpm", "bun")),
    "build.gradle": ("java", ("gradle",)),
    "build.gradle.kts": ("java", ("gradle",)),
    "build.sbt": ("java", ("sbt",)),
    "go.sum": ("go", ("gomod",)),
    "composer.json": ("php", ("composer",)),
    "gemfile": ("ruby", ("bundler",)),
    "cargo.toml": ("rust", ("cargo",)),
}
OTHER_MANIFESTS = {
    "bun.lockb": "javascript",
    "setup.py": "python",
    "setup.cfg": "python",
    "go.work": "go",
}
LIMITATIONS = {
    "pip": "pip coverage applies to versions explicitly resolved from the requirements file",
    "pom": "Offline Maven analysis may omit dependencies that need repository metadata",
}
MAX_REQUIREMENTS_INSPECTION_BYTES = 1024 * 1024
EXACT_REQUIREMENT = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?[ \t]*==[ \t]*"
    r"(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?"
    r"(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?"
)


def detect_dependency(path: str) -> dict | None:
    """Identify a candidate dependency file or a manifest needing a companion."""
    normalized = relative_path(path)
    if normalized is None:
        return None
    name = PurePosixPath(normalized).name.lower()
    entry = CANDIDATES.get(name)
    if entry is None:
        entry = next((value for suffix, value in SUFFIXES.items() if name.endswith(suffix)), None)
    if entry is None and name.startswith("pylock.") and name.endswith(".toml"):
        entry = ("python", "pylock")
    if entry is not None:
        ecosystem, analyzer = entry
        return {
            "path": normalized,
            "ecosystem": ecosystem,
            "analyzer": analyzer,
            "support": "candidate",
        }

    companion = COMPANIONS.get(name)
    if companion is not None:
        ecosystem, analyzers = companion
        return {
            "path": normalized,
            "ecosystem": ecosystem,
            "support": "unsupported",
            "companion_analyzers": list(analyzers),
            "reason": "Use a supported dependency file to confirm this manifest's coverage",
        }

    ecosystem = OTHER_MANIFESTS.get(name)
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        ecosystem = "dotnet"
    if name.startswith("requirements-") and name.endswith(".txt"):
        ecosystem = "python"
    if ecosystem is not None:
        return {
            "path": normalized,
            "ecosystem": ecosystem,
            "support": "unsupported",
            "reason": "This manifest is outside the supported scanner inputs",
        }
    return None


def inspect_dependency(candidate: dict, path: Path) -> None:
    """Flag requirements that the static scanner might silently skip."""
    if candidate.get("analyzer") != "pip":
        return
    try:
        with path.open("rb") as manifest:
            payload = manifest.read(MAX_REQUIREMENTS_INSPECTION_BYTES + 1)
        if len(payload) > MAX_REQUIREMENTS_INSPECTION_BYTES:
            candidate["input_limitation"] = "Requirements file exceeds the inspection byte limit"
            return
        requirements = payload.decode("utf-8")
    except (OSError, UnicodeError):
        candidate["input_limitation"] = "Requirements file could not be inspected as UTF-8"
        return

    expected_pins = 0
    for raw in requirements.split("\n"):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        declaration = re.split(r"[ \t]+#", line, maxsplit=1)[0]
        if EXACT_REQUIREMENT.fullmatch(declaration) is None:
            candidate["input_limitation"] = (
                "Requirements file includes declarations outside simple exact pins"
            )
            return
        expected_pins += 1
    candidate["expected_pins"] = expected_pins


def _sbom_component_count(sbom: dict) -> int:
    pending = list(sbom.get("components", []))
    count = 0
    while pending:
        component = pending.pop()
        # Trivy represents dependency files as synthetic application components.
        is_result_wrapper = any(
            item.get("name") == "aquasecurity:trivy:Class"
            for item in component.get("properties", [])
        )
        if not is_result_wrapper:
            count += 1
        pending.extend(component.get("components", []))
    return count


def _associate_companions(files: list[dict]) -> None:
    assessed: dict[tuple[PurePosixPath, str], list[str]] = {}
    for record in files:
        if record["status"] == "assessed":
            directory = PurePosixPath(record["path"]).parent
            assessed.setdefault((directory, record["analyzer"]), []).append(record["path"])
    for record in files:
        directory = PurePosixPath(record["path"]).parent
        companions = record.get("companion_analyzers", ())
        matching_paths = sorted(
            path for analyzer in companions for path in assessed.get((directory, analyzer), [])
        )
        if matching_paths:
            record["companion_paths"] = matching_paths
            record["reason"] = "Associated dependency file assessed separately"


def build_coverage(candidates: list[dict], document: dict, sbom: dict | None = None) -> dict:
    """Summarize coverage using validated Trivy JSON and optional valid CycloneDX."""
    group_inventory: dict[tuple[str, str], list[list[dict]]] = {}
    reported_inventory_count = None
    for result in document.get("Results") or []:
        analyzer = result.get("Type")
        ecosystem = ECOSYSTEMS.get(analyzer)
        path = relative_path(result.get("Target"))
        inventory = inventory_components(result, ecosystem)
        if "Packages" in result and result["Packages"] is not None:
            reported_inventory_count = (reported_inventory_count or 0) + len(inventory)
        if path and ecosystem:
            group_inventory.setdefault((path, analyzer), []).append(inventory)

    files = []
    for candidate in sorted(candidates, key=lambda item: item["path"]):
        record = {
            **candidate,
            "components": [],
            "component_count": None,
            # Scanner inventory can omit declarations that an analyzer could
            # not resolve. An absent package alone cannot prove its removal.
            "inventory_complete": False,
        }
        files.append(record)
        if candidate["support"] != "candidate":
            record["status"] = "unsupported"
            continue
        groups = group_inventory.get((candidate["path"], candidate["analyzer"]), [])
        components = [component for group in groups for component in group]
        if groups:
            record.update(components=components, component_count=len(components))
        if candidate.get("input_limitation"):
            record.update(status="not_confirmed", reason=candidate["input_limitation"])
        elif not groups or not all(groups):
            record.update(status="not_confirmed", reason="Trivy did not report a usable package inventory")
        elif "expected_pins" in candidate and len(components) != candidate["expected_pins"]:
            record.update(
                status="not_confirmed",
                reason="The declared pin count differs from the Trivy package inventory count",
            )
        elif any(not item["identity"] or not item["installed_version"] for item in components):
            record.update(
                status="not_confirmed",
                reason="Trivy inventory contains unresolved package versions or identities",
            )
        elif candidate["analyzer"] == "pom":
            record.update(status="not_confirmed", reason=LIMITATIONS["pom"])
        else:
            record["status"] = "assessed"
            if candidate["analyzer"] in LIMITATIONS:
                record["note"] = LIMITATIONS[candidate["analyzer"]]

    _associate_companions(files)
    assessed_count = sum(item["status"] == "assessed" for item in files)
    incomplete = [
        item for item in files
        if item["status"] != "assessed" and "companion_paths" not in item
    ]
    if assessed_count:
        status = "partial" if incomplete else "adequate"
    elif any(
        component["identity"] and component["installed_version"]
        for item in files for component in item["components"]
    ):
        status = "partial"
    elif files and all(item["status"] == "unsupported" for item in files):
        status = "unsupported"
    else:
        status = "unknown"
    limitations = {"Coverage is limited to the selected Trivy analyzers and resolved static dependencies"}
    if not files:
        limitations.add("No recognized dependency manifests or lockfiles were detected")
    limitations.update(item["reason"] for item in incomplete)
    limitations.update(item["note"] for item in files if "note" in item)
    detected_ecosystems = {item["ecosystem"] for item in files}
    scanned_ecosystems = {ECOSYSTEMS[analyzer] for _, analyzer in group_inventory}
    return {
        "status": status,
        "files": files,
        "detected_ecosystems": sorted(detected_ecosystems),
        "scanned_ecosystems": sorted(scanned_ecosystems),
        "component_count": reported_inventory_count if reported_inventory_count is not None else (
            _sbom_component_count(sbom) if sbom is not None else None
        ),
        "component_count_source": "trivy_packages" if reported_inventory_count is not None else (
            "cyclonedx" if sbom is not None else None
        ),
        "limitations": sorted(limitations),
    }
