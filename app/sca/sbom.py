"""Offline validation for Trivy's CycloneDX JSON exports."""

import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Any

SCHEMA_ROOT = Path(__file__).with_name('schemas')
SUPPORTED_VERSIONS = frozenset({'1.6', '1.7'})
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
_JSON_BOOL = object()


class SBOMError(ValueError):
    """An invalid export or an unavailable local validator."""


def _unique_fields(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise SBOMError('CycloneDX export contains duplicate JSON fields.')
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise SBOMError('CycloneDX export contains a non-finite JSON number.')


def _finite_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _reject_constant(value)
    return number


def _json_key(value: Any) -> Any:
    """Hash JSON values with JSON Schema equality, including bool versus number."""
    if isinstance(value, dict):
        return frozenset((name, _json_key(item)) for name, item in value.items())
    if isinstance(value, list):
        return tuple(_json_key(item) for item in value)
    if isinstance(value, bool):
        return (_JSON_BOOL, value)
    return value


def _check_unique_items(validator: Any, enabled: bool, instance: Any, _schema: dict):
    """Check large component arrays without all-pairs comparisons between objects."""
    if enabled and validator.is_type(instance, 'array'):
        seen = set()
        for value in instance:
            key = _json_key(value)
            if key in seen:
                from jsonschema.exceptions import ValidationError

                yield ValidationError('CycloneDX array contains duplicate entries.')
                return
            seen.add(key)


@lru_cache(maxsize=len(SUPPORTED_VERSIONS))
def _validator(version: str) -> Any:
    try:
        from jsonschema import Draft7Validator
        from jsonschema.validators import extend
        from referencing import Registry, Resource
    except ImportError:
        raise SBOMError('Install the SCA requirements to validate CycloneDX exports.') from None

    root = SCHEMA_ROOT / version
    main_name = f'bom-{version}.schema.json'
    schema_names = [main_name, 'jsf-0.82.schema.json', 'spdx.schema.json']
    if version == '1.7':
        schema_names.append('cryptography-defs.schema.json')
    try:
        resources = {}
        for name in schema_names:
            schema = json.loads((root / name).read_text(encoding='utf-8'))
            if not isinstance(schema, dict) or schema.get('$id') != f'http://cyclonedx.org/schema/{name}':
                raise ValueError('Unexpected local schema identity.')
            resources[name] = schema
    except (OSError, ValueError):
        raise SBOMError('The local CycloneDX schema bundle is unavailable.') from None

    # Registry defaults to failing for references absent from the local bundle.
    registry = Registry().with_resources(
        (schema['$id'], Resource.from_contents(schema)) for schema in resources.values()
    )
    validator = extend(Draft7Validator, {'uniqueItems': _check_unique_items})
    return validator(
        resources[main_name],
        registry=registry,
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )


def _validate_dependency_graph(document: dict[str, Any]) -> None:
    # Dependency graph entries refer to local components or services.
    node_refs: set[str] = set()
    metadata = document.get('metadata', {})
    nodes = [*document.get('components', []), *document.get('services', [])]
    if 'component' in metadata:
        nodes.append(metadata['component'])
    tools = metadata.get('tools')
    if isinstance(tools, dict):
        nodes.extend(tools.get('components', []))
        nodes.extend(tools.get('services', []))
    while nodes:
        node = nodes.pop()
        ref = node.get('bom-ref')
        if ref is not None:
            if ref in node_refs:
                raise SBOMError('CycloneDX export contains duplicate component or service references.')
            node_refs.add(ref)
        nodes.extend(node.get('components', []))
        nodes.extend(node.get('services', []))

    owners: set[str] = set()
    for entry in document.get('dependencies', []):
        owner = entry['ref']
        if owner in owners:
            raise SBOMError('CycloneDX export defines a dependency graph entry more than once.')
        owners.add(owner)
        for ref in (owner, *entry.get('dependsOn', []), *entry.get('provides', [])):
            if ref not in node_refs:
                raise SBOMError('CycloneDX dependency graph contains an unresolved local reference.')


def validate_sbom(path: Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Load bounded JSON, validate its local schema and check dependency edges."""
    if max_bytes <= 0:
        raise SBOMError('The SBOM size limit must be positive.')
    try:
        with path.open('rb') as export:
            payload = export.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise SBOMError('CycloneDX export exceeds the configured size limit.')
        document = json.loads(
            payload.decode('utf-8'),
            object_pairs_hook=_unique_fields,
            parse_constant=_reject_constant,
            parse_float=_finite_number,
        )
    except SBOMError:
        raise
    except (OSError, ValueError, RecursionError):
        raise SBOMError('CycloneDX export could not be read as JSON.') from None

    if not isinstance(document, dict):
        raise SBOMError('CycloneDX export must contain a JSON object.')
    version = document.get('specVersion')
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        raise SBOMError('CycloneDX export uses an unsupported specification version.')
    schema_id = document.get('$schema')
    if '$schema' in document and schema_id not in (
        f'http://cyclonedx.org/schema/bom-{version}.schema.json',
        f'https://cyclonedx.org/schema/bom-{version}.schema.json',
    ):
        raise SBOMError('CycloneDX export names a different or untrusted schema.')
    try:
        if not _validator(version).is_valid(document):
            raise SBOMError('CycloneDX export failed validation against its local schema.')
    except RecursionError:
        raise SBOMError('CycloneDX export exceeds the supported nesting depth.') from None
    _validate_dependency_graph(document)
    return document
