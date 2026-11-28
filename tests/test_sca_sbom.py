import json
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path

from app.sca.sbom import SBOMError, validate_sbom


@unittest.skipUnless(
    all(
        find_spec(module) is not None
        for module in ('jsonschema', 'rfc3339_validator', 'rfc3986_validator', 'rfc3987_syntax')
    ),
    'CycloneDX tests require requirements-sca.txt',
)
class CycloneDXTests(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.path = Path(temp_dir.name) / 'bom.json'

    def write_document(self, version='1.7', **fields):
        document = {'bomFormat': 'CycloneDX', 'specVersion': version, **fields}
        self.path.write_text(json.dumps(document), encoding='utf-8')
        return document

    def test_schema_versions_and_local_spdx_resolution(self):
        component = {
            'type': 'library',
            'name': 'urllib3',
            'version': '1.26.20',
            'bom-ref': 'dependency',
            'purl': 'pkg:pypi/urllib3@1.26.20',
            'licenses': [{'license': {'id': 'MIT'}}],
        }
        for version in ('1.6', '1.7'):
            with self.subTest(version=version):
                expected = self.write_document(
                    version=version,
                    metadata={'component': {
                        'type': 'application',
                        'name': 'repository',
                        'bom-ref': 'root',
                    }},
                    components=[component],
                    dependencies=[
                        {'ref': 'root', 'dependsOn': ['dependency']},
                        {'ref': 'dependency'},
                    ],
                )
                self.assertEqual(validate_sbom(self.path), expected)

    def test_invalid_schema_value_is_rejected(self):
        self.write_document(components=[{'name': 'urllib3'}])
        with self.assertRaisesRegex(SBOMError, 'failed validation'):
            validate_sbom(self.path)

    def test_invalid_timestamp_format_is_rejected(self):
        self.write_document(metadata={'timestamp': '2025-13-09T10:15:03Z'})
        with self.assertRaisesRegex(SBOMError, 'failed validation'):
            validate_sbom(self.path)

    def test_unresolved_dependency_is_rejected(self):
        self.write_document(
            components=[{'type': 'library', 'name': 'urllib3', 'bom-ref': 'dependency'}],
            dependencies=[{'ref': 'dependency', 'dependsOn': ['missing']}],
        )
        with self.assertRaisesRegex(SBOMError, 'unresolved local reference'):
            validate_sbom(self.path)

    def test_duplicate_component_references_are_rejected(self):
        self.write_document(components=[
            {'type': 'library', 'name': 'urllib3', 'bom-ref': 'dependency'},
            {'type': 'library', 'name': 'requests', 'bom-ref': 'dependency'},
        ])
        with self.assertRaisesRegex(SBOMError, 'duplicate component'):
            validate_sbom(self.path)

    def test_duplicate_component_values_are_rejected(self):
        component = {'type': 'library', 'name': 'urllib3'}
        self.write_document(components=[component, component])
        with self.assertRaisesRegex(SBOMError, 'failed validation'):
            validate_sbom(self.path)

    def test_unsupported_version_and_untrusted_schema_are_rejected(self):
        self.write_document(version='9.0')
        with self.assertRaisesRegex(SBOMError, 'unsupported specification'):
            validate_sbom(self.path)
        self.write_document(**{'$schema': 'https://example.invalid/bom.schema.json'})
        with self.assertRaisesRegex(SBOMError, 'untrusted schema'):
            validate_sbom(self.path)

    def test_nonstandard_json_and_oversized_exports_are_rejected(self):
        self.path.write_text('{"bomFormat":"CycloneDX","bomFormat":"other"}', encoding='utf-8')
        with self.assertRaisesRegex(SBOMError, 'duplicate JSON'):
            validate_sbom(self.path)
        self.path.write_text('{"number":1e9999}', encoding='utf-8')
        with self.assertRaisesRegex(SBOMError, 'non-finite JSON'):
            validate_sbom(self.path)
        with self.assertRaisesRegex(SBOMError, 'size limit'):
            validate_sbom(self.path, max_bytes=8)
