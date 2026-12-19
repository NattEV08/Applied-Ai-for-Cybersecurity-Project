"""Parser contract tests using public Trivy output and labeled failure inputs."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from app.sca.coverage import build_coverage, detect_dependency, inspect_dependency
from app.sca.normalize import InvalidReport, parse_report


# Selected fields from the report Trivy 0.76.2 actually emitted for
# fixtures/target-repo on 2026-11-28. DB UpdatedAt: 2026-11-28T13:03:49Z.
# The report was captured with fs --scanners vuln --list-all-pkgs
# --offline-scan --skip-db-update --skip-java-db-update --format json.
# This is an excerpt covering one public advisory, not the complete scan.
PUBLIC_REPORT_EXCERPT = {
    "SchemaVersion": 2,
    "ArtifactType": "filesystem",
    "ArtifactName": "fixtures/target-repo",
    "Results": [{
        "Target": "requirements.txt",
        "Class": "lang-pkgs",
        "Type": "pip",
        "Packages": [{
            "Name": "Django",
            "Version": "2.2.0",
            "Identifier": {"PURL": "pkg:pypi/django@2.2.0"},
        }, {
            "Name": "urllib3",
            "Version": "1.25.8",
            "Identifier": {"PURL": "pkg:pypi/urllib3@1.25.8"},
        }],
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2019-14234",
            "VendorIDs": ["GHSA-6r97-cj55-9hrq"],
            "PkgName": "Django",
            "PkgIdentifier": {"PURL": "pkg:pypi/django@2.2.0"},
            "InstalledVersion": "2.2.0",
            "FixedVersion": "1.11.23, 2.1.11, 2.2.4",
            "Severity": "CRITICAL",
            "SeveritySource": "ghsa",
            "CVSS": {
                "ghsa": {
                    "V3Vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "V40Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                    "V3Score": 9.8,
                    "V40Score": 9.3,
                },
                "nvd": {"V2Score": 7.5, "V3Score": 9.8},
                "redhat": {"V3Score": 5.3},
            },
            "CweIDs": ["CWE-89"],
            "References": ["https://access.redhat.com/security/cve/CVE-2019-14234"],
            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2019-14234",
        }],
    }],
}


class TrivyNormalizationTests(unittest.TestCase):
    def _parse(self, document):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            return parse_report(
                path,
                scan_id="scan-one",
                asset_id="public-training-target",
                scanner_version="0.76.2",
                scanned_at="2026-11-28T15:04:14Z",
            )

    def test_public_report_preserves_advisory_and_cvss_provenance(self):
        document, findings = self._parse(PUBLIC_REPORT_EXCERPT)
        finding, = findings
        self.assertEqual(finding["finding_id"], "CVE-2019-14234")
        self.assertEqual(finding["cve_id"], finding["finding_id"])
        self.assertEqual(finding["advisory_aliases"], ["GHSA-6r97-cj55-9hrq"])
        self.assertEqual(finding["cvss_score"], 9.3)
        self.assertEqual(finding["cvss_source"], "ghsa")
        self.assertEqual(finding["cvss_version"], "4.0")
        self.assertEqual(len(finding["cvss_ratings"]), 5)
        self.assertEqual(finding["fixed_version"], "1.11.23, 2.1.11, 2.2.4")
        self.assertEqual(finding["references"], ["https://access.redhat.com/security/cve/CVE-2019-14234"])
        self.assertEqual(finding["scan_id"], "scan-one")
        self.assertTrue(finding["occurrence_key"])
        self.assertEqual(finding["evidence"], {"result_index": 0, "vulnerability_index": 0})

        candidates = [detect_dependency("requirements.txt")]
        coverage = build_coverage(candidates, document)
        self.assertEqual(coverage["status"], "adequate")
        self.assertEqual(coverage["component_count"], 2)
        self.assertEqual(coverage["files"][0]["components"][0]["identity"], finding["package_identity"])
        self.assertFalse(coverage["files"][0]["inventory_complete"])

    def test_versionless_first_party_root_does_not_reduce_dependency_coverage(self):
        report = copy.deepcopy(PUBLIC_REPORT_EXCERPT)
        # The Go analyzer can represent the first-party module as a versionless root.
        result = report["Results"][0]
        result.clear()
        result.update(Target="go.mod", Type="gomod", Packages=[
            {"Name": "local-project", "Relationship": "root"},
            {"Name": "example.org/library", "Version": "v1.0.0"},
        ])
        document, findings = self._parse(report)
        coverage = build_coverage([detect_dependency("go.mod")], document)
        self.assertEqual(findings, [])
        self.assertEqual(coverage["status"], "adequate")
        self.assertEqual(coverage["component_count"], 1)
        self.assertEqual(len(document["Results"][0]["Packages"]), 2)

    def test_missing_optional_fields_remain_unknown(self):
        # Remove fields from the genuine excerpt to exercise its optional shape.
        report = copy.deepcopy(PUBLIC_REPORT_EXCERPT)
        item = report["Results"][0]["Vulnerabilities"][0]
        for key in ("CVSS", "FixedVersion", "References"):
            del item[key]
        _, findings = self._parse(report)
        finding, = findings
        self.assertIsNone(finding["fixed_version"])
        self.assertIsNone(finding["cvss_score"])
        self.assertIsNone(finding["cvss_source"])
        self.assertEqual(finding["references"], [])

    def test_omitted_results_does_not_claim_clean_coverage(self):
        report = copy.deepcopy(PUBLIC_REPORT_EXCERPT)
        del report["Results"]
        document, findings = self._parse(report)
        self.assertEqual(findings, [])
        candidates = [detect_dependency("requirements.txt")]
        coverage = build_coverage(candidates, document)
        self.assertEqual(coverage["status"], "unknown")
        self.assertEqual(coverage["files"][0]["status"], "not_confirmed")
        self.assertIsNone(coverage["component_count"])

    def test_invalid_report_shapes_are_rejected(self):
        for invalid in ({}, [], {"SchemaVersion": True}, {"SchemaVersion": 2, "Results": []}):
            with self.subTest(invalid=invalid), self.assertRaises(InvalidReport):
                self._parse(invalid)
        for malformed_result in (False, {}, 7, [{}]):
            report = {**PUBLIC_REPORT_EXCERPT, "Results": malformed_result}
            with self.subTest(results=malformed_result), self.assertRaises(InvalidReport):
                self._parse(report)

    def test_unsafe_result_target_is_not_normalized_as_a_file(self):
        for target in ("/private/source.txt", "C:\\outside\\requirements.txt", "../requirements.txt"):
            report = copy.deepcopy(PUBLIC_REPORT_EXCERPT)
            report["Results"][0]["Target"] = target
            with self.subTest(target=target):
                _, findings = self._parse(report)
                self.assertIsNone(findings[0]["file_path"])
                self.assertIsNone(findings[0]["occurrence_key"])

    def test_duplicate_scanner_occurrences_are_marked_ambiguous(self):
        report = copy.deepcopy(PUBLIC_REPORT_EXCERPT)
        records = report["Results"][0]["Vulnerabilities"]
        records.append(copy.deepcopy(records[0]))
        _, findings = self._parse(report)
        self.assertEqual([finding["occurrence_key"] for finding in findings], [None, None])

    def test_discovery_keeps_ecosystems_separate_from_assessment(self):
        manifests = {
            "python/requirements.txt": "python",
            "js/package-lock.json": "javascript",
            "jar/pom.xml": "java",
            "gocode/go.mod": "go",
            "php/composer.lock": "php",
            "ruby/Gemfile.lock": "ruby",
            "rust/Cargo.lock": "rust",
            ".NET/packages.lock.json": "dotnet",
        }
        candidates = []
        for path, ecosystem in manifests.items():
            with self.subTest(path=path):
                record = detect_dependency(path)
                self.assertEqual(record["ecosystem"], ecosystem)
                self.assertEqual(record["support"], "candidate")
                candidates.append(record)

        coverage = build_coverage(candidates, PUBLIC_REPORT_EXCERPT)
        self.assertEqual(coverage["status"], "unknown")
        self.assertEqual(coverage["scanned_ecosystems"], ["python"])
        self.assertEqual(coverage["detected_ecosystems"], sorted(manifests.values()))

    def test_unsupported_manifest_does_not_imply_successful_scan(self):
        report = {key: value for key, value in PUBLIC_REPORT_EXCERPT.items() if key != "Results"}
        coverage = build_coverage([detect_dependency("package.json")], report)
        self.assertEqual(coverage["status"], "unsupported")
        self.assertEqual(coverage["files"][0]["status"], "unsupported")
        self.assertEqual(coverage["scanned_ecosystems"], [])

    def test_mixed_requirements_cannot_claim_full_file_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "requirements.txt"
            for extra in ("requests>=2", "-r secondary.txt", "tomli==2.0.0; python_version < '3.11'"):
                with self.subTest(extra=extra):
                    candidate = detect_dependency("requirements.txt")
                    target.write_text(f"Django==2.2.0\nurllib3==1.25.8\n{extra}\n", encoding="utf-8")
                    inspect_dependency(candidate, target)
                    coverage = build_coverage([candidate], PUBLIC_REPORT_EXCERPT)
                    self.assertEqual(coverage["status"], "partial")
                    self.assertEqual(coverage["files"][0]["status"], "not_confirmed")
                    self.assertEqual(coverage["files"][0]["component_count"], 2)

    def test_simple_pins_and_comments_are_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "requirements.txt"
            target.write_text("# Test pins\n\nDjango==2.2.0  # note\nurllib3 == 1.25.8\n", encoding="utf-8")
            candidate = detect_dependency("requirements.txt")
            inspect_dependency(candidate, target)
        self.assertNotIn("input_limitation", candidate)
        self.assertEqual(candidate["expected_pins"], 2)
        self.assertEqual(build_coverage([candidate], PUBLIC_REPORT_EXCERPT)["status"], "adequate")


if __name__ == "__main__":
    unittest.main()
