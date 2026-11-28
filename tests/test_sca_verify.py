"""Contract tests for comparison; local inventory inputs contain no advisories."""

from copy import deepcopy
import unittest

from app.sca.verify import _absence, _inventory, compare


def _inventory_file(*versions: str, complete: bool = False) -> dict:
    return {
        "path": "requirements.txt",
        "ecosystem": "python",
        "status": "assessed",
        "inventory_complete": complete,
        "component_count": len(versions),
        "components": [{"identity": "pkg:pypi/example", "installed_version": version} for version in versions],
    }


def _scan(scan_id: str, *files: dict) -> dict:
    return {
        "asset_id": "asset",
        "scope": "project",
        "scan_id": scan_id,
        "status": "succeeded",
        "scanner": {
            "version": "test-build",
            "databases": {
                "vulnerability": {"version": 2, "updated_at": "2026-01-01T00:00:00Z", "sha256": "1" * 64},
                "java": None,
            },
            "options": {"scanners": ["vuln"], "offline_scan": True},
        },
        "coverage": {"status": "adequate", "files": list(files)},
        "findings": [],
    }


class CoverageComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.baseline = _scan("before", _inventory_file("1.0"))
        self.follow_up = deepcopy(self.baseline)
        self.follow_up["scan_id"] = "after"

    def test_compatible_evidence_with_no_findings(self) -> None:
        result = compare(self.baseline, self.follow_up)
        self.assertEqual(result["compatibility"], {"status": "comparable", "reasons": []})
        self.assertEqual(result["baseline_scan_id"], "before")
        self.assertEqual(result["follow_up_scan_id"], "after")
        self.assertEqual(result["results"], [])

    def test_rejects_other_assets_and_identical_scan_ids(self) -> None:
        with self.assertRaisesRegex(ValueError, "distinct scans"):
            compare(self.baseline, self.baseline)
        self.follow_up["asset_id"] = "other"
        with self.assertRaisesRegex(ValueError, "same asset"):
            compare(self.baseline, self.follow_up)

    def test_differing_configuration_scope_and_incomplete_execution(self) -> None:
        self.follow_up["scope"] = "separate-project"
        self.follow_up["status"] = "timed_out"
        self.follow_up["scanner"]["options"]["offline_scan"] = False
        result = compare(self.baseline, self.follow_up)
        self.assertEqual(result["compatibility"]["status"], "unverified")
        self.assertEqual(
            set(result["compatibility"]["reasons"]),
            {"scan_scope_mismatch", "execution_incomplete", "scanner_options_changed"},
        )

    def test_database_download_time_does_not_change_fingerprint(self) -> None:
        database = self.follow_up["scanner"]["databases"]["vulnerability"]
        database["downloaded_at"] = "2026-01-02T00:00:00Z"
        self.assertEqual(compare(self.baseline, self.follow_up)["compatibility"]["status"], "comparable")
        database["sha256"] = "2" * 64
        self.assertIn("vulnerability_database_changed", compare(self.baseline, self.follow_up)["compatibility"]["reasons"])
        database.pop("sha256")
        self.assertIn("vulnerability_database_unavailable", compare(self.baseline, self.follow_up)["compatibility"]["reasons"])

    def test_inventory_must_match_file_scope_and_inventory_count(self) -> None:
        file = self.follow_up["coverage"]["files"][0]
        for field, value in (("component_count", 99), ("path", "other/requirements.txt")):
            with self.subTest(field=field):
                original = file[field]
                file[field] = value
                result = compare(self.baseline, self.follow_up)
                self.assertIn("dependency_coverage_unverified", result["compatibility"]["reasons"])
                file[field] = original

    def test_java_only_scope_checks_java_database(self) -> None:
        for record in (self.baseline, self.follow_up):
            file = record["coverage"]["files"][0]
            file.update(path="gradle.lockfile", ecosystem="java")
        result = compare(self.baseline, self.follow_up)
        self.assertEqual(result["compatibility"], {"status": "unverified", "reasons": ["java_database_unavailable"]})


class ComponentCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        # This is package context only, with no advisory, severity or occurrence ID.
        self.context = {
            "file_path": "requirements.txt",
            "ecosystem": "python",
            "package_identity": "pkg:pypi/example",
            "installed_version": "1.0",
        }
        self.original = _inventory(_scan("before", _inventory_file("1.0")))

    def test_version_change_is_supported_by_observed_inventory(self) -> None:
        updated = _inventory(_scan("after", _inventory_file("2.0")))
        self.assertEqual(_absence(self.context, self.original, updated, {}), (True, "component_version_differs"))

    def test_parallel_versions_are_ambiguous(self) -> None:
        updated = _inventory(_scan("after", _inventory_file("1.0", "2.0")))
        self.assertEqual(_absence(self.context, self.original, updated, {}), (False, "component_identity_unverified"))

    def test_package_absence_requires_independent_inventory_completeness(self) -> None:
        partial = _inventory(_scan("after", _inventory_file()))
        self.assertEqual(_absence(self.context, self.original, partial, {}), (False, "component_absence_unverified"))
        complete = _inventory(_scan("after", _inventory_file(complete=True)))
        self.assertEqual(
            _absence(self.context, self.original, complete, {}), (True, "component_absent_from_compared_inventory")
        )

    def test_unconfirmed_counterpart_file_blocks_comparison(self) -> None:
        file = _inventory_file("2.0")
        file["status"] = "not_confirmed"
        updated = _inventory(_scan("after", file))
        self.assertEqual(_absence(self.context, self.original, updated, {}), (False, "dependency_coverage_unverified"))


if __name__ == "__main__":
    unittest.main()
