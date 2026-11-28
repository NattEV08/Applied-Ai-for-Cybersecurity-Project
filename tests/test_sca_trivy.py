"""Scanner execution tests using harmless processes and format/error inputs."""

import hashlib
import json
import os
import shutil
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.sca import trivy


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.output = self.directory / "test-output.json"

    def capture(self, program, *, timeout=5, limit=1024):
        command = [sys.executable, "-c", program]
        trivy._capture(command, self.output, self.directory, time.monotonic() + timeout, limit)

    def test_child_environment_and_working_directory_are_isolated(self):
        with patch.dict(os.environ, {"TRIVY_CONFIG": "untrusted-config", "GITHUB_TOKEN": "sample-secret"}):
            self.capture(
                "import json,os; print(json.dumps([os.getcwd(), "
                "os.getenv('GITHUB_TOKEN'), os.getenv('TRIVY_CONFIG')]))"
            )
        cwd, credential, config = json.loads(self.output.read_text())
        self.assertEqual(Path(cwd).resolve(), self.directory.resolve())
        self.assertIsNone(credential)
        self.assertIsNone(config)

    def test_output_limit_removes_partial_artifact(self):
        with self.assertRaises(trivy.TrivyError) as error:
            self.capture("print('x' * 8192)", limit=1024)
        self.assertEqual(error.exception.code, "output_limit")
        self.assertFalse(self.output.exists())

    def test_timeout_removes_partial_artifact(self):
        with self.assertRaises(trivy.TrivyError) as error:
            self.capture("import time; time.sleep(30)", timeout=0.1)
        self.assertEqual(error.exception.code, "timed_out")
        self.assertFalse(self.output.exists())

    def test_exit_failure_does_not_include_child_stderr(self):
        with self.assertRaises(trivy.TrivyError) as error:
            self.capture("import sys; print('private/file.name', file=sys.stderr); sys.exit(1)")
        self.assertEqual(error.exception.code, "scanner_failed")
        self.assertNotIn("private", str(error.exception))
        self.assertFalse(self.output.exists())

    def test_exclusive_output_does_not_overwrite_existing_artifact(self):
        self.output.write_bytes(b"prior bytes")
        with self.assertRaises(trivy.TrivyError) as error:
            self.capture("print('new bytes')")
        self.assertEqual(error.exception.code, "scanner_failed")
        self.assertEqual(self.output.read_bytes(), b"prior bytes")


class TrivyExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.target = self.directory / "target"
        self.work = self.directory / "work"
        self.cache = self.directory / "cache"
        self.db = self.cache / "db" / "trivy.db"
        for path in (self.target, self.work, self.db.parent):
            path.mkdir(parents=True)
        self.db.write_bytes(b"provenance test bytes")
        self.calls = []

    def run_scan(self, **overrides):
        config = {
            "executable": Path(sys.executable).resolve(),
            "timeout_seconds": 5,
            "max_output_bytes": 4096,
            **overrides,
        }
        return trivy.run_scan(self.target, self.work, self.cache, **config)

    def capture_stub(self, command, output, cwd, deadline, limit, *, version_probe=False):
        self.calls.append((command, output, cwd))
        if version_probe:
            document = {
                "Version": "0.76.2",
                "VulnerabilityDB": {
                    "Version": 2,
                    "UpdatedAt": "2026-11-27T00:00:00Z",
                    "NextUpdate": "2026-11-29T00:00:00Z",
                },
            }
        elif output.name == "trivy.json":
            document = {"SchemaVersion": 2}
        else:
            document = {"bomFormat": "CycloneDX"}
        output.write_text(json.dumps(document), encoding="utf-8")

    def test_offline_scan_records_db_identity_and_controls(self):
        with patch.object(trivy, "_capture", side_effect=self.capture_stub):
            result = self.run_scan()
        self.assertEqual(result.scanner_version, "0.76.2")
        self.assertEqual(result.databases["vulnerability"]["sha256"], hashlib.sha256(self.db.read_bytes()).hexdigest())
        self.assertIsNone(result.databases["java"])
        self.assertTrue(result.report.is_file())
        self.assertTrue(result.sbom.is_file())
        self.assertTrue(result.options["offline_scan"])
        for command, _, cwd in self.calls:
            self.assertIn("--config=", command)
            self.assertTrue(cwd.is_relative_to(self.work))
        for command, _, _ in self.calls[1:]:
            self.assertEqual(command[-2:], ["--", str(self.target)])
            for flag in (
                "--ignorefile=", "--offline-scan", "--skip-db-update", "--skip-java-db-update",
                "--skip-check-update", "--skip-version-check", "--disable-telemetry",
            ):
                self.assertIn(flag, command)
        self.assertIn("--scanners=vuln", self.calls[1][0])
        self.assertIn("--scanners=", self.calls[2][0])

    def test_executable_inside_uploaded_root_is_rejected(self):
        original_root = self.directory / "uploads"
        original_root.mkdir()
        untrusted = original_root / "trivy.exe"
        shutil.copyfile(sys.executable, untrusted)
        untrusted.chmod(0o700)
        with self.assertRaises(trivy.TrivyError) as error:
            self.run_scan(executable=untrusted, forbidden_roots=(original_root,))
        self.assertEqual(error.exception.code, "unavailable")

    def test_automatic_lookup_skips_forbidden_and_relative_path_entries(self):
        independent_tools = self.directory / "tools"
        independent_tools.mkdir()
        executable_name = "trivy.exe" if os.name == "nt" else "trivy"
        for directory in (self.target, independent_tools):
            binary = directory / executable_name
            shutil.copyfile(sys.executable, binary)
            binary.chmod(0o700)
        search_path = os.pathsep.join((str(self.target), ".", str(independent_tools)))
        with patch.dict(os.environ, {"PATH": search_path}):
            found = trivy._find_executable(None, (self.target,))
        self.assertEqual(found, independent_tools / executable_name)

    def test_missing_vulnerability_database_is_unavailable(self):
        self.db.unlink()
        with patch.object(trivy, "_capture", side_effect=self.capture_stub):
            with self.assertRaises(trivy.TrivyError) as error:
                self.run_scan()
        self.assertEqual(error.exception.code, "unavailable")
        self.assertEqual(len(self.calls), 1)

    def test_changed_database_cannot_produce_a_comparable_scan(self):
        def capture_and_change_cache(*args, **kwargs):
            self.capture_stub(*args, **kwargs)
            if args[1].name == "cyclonedx.json":
                self.db.write_bytes(b"changed cache content")
        with patch.object(trivy, "_capture", side_effect=capture_and_change_cache):
            with self.assertRaises(trivy.TrivyError) as error:
                self.run_scan()
        self.assertEqual(error.exception.code, "scanner_failed")

    def test_malformed_report_is_invalid_output(self):
        def malformed_report(*args, **kwargs):
            self.capture_stub(*args, **kwargs)
            if args[1].name == "trivy.json":
                args[1].write_bytes(b"{incomplete")
        with patch.object(trivy, "_capture", side_effect=malformed_report):
            with self.assertRaises(trivy.TrivyError) as error:
                self.run_scan()
        self.assertEqual(error.exception.code, "invalid_output")

    def test_failed_sbom_export_preserves_successful_json(self):
        def fail_sbom(*args, **kwargs):
            if args[1].name == "cyclonedx.json":
                raise trivy.TrivyError("output_limit", "SBOM output exceeded limit.")
            self.capture_stub(*args, **kwargs)
        with patch.object(trivy, "_capture", side_effect=fail_sbom):
            result = self.run_scan()
        self.assertTrue(result.report.is_file())
        self.assertIsNone(result.sbom)
        self.assertEqual(result.sbom_error, "output_limit")


if __name__ == "__main__":
    unittest.main()
