import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.sca import ScanConfig, ScanRequest, load_result, scan
from app.sca.evidence import EvidenceError, publish
from app.sca.trivy import TrivyError
from app.sca.workspace import TargetError, approved_target, snapshot


class LocalWorkspaceTests(unittest.TestCase):
    def test_rejects_traversal_and_outside_paths(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "root"
            root.mkdir()
            for target in (base, root / "..", base / "other"):
                with self.subTest(target=target), self.assertRaises(TargetError):
                    approved_target(target, root)

    def test_rejects_symlinks_in_target_and_snapshot(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            target = base / "target"
            target.mkdir()
            alias = target / "alias"
            try:
                alias.symlink_to(base, target_is_directory=True)
            except (NotImplementedError, OSError):
                self.skipTest("Symlink creation unavailable")
            with self.assertRaises(TargetError):
                approved_target(alias, target)
            with self.assertRaises(TargetError):
                snapshot(target, base / "snapshot", max_entries=5, max_bytes=1024)

    def test_rejects_hardlinks(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            outside = base / "outside"
            outside.write_text("private", encoding="utf-8")
            target = base / "target"
            target.mkdir()
            try:
                os.link(outside, target / "file")
            except (NotImplementedError, OSError):
                self.skipTest("Hard links unavailable")
            with self.assertRaises(TargetError):
                snapshot(target, base / "snapshot", max_entries=10, max_bytes=1024)

    def test_bounds_bytes_and_total_tree_entries(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            target = base / "target"
            target.mkdir()
            (target / "file").write_bytes(b"12345")
            (target / "empty").mkdir()
            with self.assertRaisesRegex(TargetError, "byte limit"):
                snapshot(target, base / "size", max_entries=2, max_bytes=4)
            with self.assertRaisesRegex(TargetError, "entry limit"):
                snapshot(target, base / "entries", max_entries=1, max_bytes=1024)


class ScanServiceTests(unittest.TestCase):
    def test_unavailable_scanner_is_persisted_without_claiming_coverage(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            target = base / "target"
            target.mkdir()
            (target / "requirements.txt").write_text("", encoding="utf-8")
            config = ScanConfig(target, base / "state", base / "cache")
            with patch("app.sca.service.run_scan", side_effect=TrivyError("unavailable", "Trivy unavailable.")):
                result = scan(ScanRequest("AST-ECOM", target), config)
            self.assertEqual(result["status"], "unavailable")
            self.assertEqual(result["coverage"]["status"], "unknown")
            self.assertFalse(result["findings"])
            self.assertEqual(load_result(config.state_dir, result["scan_id"]), result)
            path = config.state_dir / "runs" / result["scan_id"] / "result.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(EvidenceError, "digest"):
                load_result(config.state_dir, result["scan_id"])

    def test_modified_artifact_is_rejected(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            artifact = base / "source"
            artifact.write_bytes(b"schema")
            identifier = "d0e3919d-461c-4c3f-81d3-d474088db579"
            record = {"schema_version": 1, "scan_id": identifier}
            publish(base / "state", record, {"trivy.json": artifact}, 1024)
            self.assertEqual(load_result(base / "state", identifier), record)
            stored = base / "state" / "runs" / identifier / "trivy.json"
            stored.write_bytes(b"broken")
            with self.assertRaisesRegex(EvidenceError, "digest"):
                load_result(base / "state", identifier)

    def test_disallows_evidence_path_traversal(self):
        with TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EvidenceError, "UUID"):
                load_result(Path(directory), "../../secret")
