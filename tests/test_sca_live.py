"""Opt-in Linux or Windows integration test using a real installed Trivy and DB."""

import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from app.sca import ScanConfig, ScanRequest, compare, load_result, scan

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    os.environ.get("SCA_TEST_TRIVY") and os.environ.get("SCA_TEST_TRIVY_CACHE"),
    "Requires a trusted Trivy binary and pre-provisioned database",
)
class LiveTrivyTests(unittest.TestCase):
    def test_assess_and_compare_real_python_dependency_snapshots(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            staged = root / "staged"
            baseline_target = staged / "baseline"
            follow_up_target = staged / "follow-up"
            baseline_target.mkdir(parents=True)
            follow_up_target.mkdir()
            shutil.copyfile(ROOT / "fixtures/target-repo/requirements.txt", baseline_target / "requirements.txt")
            (follow_up_target / "requirements.txt").write_text(
                "Django==5.2.14\nurllib3==2.7.0\n", encoding="utf-8"
            )
            config = ScanConfig(
                staged, root / "private", Path(os.environ["SCA_TEST_TRIVY_CACHE"]),
                executable=Path(os.environ["SCA_TEST_TRIVY"]),
            )

            baseline = scan(ScanRequest("AST-TRAIN", baseline_target), config)
            follow_up = scan(ScanRequest("AST-TRAIN", follow_up_target), config)
            for record in (baseline, follow_up):
                self.assertEqual(record["status"], "succeeded", record["error"])
                self.assertEqual(record["coverage"]["status"], "adequate")
                self.assertEqual(record["sbom"]["status"], "validated", record["sbom"])
                self.assertEqual(record, load_result(config.state_dir, record["scan_id"]))
            self.assertTrue(baseline["findings"])
            result = compare(baseline, follow_up)
            self.assertEqual(result["compatibility"]["status"], "comparable")
            self.assertGreater(result["counts"]["no_longer_detected"], 0)
