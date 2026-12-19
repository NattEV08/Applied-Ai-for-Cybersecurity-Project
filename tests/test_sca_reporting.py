"""Report validation using genuine stored Trivy evidence, when supplied."""

import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.sca import compare, generate_remediation_report, generate_scan_report, load_result
from app.sca.reporting import ReportError


class ReportInputTests(unittest.TestCase):
    def test_missing_id_fails_without_creating_an_export(self):
        with TemporaryDirectory() as temporary:
            state = Path(temporary)
            with self.assertRaisesRegex(ReportError, "Evidence verification failed"):
                generate_scan_report(state, "", formats=("json",))
            self.assertFalse((state / "reports").exists())


@unittest.skipUnless(
    all(os.environ.get(name) for name in ("SCA_TEST_REPORT_STATE", "SCA_TEST_REPORT_BEFORE", "SCA_TEST_REPORT_AFTER")),
    "Requires genuine stored Trivy evidence for both scans",
)
class GenuineReportTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = Path(os.environ["SCA_TEST_REPORT_STATE"])
        self.before = os.environ["SCA_TEST_REPORT_BEFORE"]
        self.after = os.environ["SCA_TEST_REPORT_AFTER"]

    def test_machine_report_payloads_match_verified_records(self):
        single = generate_scan_report(self.state, self.after, output_dir=self.root, formats=("json",))
        result = load_result(self.state, self.after)
        self.assertEqual(json.loads(single.paths["json"].read_bytes()), result)
        pair = generate_remediation_report(
            self.state, self.before, self.after, output_dir=self.root, formats=("json",),
        )
        self.assertEqual(
            json.loads(pair.paths["json"].read_bytes()),
            compare(load_result(self.state, self.before), result),
        )
        again = generate_scan_report(self.state, self.after, output_dir=self.root, formats=("json",))
        self.assertNotEqual(again.paths["json"], single.paths["json"])
        self.assertTrue(single.paths["json"].is_file())

    def test_pdf_and_word_match_genuine_findings(self):
        try:
            from docx import Document
            import reportlab  # noqa: F401
        except ImportError:
            self.skipTest("Install requirements-sca-report.txt")
        output = generate_scan_report(self.state, self.after, output_dir=self.root)
        result = load_result(self.state, self.after)
        document = Document(output.paths["docx"])
        word_text = self._word_text(document)
        self.assertIn(result["scan_id"], word_text)
        self.assertIn(f"Findings: {len(result['findings'])}", word_text)
        self.assertIn("Verified:", word_text)
        for finding in result["findings"]:
            with self.subTest(finding=finding["finding_id"]):
                self.assertIn(finding["finding_id"], word_text)
                self.assertIn(f"Installed: {finding['installed_version']}", word_text)
                if finding["cvss_score"] is not None:
                    self.assertIn(f"CVSS: {finding['cvss_score']}", word_text)
        word_copy = self.root / "edited.docx"
        document.add_paragraph("Analyst notes")
        document.save(word_copy)
        self.assertIn("Analyst notes", self._word_text(Document(word_copy)))
        self.assertEqual(output.paths["pdf"].read_bytes()[:5], b"%PDF-")

        comparison = generate_remediation_report(self.state, self.before, self.after, output_dir=self.root)
        pair_text = self._word_text(Document(comparison.paths["docx"]))
        expected = compare(load_result(self.state, self.before), result)
        for state, count in expected["counts"].items():
            self.assertIn(f"{state.replace('_', ' ').capitalize()}: {count}", pair_text)
        for row in expected["results"]:
            self.assertIn(f"Outcome: {row['status']}. Reason: {row['reason']}", pair_text)
        if executable := shutil.which("pdftotext"):
            pdf_text = subprocess.check_output([executable, str(output.paths["pdf"]), "-"], text=True)
            for finding in result["findings"]:
                self.assertIn(finding["finding_id"], pdf_text)
            self.assertIn(f"Findings: {len(result['findings'])}", pdf_text)

    def test_rejects_evidence_or_protected_target_destinations(self):
        for destination, protected_roots in ((self.state / "runs", ()), (self.root, (self.root,))):
            with self.subTest(destination=destination), self.assertRaises(ReportError):
                generate_scan_report(
                    self.state, self.after, output_dir=destination, formats=("json",),
                    protected_roots=protected_roots,
                )

    def test_tampered_evidence_blocks_export(self):
        copied_state = self.root / "state"
        run = copied_state / "runs" / self.after
        shutil.copytree(self.state / "runs" / self.after, run)
        with (run / "trivy.json").open("ab") as artifact:
            artifact.write(b" ")
        with self.assertRaisesRegex(ReportError, "Evidence verification failed"):
            generate_scan_report(copied_state, self.after, formats=("json",))
        self.assertFalse((copied_state / "reports").exists())

    def test_missing_renderer_leaves_no_partial_bundle(self):
        with patch("app.sca.report_pdf.render", side_effect=ImportError):
            with self.assertRaisesRegex(ReportError, "requirements-sca-report.txt"):
                generate_scan_report(self.state, self.after, output_dir=self.root, formats=("json", "pdf"))
        self.assertEqual(list(self.root.iterdir()), [])

    @staticmethod
    def _word_text(document) -> str:
        values = [paragraph.text for paragraph in document.paragraphs]
        values.extend(cell.text for table in document.tables for row in table.rows for cell in row.cells)
        return "\n".join(values)
