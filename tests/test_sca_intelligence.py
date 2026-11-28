"""Offline intelligence tests. Set SCA_TEST_KEV_FILE or SCA_TEST_EPSS_FILE to
an unmodified official bulk snapshot to exercise genuine intelligence rows.
"""

from datetime import datetime, timedelta, timezone
import gzip
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.sca import intelligence


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cache = Path(directory.name)

    def test_empty_cache_never_uses_network(self):
        with patch.object(intelligence, "_download", side_effect=AssertionError("unexpected download")):
            snapshot = intelligence.load_intelligence(self.cache)
        self.assertEqual(snapshot.metadata["epss"]["status"], "unavailable")
        self.assertEqual(snapshot.metadata["kev"]["status"], "unavailable")
        self.assertEqual(
            snapshot.lookup(None),
            dict.fromkeys(("epss_probability", "epss_percentile", "kev_listed", "kev_metadata")),
        )

    def test_malformed_dataset_is_never_published(self):
        inputs = {"kev": b"{", "epss": gzip.compress(b"cve,epss,percentile\n")}
        for source, malformed_payload in inputs.items():
            with self.subTest(source=source):
                with patch.object(intelligence, "_download", return_value=malformed_payload):
                    with self.assertRaises(intelligence.IntelligenceError) as failed:
                        intelligence.refresh(self.cache, source)
                self.assertEqual(failed.exception.code, "invalid_dataset")
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_corrupt_cache_is_reported_without_enrichment(self):
        (self.cache / "kev.cache").write_bytes(b"invalid cache envelope\n")
        snapshot = intelligence.load_intelligence(self.cache)
        self.assertEqual(snapshot.metadata["kev"]["status"], "invalid")
        self.assertIsNone(snapshot.lookup("CVE-2021-44228")["kev_listed"])

    def test_unsupported_source_does_not_download(self):
        with patch.object(intelligence, "_download", side_effect=AssertionError("unexpected download")):
            with self.assertRaises(intelligence.IntelligenceError) as failed:
                intelligence.refresh(self.cache, "../kev")
        self.assertEqual(failed.exception.code, "invalid_source")

    @unittest.skipUnless(os.environ.get("SCA_TEST_KEV_FILE"), "Requires a genuine CISA catalog snapshot")
    def test_genuine_kev_offline_freshness_and_corruption(self):
        payload = Path(os.environ["SCA_TEST_KEV_FILE"]).read_bytes()
        catalog = json.loads(payload)
        published_at = datetime.fromisoformat(catalog["dateReleased"]).astimezone(timezone.utc)
        genuine_cve = catalog["vulnerabilities"][0]["cveID"]
        with patch.object(intelligence, "_now", return_value=published_at):
            with patch.object(intelligence, "_download", return_value=payload):
                metadata = intelligence.refresh(self.cache, "kev")
            with patch.object(intelligence, "_download", side_effect=AssertionError("unexpected download")):
                snapshot = intelligence.load_intelligence(self.cache)
            with patch.object(intelligence, "_download", return_value=b"{"):
                with self.assertRaises(intelligence.IntelligenceError):
                    intelligence.refresh(self.cache, "kev")
            self.assertEqual(intelligence.load_intelligence(self.cache).metadata["kev"], metadata)

        self.assertEqual(metadata["status"], "fresh")
        self.assertEqual(metadata["count"], catalog["count"])
        finding = snapshot.lookup(genuine_cve)
        self.assertIs(finding["kev_listed"], True)
        self.assertEqual(finding["kev_metadata"], catalog["vulnerabilities"][0])
        self.assertIsNone(finding["epss_probability"])

        with patch.object(intelligence, "_now", return_value=published_at + timedelta(days=15)):
            stale = intelligence.load_intelligence(self.cache)
        self.assertEqual(stale.metadata["kev"]["status"], "stale")
        self.assertEqual(stale.lookup(genuine_cve), finding)

        with (self.cache / "kev.cache").open("ab") as cached:
            cached.write(b"\n")
        invalid = intelligence.load_intelligence(self.cache)
        self.assertEqual(invalid.metadata["kev"]["status"], "invalid")
        self.assertIsNone(invalid.lookup(genuine_cve)["kev_listed"])

    @unittest.skipUnless(os.environ.get("SCA_TEST_EPSS_FILE"), "Requires a genuine FIRST EPSS snapshot")
    def test_genuine_epss_offline_enrichment(self):
        payload = Path(os.environ["SCA_TEST_EPSS_FILE"]).read_bytes()
        with gzip.open(Path(os.environ["SCA_TEST_EPSS_FILE"]), "rt", encoding="utf-8-sig") as source:
            source.readline()
            source.readline()
            cve_id, score, rank = source.readline().strip().split(",")
        with patch.object(intelligence, "_download", return_value=payload):
            metadata = intelligence.refresh(self.cache, "epss")
        with patch.object(intelligence, "_download", side_effect=AssertionError("unexpected download")):
            snapshot = intelligence.load_intelligence(self.cache)
        self.assertIn(metadata["status"], ("fresh", "stale"))
        self.assertEqual(snapshot.metadata["epss"], metadata)
        finding = snapshot.lookup(cve_id)
        self.assertEqual(finding["epss_probability"], float(score))
        self.assertEqual(finding["epss_percentile"], float(rank))
        self.assertIsNone(finding["kev_listed"])
