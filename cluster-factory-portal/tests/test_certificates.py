import os
import unittest
from unittest.mock import patch

os.environ.setdefault("WORKER_IMAGE", "example.test/factory:test")
from app import certificates as pki


class CertificatesTests(unittest.TestCase):
    def data(self, **fields):
        row = dict(managed=True, owner="Certbot", location="edge", authority="CA",
                   trigger=200000, end=3000000)
        row.update(fields)
        return dict(rows=[row], observed=100000, timer="active", result="success", upcoming=200000)

    def test_expired_copy(self):
        result = pki.summarize(self.data(managed=False, end=100000), 100000)
        self.assertEqual(result["rows"][0]["state"], "Expired")
        self.assertEqual((result["attention"], result["unmanaged"], result["soon"]), (0, 1, 0))
        self.assertIsNone(result["next_row"])

    def test_overdue_and_stale(self):
        result = pki.summarize(self.data(), 300000)
        self.assertTrue(result["stale"])
        self.assertEqual(result["rows"][0]["state"], "Review renewal")

    def test_scheduled(self):
        result = pki.summarize(self.data(), 100000)
        self.assertEqual(result["next_row"]["state"], "Scheduled")
        self.assertFalse(result["stale"])

    def test_failed_timer(self):
        result = pki.summarize(dict(self.data(), result="exit-code"), 100000)
        self.assertEqual(result["attention"], 1)

    def test_missing_snapshot(self):
        with patch.object(pki.kube, "api", return_value={}):
            self.assertIsNone(pki.dashboard())
