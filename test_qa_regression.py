"""Offline regression tests for the candidate patch. Run from project root."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from URL.update_threat_feeds import normalize
from URL.url_validator import validate_urls, _local_snapshot

class Regression(unittest.TestCase):
    def test_feed_formats(self):
        self.assertEqual(normalize("192.0.2.1", "mixed"), "host:192.0.2.1")
        self.assertEqual(normalize("example.org/path", "mixed"), "url-noscheme:example.org/path")
        self.assertEqual(normalize("https://example.org/path", "mixed"), "https://example.org/path")
        self.assertEqual(normalize("||example.org^", "mixed"), "host:example.org")
        self.assertIsNone(normalize("||*.example.org^", "mixed"))

    def test_snapshot_and_uris(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"OMG_URL_THREAT_DIR": d, "OMG_ENABLE_DNS_CHECK": "false"}):
            for name in ("phishing_urls.txt", "malicious_urls.txt"):
                Path(d, name).write_text("https://example.invalid/blocked\n")
            Path(d, "malicious_domains.txt").write_text("blocked.invalid\n")
            Path(d, "malicious_urls.txt").write_text("host:192.0.2.1\nurl-noscheme:example.org/blocked\n")
            urls, hosts, fresh = _local_snapshot()
            self.assertTrue(fresh)
            self.assertIn("192.0.2.1", hosts)
            self.assertIn("http://example.org/blocked", urls)
            self.assertIn("https://example.org/blocked", urls)
            for body in ("javascript:void(0)", "data:text/plain,QA-test"):
                report = validate_urls(body)
                self.assertIn("DANGEROUS_URL_SCHEME", {f["code"] for f in report["findings"]})
                self.assertGreater(report["url_count"], 0)
            self.assertIn("KNOWN_MALICIOUS_URL", {f["code"] for f in validate_urls("https://example.org/blocked")["findings"]})
            self.assertFalse(validate_urls("https://www.microsoft.com")["findings"])

if __name__ == "__main__":
    unittest.main()
