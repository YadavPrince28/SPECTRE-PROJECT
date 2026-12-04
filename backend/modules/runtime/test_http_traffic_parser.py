"""Offline unit tests and an optional regression against the supplied baseline."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from .http_traffic_parser import parse_capture


def block(kind, content):
    return f"========\n{kind}\n========\n{content}\n\n"


class HTTPParserTests(unittest.TestCase):
    def parse(self, content, package="org.example.test"):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "capture.txt"
            p.write_bytes(content.encode("utf-8"))
            result = parse_capture(p, package)
            self.assertEqual(result["source"]["sha256"], hashlib.sha256(p.read_bytes()).hexdigest())
            return result

    def test_method_status_and_attribution(self):
        r = self.parse(block("REQUEST", "GET https://example.test/path?secret=hidden HTTP/2.0\nX-Requested-With: org.example.test\nCookie: private") + block("RESPONSE", "HTTP/2.0 403 Forbidden"))
        e = r["observations"][0]
        self.assertEqual((e["method"], e["status_code"], e["request_line"], e["response_line"]), ("GET", 403, 4, 11))
        self.assertEqual(e["attribution"], "package_header_match_unverified")
        self.assertNotIn("secret=hidden", json.dumps(r))
        self.assertNotIn("private", json.dumps(r))

    def test_body_urls_not_requests(self):
        r = self.parse(block("REQUEST", "GET https://example.test/ HTTP/1.1") + block("RESPONSE", "HTTP/1.1 200 OK\n\nhttps://other.test/resource\nGET https://third.test/ HTTP/1.1"))
        self.assertEqual(r["summary"]["hosts"], {"example.test": 1})
        self.assertEqual(r["observations"][0]["attribution"], "unattributed")

    def test_missing_response(self):
        r = self.parse(block("REQUEST", "POST https://example.test/ HTTP/2"))
        e = r["observations"][0]
        self.assertIsNone(e["status_code"])
        self.assertEqual(e["response_state"], "missing")

    def test_invalid_and_orphan(self):
        r = self.parse(block("RESPONSE", "HTTP/2 200") + block("REQUEST", "GET file:///tmp/test HTTP/2") + block("RESPONSE", "HTTP/2 200"))
        self.assertEqual(r["summary"]["parsed_requests"], 0)
        self.assertEqual(r["summary"]["warnings"], 3)

    def test_invalid_response(self):
        r = self.parse(block("REQUEST", "GET https://example.test/ HTTP/2") + block("RESPONSE", "broken"))
        self.assertIsNone(r["observations"][0]["status_code"])
        self.assertEqual(r["observations"][0]["response_state"], "invalid")

    def test_consecutive_requests(self):
        r = self.parse(block("REQUEST", "GET https://example.test/ HTTP/2") + block("REQUEST", "POST https://example.test/ HTTP/2") + block("RESPONSE", "HTTP/2 204"))
        self.assertEqual([x["status_code"] for x in r["observations"]], [None, 204])
        self.assertEqual(r["summary"]["unique_hosts"], 1)

    def test_informational_response(self):
        r = self.parse(block("REQUEST", "POST https://example.test/ HTTP/1.1") + block("RESPONSE", "HTTP/1.1 100 Continue") + block("RESPONSE", "HTTP/1.1 201 Created"))
        self.assertEqual(r["observations"][0]["status_code"], 201)

    @unittest.skipUnless(os.environ.get("SPECTRE_HTTP_BASELINE"), "Set SPECTRE_HTTP_BASELINE to the original web traffic file")
    def test_real_baseline(self):
        r = parse_capture(os.environ["SPECTRE_HTTP_BASELINE"], "com.passportindex.visachecker")
        s = r["summary"]
        self.assertEqual(s["request_markers"], 69)
        self.assertEqual(s["response_markers"], 69)
        self.assertEqual(s["parsed_requests"], 69)
        self.assertEqual(s["recorded_responses"], 69)
        self.assertEqual(s["unique_hosts"], 4)
        self.assertEqual(s["methods"], {"GET": 54, "POST": 15})
        self.assertEqual(s["status_codes"], {"200": 61, "204": 4, "302": 3, "403": 1})
        self.assertEqual(s["hosts"], {"www.passportindex.org": 46, "passportindex-app-v1.appspot.com": 20, "update.googleapis.com": 2, "cdnjs.cloudflare.com": 1})
        self.assertEqual(s["warnings"], 0)
        self.assertEqual(len({e["evidence_id"] for e in r["observations"]}), 69)


if __name__ == "__main__":
    unittest.main(verbosity=2)
