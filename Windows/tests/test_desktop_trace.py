"""Loopback-only tests of the ephemeral trace comparison endpoint."""
from http.client import HTTPConnection
from pathlib import Path
import sys
import unittest
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from desktop_trace import callbacks

EXITS = ("8.8.8.8", "8.8.4.4")


class Callbacks(unittest.TestCase):
    def setUp(self):
        self.urls, self.results = self.enterContext(callbacks(EXITS))

    def call(self, index, data=None, foreign=False, wrong_path=False):
        target = urlsplit(self.urls[index])
        c = HTTPConnection("127.0.0.1", target.port, timeout=2)
        try:
            origin = "http://" + ("example.invalid" if foreign else target.netloc)
            c.request("GET" if data is None else "POST", "/other" if wrong_path else target.path,
                      data, headers={"Origin": origin})
            response = c.getresponse()
            return response.status, response.read(), response.headers
        finally:
            c.close()

    def test_no_cache_or_disclosure(self):
        self.assertNotEqual(*self.urls)
        code, body, headers = self.call(0)
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertNotIn(EXITS[0].encode(), body)
        self.assertNotIn(self.urls[1].encode(), body)
        self.assertEqual(self.call(0, wrong_path=True)[0], 404)

    def test_accept_one_result_per_window(self):
        self.assertEqual(self.call(0, EXITS[0])[0], 204)
        self.assertEqual(self.call(0, EXITS[1])[0], 409)
        self.assertEqual(self.call(1, EXITS[0])[0], 204)
        self.assertEqual(self.results, ["match", "mismatch"])

    def test_reject_foreign_or_invalid_body(self):
        self.assertEqual(self.call(0, EXITS[0], foreign=True)[0], 403)
        for bad in ("127.0.0.1", "x" * 65, "bad\nip=1.1.1.1"):
            self.assertEqual(self.call(0, bad)[0], 400)
        self.assertIsNone(self.results[0])
        self.assertEqual(self.call(1, "")[0], 204)
        self.assertEqual(self.results[1], "unavailable")


if __name__ == "__main__":
    unittest.main()
