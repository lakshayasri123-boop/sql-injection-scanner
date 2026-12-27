"""Tests: unit tests with a fake web client + integration tests against the demo app.

Run with:  python -m unittest discover -s tests -v
"""

import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqli_scanner.cli import main  # noqa: E402
from sqli_scanner.crawler import PageParser, collect_targets  # noqa: E402
from sqli_scanner.detector import find_db_error, normalize  # noqa: E402
from sqli_scanner.http_client import HttpClient  # noqa: E402
from sqli_scanner.models import Response, Target  # noqa: E402
from sqli_scanner.reporters import to_html, to_json  # noqa: E402
from sqli_scanner.scanner import Scanner  # noqa: E402
from vulnerable_app.app import start_server  # noqa: E402


class FakeClient:
    """A pretend web server: handler(method, url, params) -> (text, seconds)."""

    def __init__(self, handler):
        self.handler = handler
        self.request_count = 0

    def request(self, method, url, params=None):
        self.request_count += 1
        text, elapsed = self.handler(method, url, params or {})
        return Response(200, text, elapsed)


class DetectorTests(unittest.TestCase):
    def test_database_errors_are_recognised(self):
        self.assertEqual(find_db_error("You have an error in your SQL syntax near ''")[0], "MySQL")
        self.assertEqual(find_db_error("sqlite3.OperationalError: unrecognized token")[0], "SQLite")
        self.assertEqual(find_db_error("ORA-00933: SQL command not properly ended")[0], "Oracle")
        self.assertIsNone(find_db_error("<h1>Welcome</h1> nothing to see"))

    def test_normalize_removes_reflected_input(self):
        page = "<p>You searched: a&#x27; AND &#x27;1&#x27;=&#x27;1</p>"
        self.assertEqual(normalize(page, "a' AND '1'='1", "a"), "<p>You searched: a</p>")


class CrawlerTests(unittest.TestCase):
    def test_parser_finds_links_and_forms(self):
        parser = PageParser()
        parser.feed('<a href="/p?id=1">x</a><form method="post" action="/login">'
                    '<input name="user"><input name="pw" type="password">'
                    '<input type="submit"></form>')
        self.assertEqual(parser.links, ["/p?id=1"])
        self.assertEqual(parser.forms[0]["method"], "POST")
        self.assertEqual(set(parser.forms[0]["inputs"]), {"user", "pw"})   # submit button skipped


class FakeClientScannerTests(unittest.TestCase):
    def test_time_based_detection(self):
        def handler(method, url, params):
            slow = "SLEEP(3)" in params.get("id", "")
            return "<p>product</p>", 3.2 if slow else 0.01

        scanner = Scanner(FakeClient(handler), techniques=("time",), sleep_seconds=3)
        result = scanner.scan([Target("GET", "http://x/p", {"id": "1"})])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].technique, "time")
        self.assertEqual(result.findings[0].dbms, "MySQL")

    def test_reflected_input_is_not_a_false_positive(self):
        def handler(method, url, params):
            return f"<p>You searched: {params['q']}</p><p>3 results</p>", 0.01

        scanner = Scanner(FakeClient(handler), techniques=("error", "boolean"))
        result = scanner.scan([Target("GET", "http://x/s", {"q": "shoes"})])
        self.assertEqual(result.findings, [])

    def test_failed_request_is_reported_not_crashed(self):
        class Down:
            request_count = 0

            def request(self, *a, **k):
                return Response(0, "", 0.0, "connection refused")

        result = Scanner(Down()).scan([Target("GET", "http://x/p", {"id": "1"})])
        self.assertEqual(len(result.errors), 1)


class DemoAppTests(unittest.TestCase):
    """Real HTTP requests against the intentionally vulnerable app on localhost."""

    @classmethod
    def setUpClass(cls):
        cls.server = start_server()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}/"
        cls.client = HttpClient(timeout=5)
        cls.targets = collect_targets(cls.client, cls.base)
        cls.result = Scanner(cls.client, ("error", "boolean")).scan(cls.targets, cls.base)
        cls.found = {(f.method, f.url.replace(cls.base[:-1], ""), f.parameter, f.technique)
                     for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_crawler_found_all_entry_points(self):
        paths = {(t.method, t.url.replace(self.base[:-1], "")) for t in self.targets}
        self.assertTrue({("GET", "/products"), ("GET", "/search"),
                         ("GET", "/safe"), ("POST", "/login")} <= paths)

    def test_numeric_injection_found_two_ways(self):
        self.assertIn(("GET", "/products", "id", "error"), self.found)
        self.assertIn(("GET", "/products", "id", "boolean"), self.found)

    def test_string_injection_found_despite_reflection(self):
        self.assertIn(("GET", "/search", "name", "boolean"), self.found)
        self.assertIn(("GET", "/search", "name", "error"), self.found)

    def test_login_form_found(self):
        self.assertIn(("POST", "/login", "username", "error"), self.found)
        self.assertIn(("POST", "/login", "password", "error"), self.found)

    def test_safe_endpoint_is_not_flagged(self):
        self.assertFalse([f for f in self.result.findings if f.url.endswith("/safe")])

    def test_reports_render(self):
        import json
        self.assertEqual(len(json.loads(to_json(self.result))["findings"]), len(self.result.findings))
        self.assertIn("<table>", to_html(self.result))


class CliTests(unittest.TestCase):
    def test_remote_target_needs_authorization(self):
        buffer = io.StringIO()
        with contextlib.redirect_stderr(buffer):
            code = main(["--url", "http://example.com/?id=1"])
        self.assertEqual(code, 1)
        self.assertIn("--authorized", buffer.getvalue())

    def test_demo_mode_and_fail_on_vuln(self):
        code = main(["--demo", "--quiet", "--format", "json", "-o", os.devnull, "--fail-on-vuln"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
