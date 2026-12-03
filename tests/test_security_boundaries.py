import os
import re
import sqlite3
import tempfile
import unittest
from unittest.mock import patch, Mock

from app.config import get_config
from app.utils.storage import get_scan_by_id
from app.utils.validators import ssrf_guard_or_raise
from app.utils.http_client import fetch_url, PinnedPublicHTTPAdapter


class ProductionConfigurationTests(unittest.TestCase):
    def test_production_requires_secret_key(self):
        with patch.dict(os.environ, {"FLASK_ENV": "production"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "Set SECRET_KEY"):
                get_config()

    def test_production_uses_the_supplied_secret_key(self):
        secret = "test-only-secret-key-with-more-than-32-characters"
        with patch.dict(os.environ, {"FLASK_ENV": "production", "SECRET_KEY": secret}, clear=True):
            self.assertEqual(get_config().SECRET_KEY, secret)


class SSRFGuardTests(unittest.TestCase):
    @patch("app.utils.validators.socket.getaddrinfo")
    def test_rejects_private_resolution(self, getaddrinfo):
        getaddrinfo.return_value = [(None, None, None, None, ("10.0.0.8", 0))]
        with self.assertRaisesRegex(ValueError, "private or reserved"):
            ssrf_guard_or_raise("scanner-target.example")

    @patch("app.utils.validators.socket.getaddrinfo")
    def test_allows_public_resolution(self, getaddrinfo):
        getaddrinfo.return_value = [(None, None, None, None, ("93.184.216.34", 0))]
        self.assertEqual(ssrf_guard_or_raise("example.com"), ["93.184.216.34"])

    @patch("app.utils.http_client.resolve_public_addresses")
    def test_http_adapter_pins_the_resolved_ip(self, resolve):
        resolve.return_value = ["93.184.216.34"]
        adapter = PinnedPublicHTTPAdapter()
        try:
            pool = adapter.get_connection("https://scanner-target.example/path")
            self.assertEqual(pool.host, "93.184.216.34")
            self.assertEqual(pool.conn_kw["server_hostname"], "scanner-target.example")
            self.assertEqual(pool.assert_hostname, "scanner-target.example")
        finally:
            adapter.close()

    @patch("app.utils.http_client.ssrf_guard_or_raise")
    @patch("app.utils.http_client._make_session")
    def test_http_fetch_does_not_follow_redirects(self, make_session, guard):
        response = Mock()
        response.url = "https://scanner-target.example/"
        response.status_code = 302
        response.headers = {"Location": "http://127.0.0.1/"}
        response.encoding = "utf-8"
        response.raw.read.return_value = b""
        session = make_session.return_value
        session.get.return_value = response

        fetch_url("https://scanner-target.example/")

        self.assertIs(session.get.call_args.kwargs["allow_redirects"], False)


class ScanOwnershipTests(unittest.TestCase):
    def test_scan_fetch_is_scoped_to_owner(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = os.path.join(temp_dir, "test.sqlite3")
            with sqlite3.connect(db_path) as con:
                con.execute(
                    "CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER, result_json TEXT)"
                )
                con.execute(
                    "INSERT INTO scans (id, user_id, result_json) VALUES (1, 7, '{}')"
                )
                con.commit()
            con.close()
            self.assertIsNone(get_scan_by_id(db_path, 1, user_id=8))


class BrowserSecurityTests(unittest.TestCase):
    def test_json_login_requires_a_valid_csrf_token(self):
        from app import create_app

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {
                "FLASK_ENV": "production",
                "SECRET_KEY": "test-only-secret-key-with-more-than-32-characters",
                "DB_PATH": os.path.join(temp_dir, "test.sqlite3"),
            }, clear=True):
                app = create_app()
                app.config["SESSION_COOKIE_SECURE"] = False
                client = app.test_client()
                page = client.get("/auth/login")
                token_match = re.search(
                    rb'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)', page.data
                )
                self.assertIsNotNone(token_match)
                token = token_match.group(1).decode("utf-8")

                rejected = client.post("/auth/api/login", json={})
                self.assertEqual(rejected.status_code, 400)
                self.assertIn(b"CSRF token is missing", rejected.data)

                accepted_by_csrf = client.post(
                    "/auth/api/login",
                    json={},
                    headers={"X-CSRFToken": token},
                )
                self.assertEqual(accepted_by_csrf.status_code, 400)
                self.assertNotIn(b"CSRF token is missing", accepted_by_csrf.data)

    def test_logout_is_not_a_get_route(self):
        from app import create_app

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(os.environ, {
                "FLASK_ENV": "testing",
                "SECRET_KEY": "test-only-secret-key-with-more-than-32-characters",
                "DB_PATH": os.path.join(temp_dir, "test.sqlite3"),
            }, clear=True):
                response = create_app().test_client().get("/auth/logout")
                self.assertEqual(response.status_code, 405)


if __name__ == "__main__":
    unittest.main()
