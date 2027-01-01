import os
import sys
import types
import unittest

# psycopg2 is imported by the module but not needed for the SQLite demo
try:
    import psycopg2  # noqa: F401
except ImportError:
    sys.modules["psycopg2"] = types.ModuleType("psycopg2")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sql_injection  # noqa: E402


class SecureSearchTests(unittest.TestCase):
    def setUp(self):
        sql_injection.init_db()
        self.client = sql_injection.app.test_client()

    def test_valid_search_returns_matches(self):
        resp = self.client.get("/secure/search", query_string={"q": "admin"})
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("Username=admin", body)
        self.assertNotIn("Username=test", body)

    def test_empty_search_is_allowed(self):
        resp = self.client.get("/secure/search")
        self.assertEqual(resp.status_code, 200)

    def test_wildcards_rejected(self):
        for payload in ["%", "a%", "%admin%"]:
            resp = self.client.get("/secure/search", query_string={"q": payload})
            self.assertEqual(resp.status_code, 400, payload)

    def test_injection_characters_rejected(self):
        for payload in ["admin'--", "' OR '1'='1", "a;DROP TABLE users", "a b"]:
            resp = self.client.get("/secure/search", query_string={"q": payload})
            self.assertEqual(resp.status_code, 400, payload)

    def test_overlong_term_rejected(self):
        term = "a" * (sql_injection.MAX_SEARCH_TERM_LENGTH + 1)
        resp = self.client.get("/secure/search", query_string={"q": term})
        self.assertEqual(resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()
