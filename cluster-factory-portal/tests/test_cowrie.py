import os
import unittest
from unittest.mock import patch

os.environ.setdefault("WORKER_IMAGE", "example.test/factory:test")
os.environ.setdefault("SESSION_SECRET", "test-only")
os.environ.setdefault("OIDC_ISSUER", "https://kc.test")
from app import cowrie, main


def event(second, kind, **extra):
    return ("edge", 1760000000+second, dict(session="123456789abc", src_ip="192.168.1.1",
            protocol="ssh", timestamp=f"2026-12-30T12:00:{second:02d}Z",
            eventid="cowrie."+kind, **extra))


ROWS = [event(0, "session.connect"),
        event(1, "login.failed", username="test", password="wrong-test"),
        event(2, "login.success", username="test", password="sensitive-test"),
        event(3, "client.size", width=80, height=24),
        event(4, "command.input", input="<script>mock</script>"),
        event(5, "session.closed", duration_ms=5123)]


class CowrieTest(unittest.TestCase):
    def setUp(self):
        self.client = main.app.test_client()
        self.base = "https://factory.apps.d00s.org/security/ssh"
        self.data = dict(host="edge", sid="123456789abc", attempt="1", csrf="token")

    def test_auth(self):
        self.assertNotEqual(self.client.get(self.base).status_code, 200)
        self.assertNotEqual(self.client.post(self.base+"/password", data=self.data).status_code, 200)

    @patch.object(main, "require_admin", return_value={"sub": "test"})
    @patch.object(cowrie, "locations", return_value={})
    @patch.object(cowrie, "query", return_value=ROWS[::-1])
    def test_display(self, query, locations, admin):
        response = self.client.get(self.base)
        self.assertEqual(response.status_code, 200)
        for text in (b"Private", b"05.12s", b"&lt;script&gt;mock", b"+4.0s"):
            self.assertIn(text, response.data)
        self.assertNotIn(b"sensitive-test", response.data)
        self.assertNotIn(b"wrong-test", response.data)
        self.assertEqual(self.client.post(self.base+"/password", data=self.data).status_code, 403)
        with self.client.session_transaction(base_url=self.base) as session:
            session["csrf"] = "token"
        result = self.client.post(self.base+"/password", data=self.data)
        self.assertEqual(result.json, {"value": "sensitive-test"})
        self.assertEqual(result.headers["Cache-Control"], "no-store")

    def test_scope(self):
        with patch.object(cowrie, "query", return_value=ROWS[:3]) as query:
            self.assertIsNone(cowrie.password("edge", ".*", 0, 0, 10))
            query.assert_not_called()
            self.assertIsNone(cowrie.password("edge", "123456789abc", 0, 0, 10))
            self.assertIsNone(cowrie.password("other", "123456789abc", 0, 0, 10))
