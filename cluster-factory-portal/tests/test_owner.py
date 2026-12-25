import hashlib
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("OIDC_ISSUER", "https://kc.example.test/realms/d00s")
os.environ.setdefault("WORKER_IMAGE", "example.test/factory:test")
os.environ.setdefault("SESSION_SECRET", "test-only")

from app import operations as ops, security, channel
from app.main import app

BASE = "https://factory.apps.d00s.org"


class OwnerAccess(unittest.TestCase):
    def setUp(self):
        self.owner = dict(sub="owner-id", preferred_username="owner", groups=["/factory-admins"])
        digest = hashlib.sha256((ops.ISSUER + "\nowner-id").encode()).hexdigest()
        env = patch.dict(os.environ, FACTORY_OWNER_SHA256=digest, OIDC_ISSUER=ops.ISSUER)
        env.start()
        self.addCleanup(env.stop)

    def test_controller_rechecks_the_identity_on_grants(self):
        self.assertEqual(ops.identity(ops.GRANTS.dumps(self.owner)), self.owner)
        for other in (dict(self.owner, sub="different"), dict(self.owner, groups=[])):
            with self.assertRaises(PermissionError):
                ops.identity(ops.GRANTS.dumps(other))
        self.assertFalse(security.owner_allowed(self.owner, ops.ISSUER+"-other"))
        with patch.dict(os.environ, FACTORY_OWNER_SHA256=""):
            self.assertFalse(security.owner_allowed(self.owner, ops.ISSUER))

    def test_web_invalidates_other_admin_session(self):
        with patch.object(channel, "WEB", True):
            with app.test_client() as client:
                with client.session_transaction(base_url=BASE) as cookie:
                    cookie["user"] = dict(self.owner, sub="another")
                    cookie["grant"] = "old-session"
                response = client.get("/dashboard", base_url=BASE)
                self.assertEqual(response.status_code, 403)
                with client.session_transaction(base_url=BASE) as cookie:
                    self.assertNotIn("user", cookie)

    def test_no_enrollment(self):
        with app.test_client() as client:
            for path in ("/signup", "/pending"):
                self.assertEqual(client.get(path,base_url=BASE).status_code,404)
            self.assertNotIn(b"/signup", client.get("/",base_url=BASE).data)
            self.assertEqual(client.post("/admin/users/example/access", base_url=BASE,
                data={"approved":"on"}).status_code,404)
        for op in ("access","quota"):
            with self.assertRaises(PermissionError):
                ops.operations("factory-web",op,{},ops.GRANTS.dumps(self.owner))
