import os
import unittest
from unittest.mock import patch
os.environ.setdefault("OIDC_ISSUER","https://test.invalid")
os.environ.setdefault("WORKER_IMAGE","test")
os.environ.setdefault("SESSION_SECRET","test")
from app.main import app
from app import live


class LiveTest(unittest.TestCase):
    def get(self,topic="patches",**kwargs):
        return self.client.get("/api/live/"+topic,base_url="https://factory.apps.d00s.org",**kwargs)

    def setUp(self):
        self.client=app.test_client()

    def test_anonymous(self):
        self.assertEqual(self.get().status_code,401)

    @patch("app.security.current_user",return_value={"groups":[]})
    def test_non_admin(self,user):
        self.assertEqual(self.get().status_code,403)

    @patch("app.main.require_admin")
    def test_missing_topic(self,user):
        self.assertEqual(self.get("arbitrary").status_code,404)

    @patch("app.main.require_admin")
    def test_resume_and_close(self,user):
        with patch.object(live.reports,"events",return_value=iter(["retry: 3000\n\n"])) as events:
            with self.get(headers={"Last-Event-ID":"x"}) as response:
                self.assertEqual(response.mimetype,"text/event-stream")
                self.assertEqual(response.headers["X-Accel-Buffering"],"no")
                self.assertEqual(response.headers["Cache-Control"],"no-store")
                events.assert_called_once_with("patches","x")

    def test_capacity(self):
        slots=live.threading.BoundedSemaphore(1)
        with app.test_request_context():
            response=live.stream(lambda:iter([]),slots)
            self.assertIn(b"event: busy",live.stream(lambda:iter([]),slots).data)
            response.close()
            self.assertTrue(slots.acquire(blocking=False))

    def test_topic_and_payload_isolation(self):
        bus=live.Reports()
        bus.running=True
        events=bus.events("patches",None)
        next(events)
        bus.change("vulnerabilities")
        bus.change("patches")
        event=next(events)
        self.assertIn(bus.versions["patches"],event)
        self.assertNotIn(bus.versions["vulnerabilities"],event)
        self.assertIn("data: {}",event)
        events.close()
        self.assertEqual(bus.readers,0)
