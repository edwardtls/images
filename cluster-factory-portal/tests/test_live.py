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

class OperationsTest(unittest.TestCase):
    base="https://factory.apps.d00s.org"

    def setUp(self):
        self.client=app.test_client()
        self.user={"sub":"alice","groups":[]}
        self.record={"profile":"lab","owner_sub":"alice","owner":"Alice",
                     "request":{"profile":"lab","lifecycle":{"ttl":"2h"}}}

    def test_scoped_live_views(self):
        from app.main import cluster_data,owner_id
        def job(user,name):
            return {"kind":"PendingFactoryRequest","metadata":{"labels":{
                "factory.d00s.org/owner":owner_id(user),"factory.d00s.org/job-id":name,
                "factory.d00s.org/profile":name,"factory.d00s.org/action":"create"}}}
        data=([self.record,dict(self.record,profile="foreign",owner_sub="bob")],
              {"clusters":{"lab":{},"foreign":{}},"proxmox":{"status":"private"}},
              [job(self.user,"alicejob"),job({"sub":"bob"},"bobjob")])
        with patch("app.main.snapshots.get",return_value=data),patch("app.main.require_clusters",return_value=self.user),patch("app.main.kube.quota_for",return_value=1):
            self.assertNotIn("proxmox",cluster_data(self.user)["inventory"])
            response=self.client.get("/api/clusters/overview",base_url=self.base)
            self.assertEqual(response.status_code,200)
            for value in (b"alicejob",b"Queued",b"lab"):
                self.assertIn(value,response.data)
            for value in (b"foreign",b"bobjob",b"private"):
                self.assertNotIn(value,response.data)

    def test_ttl_and_deletion_actions(self):
        with patch("app.main.require_clusters",return_value=self.user),patch("app.main.kube.cluster_records",return_value=[self.record]),patch("app.main.kube.policy",return_value={}),patch("app.main.kube.submit",return_value="abc") as submit:
            with self.client.session_transaction(base_url=self.base) as sess:
                sess["csrf"]="test"
            def send(path,**values):
                return self.client.post("/clusters/"+path,base_url=self.base,headers={"X-Factory-Action":"1"},data=values)
            self.assertEqual(send("lab/delete",csrf="wrong").status_code,403)
            self.assertEqual(send("delete-all",csrf="test").status_code,400)
            self.assertEqual(send("lab/ttl",csrf="test",ttl="30d").status_code,400)
            self.assertEqual(send("lab/delete",csrf="test",retain_data="on").status_code,403)
            submit.assert_not_called()
            for path in ["lab/ttl","lab/delete"]:
                r=send(path,csrf="test",ttl="2h")
                self.assertEqual(r.status_code,202)
                self.assertEqual(r.json["job"],"abc")
            self.assertEqual(send("delete-all",csrf="test",confirm="DELETE ALL").status_code,202)
            self.assertEqual(submit.call_count,3)
            self.record["owner_sub"]="bob"
            self.assertEqual(send("lab/delete",csrf="test").status_code,403)
            self.assertEqual(submit.call_count,3)

    def test_stream_scope(self):
        with patch("app.security.current_user",return_value={"sub":"someone","access":{"security":True}}):
            for topic in ("clusters","software","certificates","vulnerabilities"):
                self.assertEqual(self.client.get("/api/live/"+topic,base_url=self.base).status_code,403)
            with patch.object(live.reports,"events",return_value=iter(["retry: 3000\n\n"])):
                with self.client.get("/api/live/edge",base_url=self.base) as response:
                    self.assertEqual(response.status_code,200)

    def test_shared_snapshot(self):
        from unittest.mock import Mock
        read=Mock(side_effect=["one","two"])
        sample=live.Sample(read,30)
        self.assertEqual(sample.get(),sample.get())
        self.assertEqual(read.call_count,1)
        sample.invalidate()
        self.assertEqual(sample.get(),"two")
