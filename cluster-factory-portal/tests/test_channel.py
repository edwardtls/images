import os
import unittest
from unittest.mock import patch
os.environ.setdefault("WORKER_IMAGE","test")
from app import operations as ops, kube, edge_worker, channel

class Isolation(unittest.TestCase):
    def test_denials(self):
        for op in ("submit","edge","access","quota","ai"):
            for name in ("factory-web","factory-scheduler","factory-remediator","other"):
                with self.assertRaises((PermissionError,KeyError)):
                    ops.operations(name,op,{},"unsigned")
        for path in ("/api/v1/namespaces/factory/secrets","/api/v1/namespaces/factory/configmaps/../secrets",
                     "/api/v1/namespaces/factory/configmaps/cluster-factory-version-discovery-script"):
            with self.assertRaises(PermissionError):
                ops.read(path,{},"")
    def test_edge(self):
        self.assertTrue(edge_worker.allowed(["egress","set","device-1","off"]))
        for p in (["observe"],["run","abc"],["egress","set","../x","on"],["security","delete","10.0.0.1;"]):
            self.assertFalse(edge_worker.allowed(p))
    def test_portal(self):
        with patch.object(channel,"WEB",True),patch.object(channel,"call",return_value="accepted") as call:
            with self.assertRaises(PermissionError):
                kube.api("POST","/apis/batch/v1/namespaces/factory/jobs",{})
            self.assertEqual(kube.submit("create",{},{},""),"accepted")
            call.assert_called_once_with("submit",action="create",data={},source_ip="")
    def test_authority(self):
        u={"sub":"x","access":{"clusters":True}}
        with patch.object(kube,"visible_profiles",return_value={"dev":{}}),patch.object(kube,"cluster_records",return_value=[{"profile":"dev","owner_sub":"y"}]):
            for op in ("delete","ttl","run"):
                with self.assertRaises(PermissionError):
                    ops.submit(u,op,{"profile":"dev"},"")

    def test_scheduler_delegates_delivery(self):
        from app import ai_scheduler
        with patch.object(channel, "ENABLED", True), patch.object(channel, "call", return_value=["subject","body"]), patch.object(ai_scheduler, "_email") as mail, patch("sys.argv",["schedule","enforce"]):
            ai_scheduler.main()
            mail.assert_called_once_with("subject","body")
        with patch.object(ops.ai_control, "_state",return_value={"mode":"off"}):
            self.assertIsNone(ai_scheduler.enforce())

    def test_worker_cannot_set_mode(self):
        report = {"state":"completed","mode":"stay"}
        with patch.object(ops.ai_control,"_state",return_value={"mode":"daily"}), patch.object(ops.ai_control,"_write_state") as write:
            ops.operations("factory-remediator","scan-complete",{"last_run":report},"")
            write.assert_called_once_with({"last_run":report,"current_job":None})
