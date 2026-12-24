import unittest
from app.patching import eligible, group


class PatchingTest(unittest.TestCase):
    def setUp(self):
        self.report=dict(managed=True, staged=100, refresh=100, packages=[{"name":"example"}])

    def test_only_fresh_validated_plans(self):
        self.assertTrue(eligible(self.report, "", 4599))
        self.assertFalse(eligible(self.report, "", 4600))
        self.assertFalse(eligible(self.report, "failed", 101))
        for key,value in dict(managed=False,unattended=True,staged=None,reboot=True,
                              block="held",packages=[],refresh=103).items():
            self.assertFalse(eligible({**self.report,key:value},"",102),key)

    def test_assignment(self):
        self.assertEqual(group("worker12"),"Workers")
        self.assertEqual(group("pve0"),"Proxmox")
        self.assertNotEqual(group("atlantis"),group("delta"))

    def test_windows_and_boot(self):
        from app.patching import timeline, retain_history
        r=dict(windows={"100":108,"110":118},boot=75,reboot=True,flag_at=115)
        retain_history(dict(checked=80),r,120)
        later=dict(boot=140,windows={},reboot=False)
        retain_history(r,later,150)
        events=[("h",t,"pkg","1","2","APT") for t in (116,112,105)]
        rows=timeline(later,events)
        self.assertEqual([x["at"] for x in rows],[140,110,100,75])
        self.assertEqual(len(rows[1]["packages"]),2)
        self.assertEqual(rows[1]["flag"],"Reboot required")
        self.assertIn("unknown",rows[2]["flag"])

    def test_no_inferred_reboot(self):
        from app.patching import timeline, retain_history
        r=dict(windows={"100":108},boot=120,reboot=True)
        retain_history(dict(checked=80),r,150)
        rows=timeline(r,[("h",105,"pkg","1","2","APT")])
        self.assertIn("unknown",rows[1]["flag"])
