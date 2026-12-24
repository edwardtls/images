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
