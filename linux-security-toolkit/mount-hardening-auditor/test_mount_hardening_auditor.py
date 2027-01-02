import unittest
from mount_hardening_auditor import audit

class MountAuditTests(unittest.TestCase):
    def test_missing_options_are_reported(self):
        r=audit({"filesystems":[{"target":"/tmp","options":"rw,relatime"}]})
        self.assertEqual({x["check"] for x in r["findings"]},{"missing-nodev","missing-nosuid","missing-noexec"})
    def test_hardened_tmp_is_clean(self):
        self.assertEqual(audit({"filesystems":[{"target":"/tmp","options":"rw,nodev,nosuid,noexec"}]})["findings"],[])
    def test_root_rw_is_informational(self):
        self.assertEqual(audit([{"target":"/","options":"rw,relatime"}])["findings"][0]["severity"],"INFO")
    def test_other_mounts_are_not_assumed(self):
        self.assertEqual(audit([{"target":"/srv/data","options":"rw"}])["findings"],[])
    def test_options_list_supported(self):
        self.assertEqual(audit([{"target":"/var/tmp","options":["rw","nodev","nosuid","noexec"]}])["findings"],[])
    def test_invalid_shape_rejected(self):
        with self.assertRaises(ValueError): audit({"filesystems":"not-a-list"})
    def test_invalid_target_rejected(self):
        with self.assertRaises(ValueError): audit([{"target":"tmp","options":"rw"}])

if __name__=="__main__": unittest.main()
