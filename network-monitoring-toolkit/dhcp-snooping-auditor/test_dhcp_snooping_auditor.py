import tempfile, unittest
from pathlib import Path
from dhcp_snooping_auditor import audit

HEADER="interface,role,dhcp_snooping,trusted,portfast,bpdu_guard\n"
class AuditorTests(unittest.TestCase):
 def run_csv(self,body):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"x.csv"; p.write_text(HEADER+body,encoding="utf-8")
   return audit(p)
 def test_secure_access(self):
  self.assertEqual(self.run_csv("Gi1/0/1,access,yes,no,yes,yes\n")["finding_count"],0)
 def test_disabled_snooping(self):
  codes=[x["code"] for x in self.run_csv("Gi1/0/1,access,no,no,yes,yes\n")["findings"]]
  self.assertIn("DHCP_SNOOPING_DISABLED",codes)
 def test_trusted_access(self):
  codes=[x["code"] for x in self.run_csv("Gi1/0/1,access,yes,yes,yes,yes\n")["findings"]]
  self.assertIn("TRUSTED_ACCESS_PORT",codes)
 def test_untrusted_uplink(self):
  codes=[x["code"] for x in self.run_csv("Gi1/0/48,uplink,yes,no,no,no\n")["findings"]]
  self.assertIn("UNTRUSTED_UPLINK",codes)
 def test_edge_guard(self):
  codes=[x["code"] for x in self.run_csv("Gi1/0/1,access,yes,no,yes,no\n")["findings"]]
  self.assertIn("EDGE_STP_GUARD",codes)
 def test_bad_role_rejected(self):
  with self.assertRaises(ValueError): self.run_csv("Gi1/0/1,server,yes,no,yes,yes\n")
if __name__=="__main__": unittest.main()
