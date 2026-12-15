import unittest, tempfile
from pathlib import Path
from firewall_policy_auditor import audit_rows, load_csv, FIELDS
class AuditorTests(unittest.TestCase):
 def row(self,**kw):
  r={k:"" for k in FIELDS}; r.update({"Enabled":"True","Direction":"Inbound","Action":"Allow","Profile":"Domain","RemoteAddress":"10.0.0.0/24","LocalPort":"443","Program":"C:\\server.exe"}); r.update(kw); return r
 def test_rdp_any(self): self.assertIn("RDP_ANY_REMOTE",{x["code"] for x in audit_rows([self.row(RemoteAddress="Any",LocalPort="3389")])["findings"]})
 def test_smb_any(self): self.assertIn("SMB_ANY_REMOTE",{x["code"] for x in audit_rows([self.row(RemoteAddress="0.0.0.0/0",LocalPort="445")])["findings"]})
 def test_disabled_ignored(self): self.assertEqual(audit_rows([self.row(Enabled="False")])["summary"]["findings"],0)
 def test_block_ignored(self): self.assertEqual(audit_rows([self.row(Action="Block")])["summary"]["findings"],0)
 def test_scoped_remote(self): self.assertNotIn("INBOUND_ANY_REMOTE",{x["code"] for x in audit_rows([self.row()])["findings"]})
 def test_schema(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"bad.csv"; p.write_text("Name,Enabled\nx,True\n")
   with self.assertRaises(ValueError): load_csv(p)
if __name__=="__main__": unittest.main()
