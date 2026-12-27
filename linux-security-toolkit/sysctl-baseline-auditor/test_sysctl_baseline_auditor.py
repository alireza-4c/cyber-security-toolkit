import tempfile, unittest
from pathlib import Path
from sysctl_baseline_auditor import audit, parse_config
class AuditorTests(unittest.TestCase):
 def run_cfg(self,text):
  f=tempfile.NamedTemporaryFile("w",encoding="utf-8",delete=False)
  f.write(text); f.close()
  self.addCleanup(Path(f.name).unlink,missing_ok=True)
  return audit(f.name)
 def test_missing_controls_reported(self):
  r=self.run_cfg("")
  self.assertEqual(r["checked_controls"],10)
  self.assertEqual(len(r["findings"]),10)
 def test_compliant_config_clean(self):
  from sysctl_baseline_auditor import RULES
  text="\n".join(f"{k} = {v[0]}" for k,v in RULES.items())
  self.assertEqual(self.run_cfg(text)["findings"],[])
 def test_mismatch_reports_line(self):
  r=self.run_cfg("kernel.dmesg_restrict = 0")
  f=next(x for x in r["findings"] if x["key"]=="kernel.dmesg_restrict")
  self.assertEqual(f["status"],"MISMATCH"); self.assertEqual(f["line"],1)
 def test_comments_ignored(self):
  r=self.run_cfg("# kernel.dmesg_restrict = 0\n; fs.suid_dumpable = 1")
  self.assertTrue(all(x["status"]=="MISSING" for x in r["findings"]))
 def test_last_assignment_wins_within_file(self):
  vals,_=parse_config(self._write("kernel.dmesg_restrict=0\nkernel.dmesg_restrict=1"))
  self.assertEqual(vals["kernel.dmesg_restrict"]["value"],"1")
 def _write(self,text):
  f=tempfile.NamedTemporaryFile("w",delete=False); f.write(text); f.close()
  self.addCleanup(Path(f.name).unlink,missing_ok=True); return f.name
 def test_parse_warning(self):
  self.assertEqual(len(self.run_cfg("bad =\n").get("parse_warnings",[])),1)
if __name__=="__main__": unittest.main()
