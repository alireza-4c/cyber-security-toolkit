import csv, tempfile, unittest
from pathlib import Path
from zeek_conn_triage import analyze
FIELDS=["ts","id.orig_h","id.resp_h","id.resp_p","proto","conn_state"]
class AnalyzerTests(unittest.TestCase):
 def write(self,rows,fields=FIELDS):
  f=tempfile.NamedTemporaryFile("w",newline="",encoding="utf-8",delete=False); w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows); f.close(); self.addCleanup(Path(f.name).unlink); return f.name
 def row(self,ts,src="10.0.0.1",dst="192.0.2.1",port=443):
  return {"ts":str(ts),"id.orig_h":src,"id.resp_h":dst,"id.resp_p":str(port),"proto":"tcp","conn_state":"SF"}
 def test_regular_intervals(self):
  r=analyze(self.write([self.row(1000+i*60) for i in range(5)]),beacon_min=5); self.assertEqual(r["findings"][0]["type"],"regular_interval")
 def test_destination_fanout(self):
  r=analyze(self.write([self.row(1000+i,dst=f"192.0.2.{i+1}") for i in range(3)]),fanout_threshold=3); self.assertIn("destination_fanout",[x["type"] for x in r["findings"]])
 def test_port_fanout(self):
  r=analyze(self.write([self.row(1000+i,port=1000+i) for i in range(3)]),port_threshold=3); self.assertIn("port_fanout",[x["type"] for x in r["findings"]])
 def test_irregular_small_sample_clean(self):
  self.assertEqual(analyze(self.write([self.row(1000),self.row(1010),self.row(1050)]))["findings"],[])
 def test_missing_columns(self):
  with self.assertRaisesRegex(ValueError,"Missing required columns"): analyze(self.write([],fields=["ts","id.orig_h"]))
 def test_invalid_port(self):
  row=self.row(1000); row["id.resp_p"]="99999"
  with self.assertRaisesRegex(ValueError,"invalid destination port"): analyze(self.write([row]))
if __name__=="__main__": unittest.main()
