import csv, tempfile, unittest
from pathlib import Path
from windows_auth_triage import analyze
FIELDS=['TimeCreated','EventID','TargetUserName','IpAddress','LogonType','Status','WorkstationName']
class TriageTests(unittest.TestCase):
    def run_rows(self, rows):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); path=Path(tmp.name)/'events.csv'
        with path.open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=FIELDS); w.writeheader(); w.writerows(rows)
        return analyze(path)
    def row(self, minute, event, user='alice', ip='192.0.2.10'):
        return dict(TimeCreated=f'2026-12-23T08:{minute:02d}:00+03:30',EventID=event,TargetUserName=user,IpAddress=ip,LogonType='3',Status='0xC000006A',WorkstationName='LAB')
    def test_burst_detected(self): self.assertEqual(self.run_rows([self.row(i,4625) for i in range(5)])['findings'][0]['type'],'failure_burst')
    def test_success_correlation_escalates(self): self.assertEqual(self.run_rows([self.row(i,4625) for i in range(5)]+[self.row(6,4624)])['findings'][0]['severity'],'high')
    def test_lockout(self): self.assertEqual(self.run_rows([self.row(1,4740)])['findings'][0]['type'],'account_lockout')
    def test_non_auth_events_ignored(self): self.assertEqual(self.run_rows([self.row(1,4688)])['summary']['events_processed'],0)
    def test_below_threshold_no_finding(self): self.assertEqual(self.run_rows([self.row(i,4625) for i in range(4)])['findings'],[])
    def test_rolling_window(self): self.assertEqual(self.run_rows([self.row(i,4625) for i in [0,1,2,3,4,20]])['findings'][0]['peak_in_window'],5)
if __name__=='__main__': unittest.main()
