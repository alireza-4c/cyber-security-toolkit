import unittest
from k8s_networkpolicy_auditor import audit
class AuditTests(unittest.TestCase):
 def p(self,s): return {"kind":"NetworkPolicy","metadata":{"name":"demo","namespace":"lab"},"spec":s}
 def test_empty_selector(self): self.assertIn("SELECTS_ALL_PODS",[x["code"] for x in audit(self.p({"podSelector":{}}))])
 def test_ingress_deny(self): self.assertIn("INGRESS_DEFAULT_DENY",[x["code"] for x in audit(self.p({"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Ingress"]}))])
 def test_open_peer(self): self.assertIn("WIDE_OPEN_PEER",[x["code"] for x in audit(self.p({"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{}]}]}))])
 def test_public_cidr(self): self.assertIn("INTERNET_WIDE_CIDR",[x["code"] for x in audit(self.p({"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}))])
 def test_all_ports(self): self.assertIn("ALL_PORTS",[x["code"] for x in audit(self.p({"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"team":"x"}}]}],"ports":[]}]}))])
 def test_list(self): self.assertTrue(audit({"kind":"List","items":[self.p({"podSelector":{}})]}))
if __name__=="__main__": unittest.main()
