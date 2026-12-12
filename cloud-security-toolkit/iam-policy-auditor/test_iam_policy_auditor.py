import unittest
from iam_policy_auditor import audit

class PolicyAuditTests(unittest.TestCase):
    def test_detects_wildcard_action_and_resource(self):
        r=audit({"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}})
        self.assertEqual({x["code"] for x in r["findings"]},{"WILDCARD_ACTION","WILDCARD_RESOURCE"})
    def test_detects_public_principal(self):
        r=audit({"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::demo/*","Principal":"*"}]})
        self.assertIn("PUBLIC_PRINCIPAL",[x["code"] for x in r["findings"]])
    def test_deny_wildcards_not_flagged_as_grants(self):
        r=audit({"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}})
        self.assertEqual(r["findings"],[])
    def test_single_and_multiple_statements(self):
        self.assertEqual(audit({"Statement":[]})["statement_count"],0)
        self.assertEqual(audit({"Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}]})["finding_count"],1)
    def test_invalid_document_rejected(self):
        with self.assertRaises(ValueError): audit([])
if __name__=="__main__": unittest.main()
