import json, tempfile, unittest
from pathlib import Path
from s3_public_access_auditor import audit, main
class AuditorTests(unittest.TestCase):
 def test_public_wildcard_policy_detected(self):
  r=audit({"Policy":{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::demo/*"}}})
  self.assertEqual(r["findings"][0]["code"],"PUBLIC_POLICY_ALLOW")
 def test_non_public_principal_not_flagged(self):
  block={k:True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")}
  r=audit({"Policy":{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"s3:GetObject"}},"PublicAccessBlockConfiguration":block})
  self.assertEqual(r["finding_count"],0)
 def test_missing_block_config_review(self):
  self.assertEqual(audit({})["findings"][0]["code"],"PUBLIC_ACCESS_BLOCK_MISSING")
 def test_each_false_block_setting_flagged(self):
  r=audit({"PublicAccessBlockConfiguration":{"BlockPublicAcls":False,"IgnorePublicAcls":True,"BlockPublicPolicy":False,"RestrictPublicBuckets":True}})
  self.assertEqual(len(r["findings"]),2)
 def test_json_policy_string_supported(self):
  policy=json.dumps({"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket"}})
  block={k:True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")}
  self.assertEqual(audit({"Policy":policy,"PublicAccessBlockConfiguration":block})["finding_count"],1)
 def test_cli_exit_code(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"input.json"; p.write_text('{"Policy":{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}}}')
   self.assertEqual(main([str(p),"--json"]),1)
if __name__=="__main__": unittest.main()
