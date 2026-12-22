import unittest
from kubernetes_rbac_auditor import audit_objects

class RbacAuditorTests(unittest.TestCase):
    def test_wildcards_are_reported(self):
        doc = {"kind":"ClusterRole","metadata":{"name":"wide"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}
        findings = audit_objects(doc)
        self.assertEqual(len(findings), 3)
        self.assertEqual({f["severity"] for f in findings}, {"HIGH", "MEDIUM"})

    def test_cluster_admin_binding_is_critical(self):
        doc = {"kind":"ClusterRoleBinding","metadata":{"name":"admins"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"alice"}]}
        findings = audit_objects(doc)
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_broad_system_group_is_reported(self):
        doc = {"kind":"RoleBinding","metadata":{"name":"public"},"roleRef":{"kind":"Role","name":"reader"},"subjects":[{"kind":"Group","name":"system:unauthenticated"}]}
        self.assertEqual(len(audit_objects(doc)), 1)

    def test_safe_narrow_role_has_no_findings(self):
        doc = {"kind":"Role","metadata":{"name":"pod-reader","namespace":"dev"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}
        self.assertEqual(audit_objects(doc), [])

    def test_list_and_array_inputs(self):
        item = {"kind":"ClusterRole","metadata":{"name":"x"},"rules":[{"verbs":["*"],"resources":["pods"],"apiGroups":[""]}]}
        self.assertEqual(len(audit_objects({"kind":"List","items":[item]})), 1)
        self.assertEqual(len(audit_objects([item])), 1)

    def test_invalid_input_raises(self):
        with self.assertRaises(ValueError):
            audit_objects("not an object")

if __name__ == "__main__":
    unittest.main()
