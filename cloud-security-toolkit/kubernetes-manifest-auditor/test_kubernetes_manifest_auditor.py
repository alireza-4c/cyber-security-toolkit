import unittest
from kubernetes_manifest_auditor import audit

class KubernetesManifestAuditorTests(unittest.TestCase):
    def test_privileged_container(self):
        obj = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [
            {"name": "c", "image": "nginx:1.25", "securityContext": {"privileged": True}}
        ]}}
        self.assertIn("PRIVILEGED_CONTAINER", {f["code"] for f in audit(obj)["findings"]})

    def test_host_namespaces_and_hostpath(self):
        obj = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {
            "hostNetwork": True, "hostPID": True, "volumes": [{"name": "h", "hostPath": {"path": "/"}}]
        }}
        codes = {f["code"] for f in audit(obj)["findings"]}
        self.assertTrue({"HOST_NETWORK", "HOST_PID", "HOST_PATH_VOLUME"}.issubset(codes))

    def test_cronjob_template_is_inspected(self):
        obj = {"kind": "CronJob", "metadata": {"name": "nightly"}, "spec": {"jobTemplate": {"spec": {
            "template": {"spec": {"containers": [{"name": "c", "image": "x:v1", "securityContext": {"privileged": True}}]}}
        }}}}
        self.assertIn("PRIVILEGED_CONTAINER", {f["code"] for f in audit(obj)["findings"]})

    def test_all_capabilities(self):
        obj = {"kind": "Pod", "spec": {"containers": [{"name": "c", "image": "x:v1",
            "securityContext": {"capabilities": {"add": ["ALL"]}}}]}}
        self.assertIn("ALL_CAPABILITIES_ADDED", {f["code"] for f in audit(obj)["findings"]})

    def test_secure_container_has_no_high_findings(self):
        obj = {"kind": "Pod", "spec": {"containers": [{"name": "c", "image": "x@sha256:abc",
            "securityContext": {"privileged": False, "allowPrivilegeEscalation": False,
            "runAsNonRoot": True, "readOnlyRootFilesystem": True}, "resources": {"limits": {"cpu": "1"}}}]}}
        self.assertFalse(any(f["severity"] in {"CRITICAL", "HIGH"} for f in audit(obj)["findings"]))

    def test_deployment_template(self):
        obj = {"kind": "Deployment", "metadata": {"name": "d"}, "spec": {"template": {"spec": {"containers": []}}}}
        self.assertEqual(audit(obj)["workloads_audited"], 1)

    def test_unknown_kind_ignored(self):
        self.assertEqual(audit({"kind": "Service", "metadata": {"name": "s"}})["workloads_audited"], 0)

    def test_top_level_array_and_kubernetes_list(self):
        pod = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": []}}
        self.assertEqual(audit([pod])["workloads_audited"], 1)
        self.assertEqual(audit({"kind": "List", "items": [pod]})["workloads_audited"], 1)

if __name__ == "__main__":
    unittest.main()
