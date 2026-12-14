import unittest
from systemd_unit_auditor import audit_unit

class UnitAuditorTests(unittest.TestCase):
    def test_root_service_flagged(self):
        self.assertIn("SERVICE_RUNS_AS_ROOT", {x["rule"] for x in audit_unit("[Service]\nUser=root\n")})
    def test_unset_user_flagged(self):
        self.assertIn("SERVICE_USER_UNSET", {x["rule"] for x in audit_unit("[Service]\nExecStart=/usr/bin/example\n")})
    def test_hardening_enabled_not_flagged(self):
        text = "[Service]\nUser=svc\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\n"
        rules = {x["rule"] for x in audit_unit(text)}
        self.assertFalse({"NO_NEW_PRIVILEGES_DISABLED","PRIVATE_TMP_DISABLED","PROTECT_SYSTEM_WEAK","PROTECT_HOME_WEAK"} & rules)
    def test_powerful_capability_flagged(self):
        self.assertIn("BROAD_CAPABILITY_BOUND", {x["rule"] for x in audit_unit("[Service]\nUser=svc\nCapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_BIND_SERVICE\n")})
    def test_shell_invocation_flagged(self):
        self.assertIn("SHELL_EXEC_START", {x["rule"] for x in audit_unit("[Service]\nUser=svc\nExecStart=/bin/sh -c echo test\n")})
    def test_missing_service_section(self):
        self.assertIn("SERVICE_SECTION_MISSING", {x["rule"] for x in audit_unit("[Unit]\nDescription=Example\n")})

if __name__ == "__main__": unittest.main()
