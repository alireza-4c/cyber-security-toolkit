import unittest
from task_auditor import audit

class TaskAuditorTests(unittest.TestCase):
    def test_encoded_powershell(self):
        r=audit({"tasks":[{"name":"Updater","enabled":True,"principal":"SYSTEM","actions":[{"command":"powershell.exe","arguments":"-EncodedCommand QQ=="}]}]})
        self.assertIn("ENCODED_POWERSHELL_ARGUMENT",[x["rule"] for x in r["findings"]])
    def test_system_script_task(self):
        r=audit({"tasks":[{"name":"Job","enabled":True,"principal":"SYSTEM","actions":[{"command":"cmd.exe","arguments":"/c whoami"}]}]})
        self.assertIn("HIGH_PRIVILEGE_SCRIPT_TASK",[x["rule"] for x in r["findings"]])
    def test_network_reference(self):
        r=audit({"tasks":[{"name":"Remote","enabled":True,"actions":[{"command":"C:/tools/agent.exe","arguments":"https://example.invalid/a"}]}]})
        self.assertEqual(r["findings"][0]["rule"],"REMOTE_OR_NETWORK_REFERENCE")
    def test_unc_reference(self):
        r=audit({"tasks":[{"name":"Remote","enabled":True,"actions":[{"command":r"\\\\server\\share\\agent.exe"}]}]})
        self.assertIn("REMOTE_OR_NETWORK_REFERENCE",[x["rule"] for x in r["findings"]])
    def test_windows_path_basename(self):
        r=audit({"tasks":[{"name":"Shell","enabled":True,"actions":[{"command":r"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}]}]})
        self.assertIn("SCRIPT_OR_LOLBIN_ACTION",[x["rule"] for x in r["findings"]])
    def test_disabled_task_ignored(self):
        self.assertEqual(audit({"tasks":[{"name":"Off","enabled":False,"actions":[{"command":"powershell.exe"}]}]})["finding_count"],0)
    def test_clean_task(self):
        self.assertEqual(audit({"tasks":[{"name":"Backup","enabled":True,"principal":"USER","actions":[{"command":"C:/Program Files/backup.exe"}]}]})["finding_count"],0)
    def test_invalid_schema(self):
        with self.assertRaises(ValueError): audit({"tasks":{}})

if __name__ == "__main__": unittest.main()
