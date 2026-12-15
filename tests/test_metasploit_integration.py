import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.metasploit_integration import MetasploitIntegration
from core.report_generator import ReportGenerator


SAMPLE_NMAP = {"hosts": [{
    "status": "up",
    "addresses": [{"type": "ipv4", "address": "10.0.2.15"}],
    "open_ports": [
        {"port": 80, "state": "open", "service": "http", "product": "Apache", "protocol": "tcp"},
        {"port": 22, "state": "open", "service": "ssh", "product": "OpenSSH", "protocol": "tcp"},
    ],
}]}


class TestMetasploitIntegration(unittest.TestCase):
    def setUp(self):
        self.integration = MetasploitIntegration()

    def test_options_are_scoped_and_path_aware(self):
        plans = self.integration.candidates(SAMPLE_NMAP, "http://10.0.2.15/DVWA/")
        names = {p.action_id for p in plans}
        self.assertEqual(names, {"msf_http_title", "msf_http_version", "msf_ssh_version"})
        title_plan = next(p for p in plans if p.action_id == "msf_http_title")
        self.assertIn("set TARGETURI /DVWA/", title_plan.script_lines)
        self.assertIn("run", title_plan.script_lines)
        self.assertNotIn("exploit", title_plan.script_lines)

    def test_reject_public_loopback_and_redirected_host(self):
        for target in ["127.0.0.1", "8.8.8.8", "0.0.0.0", "169.254.1.1"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.integration.private_ip(target)
        with self.assertRaises(ValueError):
            self.integration.application_path("http://10.0.2.16/DVWA/", "10.0.2.15", 80)
        with self.assertRaises(ValueError):
            self.integration.application_path("http://10.0.2.15/DVWA/;set PAYLOAD foo", "10.0.2.15", 80)
        with self.assertRaises(ValueError):
            self.integration.application_path("http://10.0.2.15:8080/DVWA/", "10.0.2.15", 80)

    def test_untrusted_policy_cannot_add_exploit(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp)/"msf.yaml"
            policy.write_text('''max_actions_per_host: 6
modules:
  msf_unauthorized_exploit:
    enabled: true
    module: exploit/windows/smb/ms17_010_eternalblue
  msf_http_title:
    enabled: true
    module: exploit/windows/smb/ms17_010_eternalblue
''')
            integration = MetasploitIntegration(policy)
            self.assertEqual(integration.candidates(SAMPLE_NMAP), [])

    def test_execute_redacts_and_persists_resource(self):
        plan = next(p for p in self.integration.candidates(SAMPLE_NMAP, "http://10.0.2.15/DVWA/")
                    if p.action_id == "msf_http_title")
        fake = SimpleNamespace(returncode=0, stdout=("[*] Auxiliary module execution completed\n"
                        "Set-Cookie: PHPSESSID=verysecretsessionvalue\n"), stderr="")
        with tempfile.TemporaryDirectory() as tmp, \
             patch("core.metasploit_integration.shutil.which", return_value="/usr/bin/msfconsole"), \
             patch("core.metasploit_integration.subprocess.run", return_value=fake) as subprocess_run:
            result = self.integration.execute(plan, Path(tmp), sequence=1)
            self.assertEqual(result["status"], "completed")
            self.assertFalse(result["finding_confirmed"])
            self.assertIn("[REDACTED:COOKIE]", Path(result["evidence_file"]).read_text())
            self.assertNotIn("verysecretsessionvalue", Path(result["evidence_file"]).read_text())
            self.assertIn("set TARGETURI /DVWA/", Path(result["resource_file"]).read_text())
            args = subprocess_run.call_args[0][0]
            self.assertEqual(args[:2], ["/usr/bin/msfconsole", "-q"])
            self.assertEqual(subprocess_run.call_args.kwargs["shell"], False)

    def test_multi_path_menu(self):
        answers = iter(["yes", "1,2", "yes", "yes", "0"])
        with tempfile.TemporaryDirectory() as tmp, \
             patch("core.metasploit_integration.shutil.which", return_value="/usr/bin/msfconsole"), \
             patch.object(self.integration, "execute", side_effect=lambda p, *_: {"status": "completed", "module": p.module}):
            results = self.integration.interactive(
                {"hosts": [dict(SAMPLE_NMAP["hosts"][0], open_ports=SAMPLE_NMAP["hosts"][0]["open_ports"][:1])]},
                Path(tmp), input_fn=lambda prompt: next(answers), output_fn=lambda message: None)
            self.assertEqual(len(results), 2)
            self.assertNotEqual(results[0]["module"], results[1]["module"])

    def test_json_and_html_include_metasploit(self):
        scan = {
            "target": "10.0.2.15",
            "command": SimpleNamespace(tool_name="nmap", target="10.0.2.15", arguments=[]),
            "command_preview": ["nmap", "10.0.2.15"],
            "execution_result": SimpleNamespace(success=True, parsed_output=SAMPLE_NMAP),
            "validation_result": None,
            "ai_result": None,
            "controlled_followups": [{"status": "completed", "hypothesis_title": "Test", "action_id": "http_headers"}],
            "metasploit_results": [{"status": "completed", "module": "auxiliary/scanner/http/title", "target": "10.0.2.15", "port": 80}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            session = SimpleNamespace(session_path=tmp, session_id="demo", status="completed")
            paths = ReportGenerator().generate(session, "10.0.2.15", None, [scan])
            data = json.loads(Path(paths["json"]).read_text())
            html = Path(paths["html"]).read_text()
            self.assertEqual(data["summary"]["metasploit_checks_completed"], 1)
            self.assertEqual(data["summary"]["controlled_followups_completed"], 1)
            self.assertIn("auxiliary/scanner/http/title", html)


if __name__ == "__main__":
    unittest.main()
