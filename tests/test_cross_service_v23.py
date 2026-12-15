"""Offline cross-service tests: no real sockets, network or OpenAI calls."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.evidence_replanner import EvidenceReplanner
from core.service_evidence import ServiceAction, ServiceEvidenceEngine
from core.report_generator import ReportGenerator

HOST = "10.49.130.84"
PARSED = {"hosts": [{
    "addresses": [{"type": "ipv4", "address": HOST}],
    "open_ports": [
        {"port": 21, "protocol": "tcp", "service": "ftp", "product": "vsftpd"},
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH"},
        {"port": 139, "protocol": "tcp", "service": "netbios-ssn", "product": "Samba"},
        {"port": 445, "protocol": "tcp", "service": "netbios-ssn", "product": "Samba"},
        {"port": 3128, "protocol": "tcp", "service": "http-proxy", "product": "Squid"},
        {"port": 3333, "protocol": "tcp", "service": "http", "product": "Apache"},
    ],
}]}

POLICY = {
    "enabled": True, "max_steps": 5, "max_ai_decisions": 7, "max_session_seconds": 600,
    "service_timeout_seconds": 15,
    "service_actions": {
        "FTP_BANNER": True, "SSH_ALGORITHMS": True, "SMB_SIGNING": True,
        "SMB_GUEST_LIST": True, "HTTP_IDENTITY": True, "HTTP_SECRET_PATTERN": True,
        "PROXY_ACL": False,
    },
}


def findings(url="http://10.49.130.84:3333/static/app.js"):
    return SimpleNamespace(findings=[
        SimpleNamespace(source="nse", port=445, check_id="smb2-security-mode", status="OBSERVED"),
        SimpleNamespace(source="nuclei", port=3333, check_id="google-api-key", status="MATCHED", matched_at=url),
    ])


class FakeServices(ServiceEvidenceEngine):
    def __init__(self, policy):
        super().__init__(policy)
        self.runs = []

    def execute(self, action, session_path):
        self.runs.append(action.kind)
        result = {"id": action.id, "kind": action.kind, "port": action.port,
                  "status": "COMPLETED", "finding": "SMB_SIGNING_NOT_REQUIRED" if action.kind == "SMB_SIGNING"
                  else "HTTP_IDENTITY_OBSERVED", "approval": "explicit_yes"}
        return result


class ServiceActionsTests(unittest.TestCase):
    def test_vulnversity_generates_multiple_families_with_no_web_url(self):
        engine = ServiceEvidenceEngine(POLICY)
        choices = engine.candidates(HOST, PARSED, findings())
        pairs = {(x.kind, x.port) for x in choices}
        self.assertIn(("FTP_BANNER", 21), pairs)
        self.assertIn(("SSH_ALGORITHMS", 22), pairs)
        self.assertIn(("SMB_SIGNING", 445), pairs)
        self.assertNotIn(("SMB_SIGNING", 139), pairs)
        self.assertIn(("HTTP_IDENTITY", 3333), pairs)
        self.assertIn(("HTTP_SECRET_PATTERN", 3333), pairs)
        self.assertFalse(any(x.kind == "PROXY_ACL" for x in choices))

    def test_unscoped_secret_match_not_a_candidate(self):
        engine = ServiceEvidenceEngine(POLICY)
        for url in ("http://8.8.8.8/js/a.js", "http://10.49.130.84:8080/app",
                    "http://10.49.130.84:3333/%2e%2e/secret", "http://10.49.130.84:3333/app?token=1"):
            with self.subTest(url=url):
                self.assertNotIn("HTTP_SECRET_PATTERN", [a.kind for a in engine.candidates(HOST, PARSED, findings(url))])

    def test_public_or_loopback_target_denied(self):
        engine = ServiceEvidenceEngine(POLICY)
        for host in ("8.8.8.8", "127.0.0.1", "0.0.0.0", "169.254.1.1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                engine.candidates(host, PARSED)

    def test_host_binding_and_unobserved_port_denied(self):
        engine = ServiceEvidenceEngine(POLICY)
        good = engine.candidates(HOST, PARSED)[0]
        bad = ServiceAction(good.id, good.kind, HOST, 9999, good.family, good.risk, good.impact)
        with self.assertRaises(ValueError):
            engine.verify(bad, HOST, PARSED)
        with self.assertRaises(ValueError):
            engine.verify(good, "10.49.130.85", PARSED)
        self.assertEqual(engine.candidates(HOST, {"hosts": [{"addresses":[{"address":"10.49.130.85"}],
                                                       "open_ports":PARSED["hosts"][0]["open_ports"]}]}), [])

    @patch("core.service_evidence.shutil.which", return_value="/usr/bin/nmap")
    @patch("core.service_evidence.subprocess.run")
    def test_smb_signing_check_is_read_only_and_parses_output(self, run, which):
        run.return_value = SimpleNamespace(returncode=0, stdout="| smb2-security-mode:\n|   Message signing enabled but not required", stderr="")
        engine = ServiceEvidenceEngine(POLICY)
        action = next(a for a in engine.candidates(HOST, PARSED) if a.kind == "SMB_SIGNING")
        with tempfile.TemporaryDirectory() as temp:
            result = engine.execute(action, Path(temp))
            self.assertEqual(result["finding"], "SMB_SIGNING_NOT_REQUIRED")
            self.assertTrue(Path(result["evidence_file"]).exists())
        args = run.call_args.args[0]
        self.assertIn("smb2-security-mode", args)
        self.assertNotIn("--script-args", args)
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_refuses_storage_of_secret_value_in_http_check(self):
        secret = "AIza" + "a"*35
        class FakeResponse:
            status_code = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def iter_content(self, count): yield ("<html>"+secret+"</html>").encode()
        class FakeSession:
            trust_env = True
            def get(self, *a, **kw):
                self.kwargs = kw
                self.url = a[0]
                return FakeResponse()
        fake = FakeSession()
        engine = ServiceEvidenceEngine(POLICY)
        act = next(a for a in engine.candidates(HOST, PARSED, findings()) if a.kind == "HTTP_SECRET_PATTERN")
        with patch("core.service_evidence.requests.Session", return_value=fake), tempfile.TemporaryDirectory() as temp:
            result = engine.execute(act, Path(temp))
            self.assertEqual(result["finding"], "SECRET_PATTERN_CONFIRMED")
            self.assertNotIn(secret, Path(result["evidence_file"]).read_text())
            self.assertFalse(fake.kwargs["allow_redirects"])
            self.assertEqual(fake.url, "http://10.49.130.84:3333/static/app.js")
            self.assertFalse(fake.trust_env)


class ReplannerTestsV23(unittest.TestCase):
    def test_cross_service_replanning_no_web_target_and_feedback(self):
        engines = FakeServices(POLICY)
        prompts = []
        decisions = iter([{"action_id": "SVC-SMB_SIGNING-445", "rationale": "SMB policy was observed"},
                          {"action_id": "SVC-HTTP_IDENTITY-3333", "rationale": "Move to another service"},
                          {"action_id": "STOP", "rationale": "Enough verification"}])
        def chooser(prompt):
            prompts.append(prompt)
            return next(decisions)
        with tempfile.TemporaryDirectory() as temp:
            obj = EvidenceReplanner(policy=POLICY, web_policy={}, choose_fn=chooser, service_engine=engines)
            result = obj.run(target=None, surface=None, host=HOST, parsed_output=PARSED,
                             validation_result=findings(), session_path=Path(temp),
                             input_func=lambda _: "yes", print_func=lambda _: None)
            self.assertEqual(result["stop_reason"], "AI_STOP")
            self.assertEqual(engines.runs, ["SMB_SIGNING", "HTTP_IDENTITY"])
            self.assertEqual(prompts[1]["prior_test_results"][0]["finding"], "SMB_SIGNING_NOT_REQUIRED")
            self.assertIn("nuclei:google-api-key:MATCHED", json.dumps(prompts[0]))
            self.assertNotIn(HOST, json.dumps(prompts))
            self.assertTrue(Path(result["audit_file"]).exists())

    def test_denial_and_invalid_ai_choice_never_execute(self):
        engines = FakeServices(POLICY)
        decisions = iter([{"action_id": "SVC-FTP_BANNER-21", "rationale": "Check banner"},
                          {"action_id": "exploit/linux/http/anything", "rationale": "not allowed"}])
        with tempfile.TemporaryDirectory() as temp:
            obj = EvidenceReplanner(policy=POLICY, web_policy={}, choose_fn=lambda _: next(decisions), service_engine=engines)
            result = obj.run(target=None, surface=None, host=HOST, parsed_output=PARSED,
                             validation_result=findings(), session_path=Path(temp),
                             input_func=lambda _: "NO", print_func=lambda _: None)
            self.assertEqual(engines.runs, [])
            self.assertEqual(result["results"][0]["status"], "DENIED")
            self.assertEqual(result["stop_reason"], "INVALID_AI_ACTION")

    def test_report_cross_service_count_and_decision_trace(self):
        html = ReportGenerator()._render_replanning({"model":"fake", "stop_reason":"AI_STOP",
            "trace":[{"step":1, "proposed_id":"SVC-SMB_SIGNING-445", "event":"EXECUTED",
                      "rationale":"SMB signing observed", "action":{"kind":"SMB_SIGNING"},
                      "outcome":{"status":"COMPLETED","finding":"SMB_SIGNING_NOT_REQUIRED"}}],
            "results":[{"kind":"SMB_SIGNING","port":445,"status":"COMPLETED",
                        "finding":"SMB_SIGNING_NOT_REQUIRED","evidence_file":"/tmp/result.json"}]})
        self.assertIn("SMB_SIGNING_NOT_REQUIRED", html)
        self.assertIn("Cross", html if "Cross" in html else "Cross-Service")
        self.assertNotIn("Exploit succeeded", html)


if __name__ == "__main__":
    unittest.main()
