"""Offline engineering tests for the four v2.3 improvements; no network calls."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.assessment_common import authorized_yes, normalize_signals, signals_for_action
from core.benchmarking import evaluate_report
from core.evidence_replanner import EvidenceReplanner
from core.verification_outcomes import verification_label
from core.web_discovery import WebDiscovery
from core.web_target import WebTarget
from models.attack_surface import AttackSurface

HOST = "10.49.130.84"
PARSED = {"hosts": [{"addresses": [{"address": HOST}], "open_ports": [
    {"port": 139, "protocol": "tcp", "service": "netbios-ssn", "product": "Samba"},
    {"port": 445, "protocol": "tcp", "service": "netbios-ssn", "product": "Samba"},
    {"port": 3333, "protocol": "tcp", "service": "http", "product": "Apache"},
]}]}
VAL = SimpleNamespace(findings=[
    SimpleNamespace(source="nse", check_id="smb2-security-mode", port=445, status="OBSERVED",
                    evidence=["Message signing enabled but not required"]),
    SimpleNamespace(source="nuclei", check_id="google-api-key", port=3333, status="MATCHED",
                    evidence=["AIza" + "x"*35], matched_at="http://10.49.130.84:3333/js/app.js"),
    SimpleNamespace(source="nse", check_id="smb2-security-mode", port=445, status="OBSERVED",
                    evidence=["Message signing enabled but not required"]),
])
POLICY = {"service_actions": {"SMB_SIGNING": True, "HTTP_SECRET_PATTERN": True, "HTTP_IDENTITY": True},
          "max_steps": 2, "max_ai_decisions": 3}


class SyntheticResponse:
    status_code = 200
    encoding = "utf-8"
    headers = {"Content-Type": "text/html"}
    def __init__(self, text): self.body = text
    def iter_content(self, chunk_size): yield self.body.encode()
    def close(self): pass


class SyntheticSession:
    trust_env = True
    headers = None
    def __init__(self): self.headers = {}; self.visited = []
    def get(self, url, **kwargs):
        self.visited.append(url)
        if url.endswith("/extra/"):
            return SyntheticResponse('<form method="GET"><input name="name"></form>')
        if url.endswith("/page/"):
            return SyntheticResponse("<html>No more links</html>")
        return SyntheticResponse('<a href="http://8.8.8.8/outside">outside</a><a href="page/">page</a>')


class EngineeringTests(unittest.TestCase):
    def test_evidence_normalization_deduplicates_and_redacts(self):
        sig = normalize_signals(PARSED, VAL, HOST)
        self.assertEqual(len([s for s in sig if s.check == "smb2-security-mode"]), 1)
        self.assertNotIn("AIza", json.dumps([s.as_dict() for s in sig]))
        self.assertIn("EV-", sig[0].id)
        self.assertTrue(signals_for_action("SMB_SIGNING",445,sig))

    def test_candidate_questions_link_to_evidence(self):
        p = EvidenceReplanner(policy=POLICY, web_policy={}, choose_fn=lambda _: {"action_id":"STOP", "rationale":"stop"})
        actions = p._candidates(None, None, VAL, host=HOST, parsed_output=PARSED)
        smb = next(a for a in actions if a.kind == "SMB_SIGNING")
        secret = next(a for a in actions if a.kind == "HTTP_SECRET_PATTERN")
        self.assertEqual(smb.priority, 1)
        self.assertIn("signing", smb.verification_question.lower())
        self.assertTrue(secret.evidence_refs)
        self.assertNotIn("AIza", json.dumps([a.prompt_record() for a in actions]))

    @patch("core.web_discovery.requests.Session", return_value=SyntheticSession())
    def test_coverage_truncation_and_out_of_scope_protection(self, _):
        target = WebTarget.from_url("10.0.2.15", "http://10.0.2.15/DVWA/")
        surface = WebDiscovery(max_pages=1, supplemental_paths=["extra/", "http://8.8.8.8/"]).discover(target)
        self.assertIn("REQUEST_CAP_REACHED", surface.coverage["warnings"])
        self.assertEqual(surface.coverage["pages_fetched"], 1)
        self.assertFalse(surface.coverage["complete"])

    @patch("core.web_discovery.requests.Session", return_value=SyntheticSession())
    def test_configured_bounded_supplemental_discovery(self, _):
        target = WebTarget.from_url("10.0.2.15", "http://10.0.2.15/DVWA/")
        surface = WebDiscovery(max_pages=5, supplemental_paths=["/extra/"]).discover(target)
        self.assertEqual(len(surface.forms), 1)
        self.assertEqual(surface.forms[0].parameters.keys(), {"name"})
        self.assertEqual(surface.coverage["stats"]["supplemental_requests"], 1)

    def test_dom_based_xss_not_misclassified_as_reflection(self):
        self.assertNotIn("HTML_REFLECTION", WebDiscovery._candidate_tests("/vulnerabilities/xss_d/", {"default":""}, "GET"))
        self.assertNotIn("HTML_REFLECTION", WebDiscovery._candidate_tests("/vulnerabilities/xss_s/", {"name":""}, "POST"))
        self.assertIn("HTML_REFLECTION", WebDiscovery._candidate_tests("/vulnerabilities/xss_r/", {"name":""}, "GET"))

    def test_verification_semantics_are_narrow(self):
        self.assertEqual(verification_label({"status":"COMPLETED", "finding":"HTML_REFLECTION_CONFIRMED"}), "HTML_REFLECTION_ONLY")
        self.assertEqual(verification_label({"status":"COMPLETED", "finding":"SECRET_PATTERN_CONFIRMED"}), "SECRET_PATTERN_ONLY")
        self.assertEqual(verification_label({"status":"COMPLETED", "finding":"HTTP_IDENTITY_OBSERVED"}), "OBSERVATION_ONLY")
        self.assertEqual(verification_label({"status":"DENIED", "finding":"NOT_TESTED"}), "NOT_EXECUTED_DENIED")

    def test_explicit_approval_case_insensitive_but_no_shortcut(self):
        for choice in ("YES", "yes", "YeS", " YES "):
            self.assertTrue(authorized_yes(choice))
        for choice in ("y", "", "no", "YES PLEASE"):
            self.assertFalse(authorized_yes(choice))

    def test_offline_benchmark_with_independent_truth(self):
        report = {"scans":[{"web_attack_results":[
            {"kind":"SQLI", "status":"COMPLETED", "finding":"SQLI_CONFIRMED_BY_TOOL", "url":"http://10.0.2.15/DVWA/vulnerabilities/sqli/", "parameter":"id"},
            {"kind":"HTML_REFLECTION", "status":"DENIED", "finding":"NOT_TESTED", "url":"http://10.0.2.15/DVWA/vulnerabilities/xss_r/", "parameter":"name"}], "replanning": {"results":[]}}]}
        truth = {"cases":[
            {"id":"1", "kind":"SQLI", "url_path":"/DVWA/vulnerabilities/sqli/", "parameter":"id", "expected_positive":True, "positive_findings":["SQLI_CONFIRMED_BY_TOOL"]},
            {"id":"2", "kind":"HTML_REFLECTION", "url_path":"/DVWA/vulnerabilities/xss_r/", "parameter":"name", "expected_positive":True, "positive_findings":["HTML_REFLECTION_CONFIRMED"]}]}
        stats = evaluate_report(report,truth)
        self.assertEqual(stats["counts"]["TP"], 1)
        self.assertEqual(stats["counts"]["INCONCLUSIVE"], 1)
        self.assertEqual(stats["counts"]["TN"], 0)
        self.assertEqual(stats["tested_case_coverage"], .5)

    def test_no_ground_truth_cannot_produce_accuracy(self):
        with self.assertRaises(ValueError):
            evaluate_report({"scans":[]},{"cases":[]})


if __name__ == "__main__":
    unittest.main()
