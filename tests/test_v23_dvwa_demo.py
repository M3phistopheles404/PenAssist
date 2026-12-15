"""Offline tests for v2.3 DVWA proof, explanations, report and cleanup safety."""
from __future__ import annotations
from pathlib import Path
from tempfile import TemporaryDirectory
import re
import unittest
from unittest.mock import patch

from core.dvwa_demo_exploits import DvwaDemoEngine, interactive_dvwa_demo
from core.web_target import WebTarget
from core.layman_explanations import action_explanation, finding_explanation
from core.report_generator import ReportGenerator
from models.attack_surface import AttackSurface, WebForm


class FakeResponse:
    def __init__(self, text: str, status: int = 200):
        self.text = text
        self.status_code = status
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def iter_content(self, size): yield self.text.encode()


class FakeSession:
    def __init__(self, mode="success"):
        self.mode = mode
        self.trust_env = True
        self.posted = []
        self.gets = []
    def get(self, url, **kwargs):
        self.gets.append((url, kwargs))
        return FakeResponse('<html><form action="#" method="post"><input name="ip"><input name="Submit"></form></html>')
    def post(self, url, data, **kwargs):
        self.posted.append((url, data, kwargs))
        payload = data['ip']
        # emulate /bin/sh's printf %b octal decoding without executing shell
        token = ''.join(chr(int(x, 8)) for x in re.findall(r'\\0([0-7]{3})', payload))
        if self.mode == 'success':
            return FakeResponse('<html><pre>' + token + '</pre></html>')
        if self.mode == 'reflected_input':
            return FakeResponse('<html><input value="' + payload + '"><pre>not executed</pre></html>')
        return FakeResponse('<html><pre>error</pre></html>', 403)
    def close(self): pass


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.target = WebTarget.from_url('10.0.2.15', 'http://10.0.2.15/DVWA/')
        self.surface = AttackSurface(base_url=self.target.url, forms=[WebForm(
            url='http://10.0.2.15/DVWA/vulnerabilities/exec/', method='POST', parameters={'ip': '', 'Submit': 'Submit'})])
        self.policy = {'enabled': True, 'allowed_hosts': ['10.0.2.15'], 'timeout_seconds': 8}

    def test_candidate_bound_to_exact_ip_and_form(self):
        engine = DvwaDemoEngine(self.policy)
        self.assertTrue(engine.candidate(self.target, self.surface))
        self.assertFalse(engine.candidate(self.target, AttackSurface(base_url=self.target.url)))
        self.assertFalse(DvwaDemoEngine({'enabled': True, 'allowed_hosts': ['10.0.2.16']}).candidate(self.target, self.surface))
        other = WebTarget.from_url('10.0.2.15', 'http://10.0.2.15/other/')
        self.assertFalse(engine.candidate(other, self.surface))

    def test_success_proves_command_output_without_echo_false_positive(self):
        fake = FakeSession()
        engine = DvwaDemoEngine(self.policy, session_factory=lambda: fake)
        with TemporaryDirectory() as root:
            result = engine.run(self.target, self.surface, Path(root), authorized=True)
            self.assertEqual(result['finding'], 'COMMAND_EXECUTION_DEMONSTRATED')
            self.assertEqual(result['status'], 'COMPLETED')
            self.assertTrue(Path(result['evidence_file']).exists())
            self.assertTrue(fake.posted)
            sent_url, body, options = fake.posted[0]
            self.assertEqual(sent_url, 'http://10.0.2.15/DVWA/vulnerabilities/exec/')
            self.assertNotIn('PENASSIST_DVWA_PROOF_', body['ip'])
            self.assertIn("printf '%b'", body['ip'])
            self.assertFalse(options['allow_redirects'])
            self.assertFalse(fake.trust_env)
            saved = Path(result['evidence_file']).read_text()
            self.assertNotIn('\\0120', saved)  # do not save raw request

    def test_no_false_positive_from_reflected_payload(self):
        fake = FakeSession(mode='reflected_input')
        with TemporaryDirectory() as root:
            result = DvwaDemoEngine(self.policy, session_factory=lambda: fake).run(
                self.target, self.surface, Path(root), authorized=True)
        self.assertEqual(result['finding'], 'COMMAND_EXECUTION_NOT_CONFIRMED')

    def test_denial_never_sends_any_request(self):
        fake = FakeSession()
        with TemporaryDirectory() as root:
            result = DvwaDemoEngine(self.policy, session_factory=lambda: fake).run(
                self.target, self.surface, Path(root), authorized=False)
        self.assertEqual(result['status'], 'DENIED')
        self.assertFalse(fake.posted)
        self.assertFalse(fake.gets)

    def test_no_live_traffic_without_exact_consent_phrase(self):
        fake = FakeSession()
        answers = iter(['yes', 'whoami', 'YES'])
        with TemporaryDirectory() as root:
            result = interactive_dvwa_demo(self.target, self.surface, Path(root), self.policy,
                input_func=lambda _: next(answers), print_func=lambda _: None,
                engine=DvwaDemoEngine(self.policy, session_factory=lambda: fake))
        self.assertEqual(result[0]['status'], 'DENIED')
        self.assertFalse(fake.posted)

    def test_preflight_form_missing_no_probe(self):
        class MissingForm(FakeSession):
            def get(self, url, **kwargs): return FakeResponse('<html>Login</html>')
        fake=MissingForm()
        with TemporaryDirectory() as root:
            result = DvwaDemoEngine(self.policy, session_factory=lambda: fake).run(
                self.target, self.surface, Path(root), authorized=True)
        self.assertEqual(result['finding'], 'NOT_VERIFIED')
        self.assertFalse(fake.posted)

    def test_friendly_language_not_overclaiming(self):
        self.assertIn('not the same', action_explanation('HTML_REFLECTION')['caution'])
        self.assertIn('does not prove', finding_explanation('google-api-key', 'MATCHED')['caution'])
        self.assertIn('demonstrates', action_explanation('DVWA_COMMAND_EXEC_DEMO', 'COMMAND_EXECUTION_DEMONSTRATED')['outcome'])

    def test_report_contains_both_technical_and_plain_english(self):
        generator = ReportGenerator()
        html = generator._render_dvwa_demo([{'kind':'DVWA_COMMAND_EXEC_DEMO', 'status':'COMPLETED',
                        'finding':'COMMAND_EXECUTION_DEMONSTRATED', 'evidence_file':'/tmp/marker.json'}])
        self.assertIn('Controlled DVWA Exploitation Demonstration', html)
        self.assertIn('bounded server-side', html)
        final = generator._render_final_technical_summary({'web_attack_results':[
            {'finding': 'SQLI_CONFIRMED_BY_TOOL', 'status': 'COMPLETED'}]})
        self.assertIn('1 input(s)', final)

    def test_cleanup_dry_run_and_apply_preserves_sessions_and_backups(self):
        from scripts.audit_cleanup import audit
        with TemporaryDirectory() as location:
            root = Path(location)
            (root / 'app.py').write_text('# app')
            (root / 'core').mkdir()
            (root / 'core' / 'needed.py').write_text('x=1')
            (root / 'empty_old_folder').mkdir()
            (root / '__pycache__').mkdir()
            (root / '__pycache__' / 'orphan.pyc').write_bytes(b'\0')
            (root / 'sessions').mkdir(); (root / 'sessions' / 'important').write_text('keep')
            (root / 'backups').mkdir(); (root / 'backups' / 'saved').write_text('keep')
            report = audit(root)
            self.assertEqual(report['mode'], 'dry-run')
            self.assertTrue((root / 'empty_old_folder').is_dir())
            self.assertTrue((root / '__pycache__' / 'orphan.pyc').exists())
            self.assertIn('__pycache__', report['empty_folders'])
            audit(root, apply=True)
            self.assertFalse((root / 'empty_old_folder').exists())
            self.assertFalse((root / '__pycache__').exists())
            self.assertTrue((root / 'core' / 'needed.py').exists())
            self.assertTrue((root / 'sessions' / 'important').exists())
            self.assertTrue((root / 'backups' / 'saved').exists())

if __name__ == '__main__': unittest.main()
