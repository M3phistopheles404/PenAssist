"""Offline regressions for the generalized replanning, browser proof, upload diagnostics and terminal UI."""
from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from types import SimpleNamespace

from core.upload_evidence import classify_upload_response
from core.browser_verification import verify_javascript_alert
from core.terminal_ui import TerminalUI
from core.web_target import WebTarget
from core.web_attack_engine import WebAttackEngine, WebAttackPlan
from core.evidence_replanner import EvidenceReplanner
from models.attack_surface import WebForm, AttackSurface


class UploadClassificationTests(unittest.TestCase):
    def test_http_200_does_not_imply_success_when_file_missing(self):
        r=classify_upload_response(post_code=200, response_html='<h1>File uploaded</h1>',
            fetch_code=404, fetch_body='missing', execution_marker='PA_PHP_TEST')
        self.assertEqual(r['finding'],'UPLOAD_PROOF_NOT_FOUND_AFTER_POST')
        self.assertFalse(r['stored_file_verified'])
        self.assertFalse(r['execution_verified'])
        self.assertEqual(r['status'],'INCONCLUSIVE')

    def test_permission_denied_classified_as_storage_failure(self):
        r=classify_upload_response(post_code=200,
            response_html='<div>Warning: move_uploaded_file(): Permission denied</div>',
            fetch_code=404,fetch_body='',execution_marker='PA_PHP_TEST')
        self.assertEqual(r['finding'],'UPLOAD_STORAGE_FAILED')
        self.assertFalse(r['execution_verified'])

    def test_server_marker_must_match_exactly(self):
        base={'post_code':200,'response_html':'File uploaded','fetch_code':200,
              'execution_marker':'PA_PHP_FRESH'}
        r=classify_upload_response(**base,fetch_body='PA_PHP_FRESH')
        self.assertEqual(r['finding'],'PHP_UPLOAD_EXECUTION_DEMONSTRATED')
        self.assertTrue(r['execution_verified'])
        r2=classify_upload_response(**base,fetch_body='Some other content')
        self.assertNotEqual(r2['finding'],'PHP_UPLOAD_EXECUTION_DEMONSTRATED')
        self.assertFalse(r2['execution_verified'])

    def test_application_rejection_precedes_missing_proof(self):
        r=classify_upload_response(post_code=200,response_html='<div>Your image was not uploaded.</div>',
            fetch_code=404,fetch_body='',execution_marker='PA_PHP_FRESH')
        self.assertEqual(r['finding'],'UPLOAD_REJECTED_BY_APPLICATION')


class FakeAlert:
    def __init__(self,text):self.text=text;self.accepted=False
    def accept(self):self.accepted=True

class FakeDriver:
    def __init__(self):self.visited=[];self.cookies=[];self.closed=False;self.timeout=None
    def get(self,url):self.visited.append(url)
    def add_cookie(self,c):self.cookies.append(c)
    def set_page_load_timeout(self,seconds):self.timeout=seconds
    def quit(self):self.closed=True


class BrowserVerifierTests(unittest.TestCase):
    def setUp(self):self.target=WebTarget.from_url('10.0.2.15','http://10.0.2.15/DVWA/')
    def test_real_alert_marker_observation_is_required(self):
        marker='PA_XSS_ABCDEF123456'
        driver=FakeDriver();alert=FakeAlert('Hello '+marker)
        r=verify_javascript_alert(self.target,
            'http://10.0.2.15/DVWA/vulnerabilities/xss_r/?name=test',marker,
            cookies={'security':'high','PHPSESSID':'SAFECOOKIE012345'},
            driver_factory=lambda:driver,alert_waiter=lambda d:alert)
        self.assertEqual(r['browser_verification'],'VERIFIED')
        self.assertTrue(alert.accepted)
        self.assertTrue(driver.closed)
        self.assertIn({'name':'security','value':'high','path':'/'},driver.cookies)
        self.assertNotIn('SAFECOOKIE012345',str(r))
    def test_different_alert_is_not_verified(self):
        driver=FakeDriver()
        r=verify_javascript_alert(self.target,'http://10.0.2.15/DVWA/xss/',
            'PA_XSS_ABCDEF123456',driver_factory=lambda:driver,
            alert_waiter=lambda d:FakeAlert('unrelated alert'))
        self.assertEqual(r['browser_verification'],'UNEXPECTED_ALERT')
    def test_out_of_scope_never_starts_browser(self):
        calls=[]
        r=verify_javascript_alert(self.target,'http://10.0.2.16/DVWA/',
            'PA_XSS_ABCDEF123456',driver_factory=lambda:calls.append(True))
        self.assertEqual(r['browser_verification'],'BLOCKED_SCOPE')
        self.assertEqual(calls,[])


class ReplanningIntegrationTests(unittest.TestCase):
    def test_app_keeps_web_context_in_replanning(self):
        text=Path(__file__).parents[1].joinpath('app.py').read_text()
        self.assertIn("'_runtime_cookies'",text)
        self.assertIn('target=(web_target if web_target and host == web_target.host else None)',text)
        self.assertIn('surface=(attack_surface if web_target and host == web_target.host else None)',text)
        self.assertIn('Up to',text) if 'Up to' in text else self.assertIn('max_steps',text) if 'max_steps' in text else None
    def test_scoped_form_becomes_eligible_candidate(self):
        target=WebTarget.from_url('10.0.2.15','http://10.0.2.15/DVWA/')
        surface=AttackSurface(base_url=target.url,forms=[WebForm(
            url=target.url+'vulnerabilities/sqli/',method='GET',
            parameters={'id':'1','Submit':'Submit'},candidate_tests=['SQLI'])])
        validation=SimpleNamespace(findings=[])
        replanner=EvidenceReplanner(policy={'max_steps':6},web_policy={'enabled':True},
             choose_fn=lambda *_: {'action_id':'STOP','rationale':'manual review'})
        proposals=replanner._candidates(target,surface,validation,host=None,parsed_output=None)
        self.assertTrue(any(p.kind=='SQLI' for p in proposals))

    def test_ephemeral_cookie_context_is_not_saved_in_denied_record(self):
        engine=WebAttackEngine({'_runtime_cookies':{'PHPSESSID':'SECRET0000000','security':'low'},
                                '_runtime_profile':'LOW'})
        target=WebTarget.from_url('10.0.2.15','http://10.0.2.15/DVWA/')
        plan=WebAttackPlan(id='WEB-01',kind='HTML_REFLECTION',
            url=target.url+'vulnerabilities/xss_r/',method='GET',parameter='name',
            default_values={'name':'test'},risk='LOW',impact='test')
        with tempfile.TemporaryDirectory() as td:
            record=engine.execute(target,plan,Path(td),authorized=False)
            self.assertEqual(record['security_profile'],'LOW')
            text=Path(record['evidence_file']).read_text()
            self.assertNotIn('SECRET0000000',text)


class TerminalColourTests(unittest.TestCase):
    def test_confirmed_amber_denied_errors_differ(self):
        ui=TerminalUI()
        self.assertEqual(ui._result_color('[LOW] COMPLETED / COMMAND_EXECUTION_DEMONSTRATED'),'green')
        self.assertEqual(ui._result_color('[MEDIUM] INCONCLUSIVE / UPLOAD_PROOF_NOT_FOUND_AFTER_POST'),'yellow')
        self.assertEqual(ui._result_color('[HIGH] DENIED / NOT_TESTED'),'bright_black')
        self.assertEqual(ui._result_color('[BROWSER RESULT] ERROR'),'red')
        self.assertEqual(ui._result_color('[LOW] OBSERVED'),'bright_blue')
    def test_new_comparison_lines_style(self):
        self.assertEqual(TerminalUI._style('  [LOW] COMPLETED / DVWA_DATABASE_ROWS_EXTRACTED'),'bold green')
        self.assertEqual(TerminalUI._style('[LOW] INCONCLUSIVE / UPLOAD_STORAGE_FAILED'),'bold yellow')
        self.assertEqual(TerminalUI._style('[ACTUAL OUTPUT]\nwww-data'),'bold bright_green')

if __name__=='__main__':unittest.main()

class BrowserIntegrationTests(unittest.TestCase):
    def test_automated_browser_proof_updates_three_level_records(self):
        from core.dvwa_adaptive_exploits import interactive_all_dvwa_levels
        target=WebTarget.from_url('10.0.2.15','http://10.0.2.15/DVWA/')
        class FakeEngine:
            def __init__(self,level):self.level=level
            def eligible(self,t):return True
            def run(self,*args,**kwargs):
                return {'status':'COMPLETED', 'finding':'XSS_PAYLOAD_PRESENT_BROWSER_CHECK_REQUIRED',
                        'security_profile':self.level.upper(),
                        'browser_marker':'PA_XSS_ABCDEF123456',
                        'browser_url':target.url+'vulnerabilities/xss_r/?name=sample',
                        'command_output':'HTML element found'}
        prompts=[]; calls=[]
        answers=iter(['EXPLOIT DVWA','yes','EXPLOIT DVWA','yes','EXPLOIT DVWA','yes'])
        def user_input(p):prompts.append(p);return next(answers)
        def fake_browser(t,url,marker,*,cookies):
            calls.append(cookies['security'])
            return {'browser_verification':'VERIFIED','browser_confirmation':'BROWSER_AUTOMATED_VERIFIED',
                    'browser_evidence_note':'Fake alert matched'}
        with tempfile.TemporaryDirectory() as td:
            rows=interactive_all_dvwa_levels(target,td,{'enabled':True},
                selected_families=['3'],input_func=user_input,output_fn=lambda *_:None,
                engine_factory=FakeEngine,browser_verifier=fake_browser)
        self.assertEqual(calls,['low','medium','high'])
        self.assertEqual(len(rows),3)
        self.assertTrue(all(r['finding']=='BROWSER_XSS_EXECUTION_CONFIRMED' for r in rows))
        self.assertTrue(all(r['browser_confirmation']=='BROWSER_AUTOMATED_VERIFIED' for r in rows))

    def test_html_report_only_marks_browser_proof_verified_with_automated_evidence(self):
        from core.report_theme import _verified_demo
        base={'status':'COMPLETED','finding':'BROWSER_XSS_EXECUTION_CONFIRMED'}
        self.assertFalse(_verified_demo({**base,'browser_confirmation':'USER_ATTESTED_EXECUTION'}))
        self.assertTrue(_verified_demo({**base,'browser_confirmation':'BROWSER_AUTOMATED_VERIFIED'}))
