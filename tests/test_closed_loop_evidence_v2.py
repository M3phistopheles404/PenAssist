"""Network-free regression cases for post-execution evidence feedback.

This module uses only test doubles. It never runs Metasploit or an HTTP exploit.
"""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from core.assessment_action_menu import AssessmentAction, run_assessment_action_menu
from core.closed_loop_assessment import ClosedLoopAssessment, _state, _compact_results
from core.report_generator import ReportGenerator


class ClassificationTests(TestCase):
    def test_verified_dvwa_sql_is_confirmed(self):
        data={'status':'COMPLETED','finding':'DVWA_DATABASE_ROWS_EXTRACTED',
              'security_profile':'LOW','command_output':'PASSWORD SECRET'}
        self.assertEqual(_compact_results([data],'PROFILE-1'),
           [{'action_id':'PROFILE-1','profile':'LOW','state':'CONFIRMED',
             'finding':'DVWA_DATABASE_ROWS_EXTRACTED'}])

    def test_command_upload_and_msf_proof_are_confirmed(self):
        for finding in ('COMMAND_EXECUTION_DEMONSTRATED','PHP_UPLOAD_EXECUTION_DEMONSTRATED',
                        'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED'):
            self.assertEqual(_state({'status':'COMPLETED','finding':finding}),'CONFIRMED')

    def test_html_reflection_and_xss_without_browser_are_only_observed(self):
        self.assertEqual(_state({'status':'COMPLETED','finding':'HTML_REFLECTION_CONFIRMED'}),'OBSERVED')
        self.assertEqual(_state({'status':'COMPLETED','finding':'XSS_PAYLOAD_PRESENT_BROWSER_CHECK_REQUIRED'}),'OBSERVED')
        self.assertEqual(_state({'status':'COMPLETED','finding':'BROWSER_XSS_EXECUTION_CONFIRMED',
                                 'browser_confirmation':'USER_ATTESTED_EXECUTION'}),'OBSERVED')

    def test_real_browser_proof_requires_automated_confirmation(self):
        self.assertEqual(_state({'status':'COMPLETED','finding':'BROWSER_XSS_EXECUTION_CONFIRMED',
                                'browser_confirmation':'BROWSER_AUTOMATED_VERIFIED'}),'CONFIRMED')

    def test_denied_not_mistaken_as_inconclusive_or_confirmed(self):
        self.assertEqual(_state({'status':'DENIED','finding':'DVWA_DATABASE_ROWS_EXTRACTED'}),'NOT_TESTED')
        self.assertEqual(_state({'status':'NOT_SUPPORTED','finding':'NO_VALIDATED_HIGH_UPLOAD_ADAPTER'}),'NOT_SUPPORTED')
        self.assertEqual(_state({'status':'COMPLETED','finding':'NOT_VERIFIED'}),'INCONCLUSIVE')
        self.assertEqual(_state({'status':'REVIEW_ONLY','finding':'NO_CORRELATED_EXPLOIT_MODULE'}),'REVIEW_ONLY')

    def test_unknown_untrusted_finding_not_persisted(self):
        raw='TOKEN=SECRET1234\x1b[31m'
        result=_compact_results({'status':'COMPLETED','finding':raw,'raw_response':'private'},'WEB-1')
        self.assertNotIn('SECRET1234',str(result))
        self.assertNotIn('private',str(result))
        self.assertEqual(result[0]['finding'],'UNCLASSIFIED_OBSERVATION')


class AdvisorTests(TestCase):
    def setUp(self):
        self.actions=[AssessmentAction('MSF_MODULE_REVIEW','Modules','Possible exploitation paths — Metasploit',lambda:None),
                      AssessmentAction('PROFILE-1','SQLi','Supported application proofs',lambda:None)]

    def test_ai_selects_existing_msf_first_class_option(self):
        prompts=[]
        def choose(prompt):
            prompts.append(prompt)
            return {'action_id':'MSF_MODULE_REVIEW','rationale':'Local module research supports review'}
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td,choose_fn=choose)
            loop.seed_initial_replanning([{'kind':'SQLI','status':'COMPLETED','finding':'NOT_VERIFIED'}])
            selection=loop.observe(action_key='PROFILE-3',
                 result={'status':'COMPLETED','finding':'HTML_REFLECTION_CONFIRMED'},
                 remaining_actions=self.actions)
            self.assertEqual(selection['action_id'],'MSF_MODULE_REVIEW')
            self.assertEqual(selection['mode'],'AI_STRUCTURED')
            self.assertEqual(prompts[0]['initial_bounded_checks'][0]['state'],'INCONCLUSIVE')
            self.assertTrue(Path(td,'exploitation','closed_loop_evidence.json').is_file())

    def test_ai_cannot_invent_module_or_action(self):
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td,choose_fn=lambda prompt:{
                'action_id':'exploit/unapproved','rationale':'Run an arbitrary exploit'})
            result=loop.observe(action_key='PROFILE-2',result={'status':'DENIED','finding':'NOT_TESTED'},
                                remaining_actions=self.actions)
            self.assertNotEqual(result['action_id'],'exploit/unapproved')
            self.assertEqual(result['mode'],'DETERMINISTIC_FALLBACK')

    def test_ai_stop_does_not_disappear_local_choices(self):
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td,choose_fn=lambda p:{'action_id':'STOP','rationale':'Enough evidence'})
            result=loop.observe(action_key='PROFILE-2',result={'status':'COMPLETED','finding':'NOT_VERIFIED'},
                                remaining_actions=self.actions)
            self.assertEqual(result['action_id'],'STOP')
            self.assertEqual(len(self.actions),2)

    def test_ai_failure_uses_deterministic_fallback(self):
        def broken(prompt):raise RuntimeError('cannot contact model')
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td,choose_fn=broken)
            result=loop.observe(action_key='PROFILE-2',result=[],remaining_actions=self.actions)
            self.assertEqual(result['mode'],'DETERMINISTIC_FALLBACK')
            self.assertIn(result['action_id'],['PROFILE-1','MSF_MODULE_REVIEW'])

    def test_no_remaining_actions_never_suggests_command(self):
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td)
            result=loop.observe(action_key='PROFILE-1',result=[{'status':'COMPLETED',
                'finding':'DVWA_DATABASE_ROWS_EXTRACTED'}],remaining_actions=[])
            self.assertEqual(result['action_id'],'STOP')
            self.assertEqual(result['mode'],'NO_AVAILABLE_ACTIONS')

    def test_no_secret_output_in_ai_prompt_or_evidence_file(self):
        prompts=[]
        def choose(p):
            prompts.append(p)
            return {'action_id':'STOP','rationale':'No further tests'}
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td,choose_fn=choose)
            loop.seed_initial_replanning([{'kind':'SQLI','status':'COMPLETED',
                   'finding':'NOT_VERIFIED','cookie':'SECRETCOOKIE','raw_response':'SECRETRESPONSE'}])
            loop.observe(action_key='PROFILE-1',result=[{'status':'COMPLETED',
                  'finding':'DVWA_DATABASE_ROWS_EXTRACTED',
                  'command_output':'PASSWORDVALUE SECRET_HASH',
                  'security_profile':'MEDIUM','session_cookie':'SECRETCOOKIE'}],
                  remaining_actions=self.actions)
            data=Path(td,'exploitation','closed_loop_evidence.json').read_text()
            prompt=json.dumps(prompts)
            for secret in ('SECRETCOOKIE','PASSWORDVALUE','SECRET_HASH','SECRETRESPONSE'):
                self.assertNotIn(secret,data)
                self.assertNotIn(secret,prompt)

    def test_low_medium_high_remain_distinct(self):
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td)
            loop.observe(action_key='PROFILE-1',result=[
                {'security_profile':'LOW','status':'COMPLETED','finding':'DVWA_DATABASE_ROWS_EXTRACTED'},
                {'security_profile':'MEDIUM','status':'DENIED','finding':'NOT_TESTED'},
                {'security_profile':'HIGH','status':'NOT_SUPPORTED','finding':'NO_VALIDATED_HIGH_UPLOAD_ADAPTER'}],
                remaining_actions=[])
            results=loop.snapshot()['events'][0]['results']
            self.assertEqual([r['profile'] for r in results],['LOW','MEDIUM','HIGH'])
            self.assertEqual([r['state'] for r in results],['CONFIRMED','NOT_TESTED','NOT_SUPPORTED'])


class IntegrationTests(TestCase):
    def test_each_menu_action_feeds_back_and_preserves_human_choice(self):
        keys=[]; calls=[]
        def available(done):
            return [AssessmentAction('PROFILE-1','SQLi','Supported application proofs',
                    lambda:calls.append('SQLI') or {'status':'COMPLETED',
                    'finding':'DVWA_DATABASE_ROWS_EXTRACTED'}),
                    AssessmentAction('MSF_MODULE_REVIEW','Metasploit','Possible exploitation paths — Metasploit',
                    lambda:calls.append('MSF') or {'status':'REVIEW_ONLY',
                    'finding':'NO_CORRELATED_EXPLOIT_MODULE'})]
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td)
            choices=iter(['1','1','0'])
            def callback(action,event,result,remaining):
                keys.append(action.key)
                loop.observe(action_key=action.key,result=result,remaining_actions=remaining,
                             execution_error=bool(event.get('error_type')))
            events=run_assessment_action_menu(available,Path(td),
                input_fn=lambda _:next(choices),output_fn=lambda _:None,after_action=callback)
            self.assertEqual(calls,['SQLI','MSF'])
            self.assertEqual(keys,['PROFILE-1','MSF_MODULE_REVIEW'])
            self.assertEqual(len(events),2)
            self.assertEqual(loop.snapshot()['events'][0]['results'][0]['state'],'CONFIRMED')

    def test_menu_preserves_risk_and_approval_callbacks(self):
        approval=[]
        def run():
            approval.append('asked')
            return {'status':'DENIED','finding':'NOT_TESTED'}
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td)
            events=run_assessment_action_menu(
               lambda d:[AssessmentAction('PROFILE-1','Proof','Lab',run)],Path(td),
               input_fn=lambda _: '1',output_fn=lambda _:None,
               max_selections=1,
               after_action=lambda action,event,result,remaining:loop.observe(
                   action_key=action.key,result=result,remaining_actions=remaining))
            self.assertEqual(len(approval),1)
            self.assertEqual(events[0]['outcomes']['DENIED'],1)
            self.assertEqual(loop.snapshot()['events'][0]['results'][0]['state'],'NOT_TESTED')

    def test_report_contains_closed_loop_evidence(self):
        report=ReportGenerator()
        data={'events':[{'step':1,'action_id':'PROFILE-1',
                         'results':[{'profile':'LOW','state':'CONFIRMED',
                                     'finding':'DVWA_DATABASE_ROWS_EXTRACTED'}],
                         'suggestion':{'action_id':'MSF_MODULE_REVIEW','mode':'AI_STRUCTURED',
                                       'rationale':'Review compatible local module'}}]}
        html=report._render_closed_loop_assessment(data)
        self.assertIn('Post-Execution Evidence Feedback',html)
        self.assertIn('MSF_MODULE_REVIEW',html)
        self.assertIn('CONFIRMED',html)
        self.assertIn('advisory only',html)

    def test_existing_flow_kept_in_app_source(self):
        app=Path(__file__).parents[1].joinpath('app.py').read_text()
        for text in ('[3/7] Scanning host','[4/7] Validation','[5/7] AI reasoning',
                     'create_metasploit_options(','MSF_MODULE_REVIEW',
                     'MSF_AUXILIARY_CHECKS','interactive_all_dvwa_levels(',
                     'run_assessment_action_menu(', 'after_action=_update_feedback',
                     'closed_loop_assessment'):
            self.assertIn(text,app)

class ReconSeedingTests(TestCase):
    def test_local_evidence_signals_not_raw_tokens_or_ip(self):
        from types import SimpleNamespace
        scan={'hosts':[{'addresses':[{'address':'10.0.2.15'}],
            'open_ports':[{'port':80,'service':'http','state':'open','product':'SECRET APP'},
                          {'port':22,'service':'ssh','state':'closed'}]}]}
        validation=SimpleNamespace(findings=[SimpleNamespace(source='nuclei',
             check_id='apache-detect',status='MATCHED',evidence='COOKIE=SECRET123')])
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td)
            loop.seed_reconnaissance(scan,validation,None)
            data=json.dumps(loop.snapshot())
            self.assertIn('apache-detect',data)
            self.assertIn('NMAP',data)
            self.assertNotIn('10.0.2.15',data)
            self.assertNotIn('SECRET',data)

class AdditionalSafeguardTests(TestCase):
    def test_metasploit_auxiliary_completion_is_observation_only(self):
        self.assertEqual(_state({'status':'completed',
                    'module':'auxiliary/scanner/http/title',
                    'finding_confirmed':False}),'OBSERVED')

    def test_recommendation_highlights_existing_option_without_auto_running(self):
        output=[]; chosen=[]
        def actions(done):
            return [AssessmentAction('PROFILE-1','SQLi','App',
                                      lambda:chosen.append('PROFILE-1') or {'status':'DENIED'}),
                    AssessmentAction('MSF_MODULE_REVIEW','Metasploit module','Metasploit',
                                      lambda:chosen.append('MSF_MODULE_REVIEW') or {'status':'REVIEW_ONLY'})]
        with TemporaryDirectory() as td:
            answers=iter(['1','0'])
            run_assessment_action_menu(actions,Path(td),input_fn=lambda _:next(answers),
                output_fn=output.append,
                after_action=lambda action,event,result,remain:{'action_id':'MSF_MODULE_REVIEW'})
        self.assertEqual(chosen,['PROFILE-1'])
        self.assertIn('Metasploit module [RECOMMENDED NEXT]','\n'.join(output))

    def test_invalid_ai_action_never_copied_to_menu_registry(self):
        calls=[]
        with TemporaryDirectory() as td:
            loop=ClosedLoopAssessment(td,choose_fn=lambda p:{
                'action_id':'EXPLOIT_EVERYTHING','rationale':'untrusted'})
            available=[AssessmentAction('WEB_INPUT_VERIFICATION','Read-only','Web verification',
                 lambda:calls.append('executed'))]
            outcome=loop.observe(action_key='PROFILE-1',result={'status':'COMPLETED',
                'finding':'NOT_VERIFIED'},remaining_actions=available)
            self.assertEqual(outcome['action_id'],'WEB_INPUT_VERIFICATION')
            self.assertEqual(calls,[])
