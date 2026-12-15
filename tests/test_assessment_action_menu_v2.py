"""Network-free tests for the reusable, persistent, multi-action assessment menu."""
from __future__ import annotations
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from types import SimpleNamespace
import json

from core.assessment_action_menu import AssessmentAction, run_assessment_action_menu
from core.dvwa_adaptive_exploits import interactive_all_dvwa_levels


class MenuTests(TestCase):
    def _input(self, answers):
        values = iter(answers)
        return lambda prompt: next(values)

    def test_two_different_actions_then_finish_saves_history(self):
        calls = []
        def actions(done):
            return [AssessmentAction('A','SQLi proof','Application',lambda: calls.append('SQLI') or [{'status':'COMPLETED'}]),
                    AssessmentAction('B','Command proof','Application',lambda: calls.append('COMMAND') or [{'status':'DENIED'}])]
        with TemporaryDirectory() as td:
            events = run_assessment_action_menu(actions,Path(td),input_fn=self._input(['1','1','0']),output_fn=lambda s:None)
            self.assertEqual(calls,['SQLI','COMMAND'])
            self.assertEqual([x['action_key'] for x in events],['A','B'])
            path=Path(td)/'exploitation'/'assessment_action_history.json'
            self.assertTrue(path.is_file())
            data=json.loads(path.read_text())
            self.assertEqual(data['events'][0]['outcomes'],{'COMPLETED':1})
            self.assertEqual(data['events'][1]['outcomes'],{'DENIED':1})
            self.assertNotIn('www-data',path.read_text())
            self.assertNotIn('5f4dcc3b5aa765d61d8327deb882cf99',path.read_text())

    def test_exit_before_selection_executes_nothing(self):
        calls=[]
        with TemporaryDirectory() as td:
            events=run_assessment_action_menu(lambda done:[AssessmentAction('A','Proof','Lab',lambda:calls.append('ran'))],
                Path(td),input_fn=self._input(['0']),output_fn=lambda s:None)
            self.assertEqual(events,[])
            self.assertEqual(calls,[])
            self.assertFalse((Path(td)/'exploitation'/'assessment_action_history.json').exists())

    def test_repeatable_generic_checks_can_be_selected_twice(self):
        calls=[]
        with TemporaryDirectory() as td:
            events=run_assessment_action_menu(
                lambda done:[AssessmentAction('GENERIC','Evidence-based web verification','Verification',
                    lambda:calls.append('run') or [{'status':'COMPLETED'}],repeatable=True)],
                Path(td),input_fn=self._input(['1','1','0']),output_fn=lambda s:None)
            self.assertEqual(len(events),2)
            self.assertEqual(len(calls),2)

    def test_invalid_selection_not_run(self):
        calls=[]
        with TemporaryDirectory() as td:
            events=run_assessment_action_menu(
                lambda done:[AssessmentAction('A','test','Web',lambda:calls.append(True))],
                Path(td),input_fn=self._input(['99','banana','0']),output_fn=lambda s:None)
            self.assertEqual(events,[])
            self.assertEqual(calls,[])

    def test_one_handler_error_does_not_abort_other_actions(self):
        def bad():raise RuntimeError('controlled test refused')
        calls=[]
        with TemporaryDirectory() as td:
            actions=lambda done:[AssessmentAction('A','broken adapter','Lab',bad),
                                 AssessmentAction('B','working adapter','Lab',lambda:calls.append(True) or [{'status':'INCONCLUSIVE'}])]
            events=run_assessment_action_menu(actions,Path(td),input_fn=self._input(['1','1','0']),output_fn=lambda s:None)
            self.assertEqual(len(events),2)
            self.assertEqual(events[0]['outcomes'],{'ERROR':1})
            self.assertEqual(events[1]['outcomes'],{'INCONCLUSIVE':1})
            self.assertEqual(calls,[True])

    def test_action_dispatch_independent_of_dvwa(self):
        calls=[]
        target=SimpleNamespace(url='http://10.10.1.3:8080/',host='10.10.1.3')
        def generic(t):
            calls.append(t.host)
            return [{'status':'COMPLETED','finding':'GENERIC_VERIFICATION_OBSERVED'}]
        with TemporaryDirectory() as td:
            events=run_assessment_action_menu(lambda done:[AssessmentAction('WEB','Approved input check',
                'Web verification',lambda:generic(target))],Path(td),input_fn=self._input(['1','0']),output_fn=lambda s:None)
            self.assertEqual(calls,['10.10.1.3'])
            self.assertEqual(events[0]['outcomes'],{'COMPLETED':1})


class ProfileAdapterTests(TestCase):
    def test_preselected_sql_family_runs_three_levels_without_family_prompt(self):
        target=SimpleNamespace(url='http://10.0.2.15/DVWA/',host='10.0.2.15')
        policy={'enabled':True}
        prompts=[]
        answers=iter(['3','EXPLOIT DVWA','EXPLOIT DVWA','EXPLOIT DVWA'])
        def ask(p): prompts.append(p); return next(answers)
        class FakeEngine:
            def __init__(self,level):self.level=level
            def eligible(self,t):return True
            def run(self,t,session,option,**kwargs):
                return {'security_profile':self.level.upper(),'status':'COMPLETED',
                        'finding':'DVWA_DATABASE_ROWS_EXTRACTED','command_output':'test result'}
        with TemporaryDirectory() as td:
            rows=interactive_all_dvwa_levels(target,td,policy,input_func=ask,output_fn=lambda s:None,
                engine_factory=FakeEngine,selected_families=['1'])
            self.assertEqual(len(rows),3)
            self.assertEqual([r['security_profile'] for r in rows],['LOW','MEDIUM','HIGH'])
            self.assertFalse(any('Run proof family' in p for p in prompts))

    def test_high_upload_remains_not_supported(self):
        target=SimpleNamespace(url='http://10.0.2.15/DVWA/',host='10.0.2.15')
        class Engine:
            def __init__(self,level): self.level=level
            def eligible(self,target):return True
            def run(self,*_,**__):return {'security_profile':self.level.upper(),'status':'DENIED','finding':'NOT_TESTED'}
        with TemporaryDirectory() as td:
            rows=interactive_all_dvwa_levels(target,td,{'enabled':True},
                selected_families=['4'],input_func=self._input(['EXPLOIT DVWA','EXPLOIT DVWA']),
                output_fn=lambda s:None,engine_factory=Engine)
            self.assertEqual(len(rows),3)
            self.assertEqual(rows[-1]['security_profile'],'HIGH')
            self.assertEqual(rows[-1]['status'],'NOT_SUPPORTED')

    def _input(self,answers):
        values=iter(answers)
        return lambda prompt:next(values)


class CodeIntegrationTests(TestCase):
    def test_main_integrates_shared_repeatable_menu(self):
        code=Path(__file__).parents[1].joinpath('app.py').read_text(encoding='utf-8')
        self.assertIn('run_assessment_action_menu(',code)
        self.assertIn('selected_families=[family]',code)
        self.assertIn('demo_exploitation_results.extend(records)',code)
        self.assertIn('assessment_action_history',code)
        self.assertNotIn('DVWA security level [low/medium/high;',code)

    def test_report_keeps_full_selected_action_sequence(self):
        from core.report_generator import ReportGenerator
        report=ReportGenerator()
        scan={'assessment_action_history':[{'action_key':'PROFILE-1','category':'Lab',
            'outcomes':{'COMPLETED':3},'finished_at':'today'},
            {'action_key':'PROFILE-2','category':'Lab','outcomes':{'DENIED':1},'finished_at':'today'}]}
        html=report._render_assessment_action_history(scan['assessment_action_history'])
        self.assertIn('PROFILE-1',html)
        self.assertIn('PROFILE-2',html)
        self.assertIn('Interactive Assessment',html)
        self.assertIn('COMPLETED',html)
        self.assertNotIn('www-data',html)
