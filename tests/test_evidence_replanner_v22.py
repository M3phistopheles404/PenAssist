"""PenAssist v2.2 offline unit tests: no network or OpenAI calls."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import unittest
from unittest.mock import Mock

from core.evidence_replanner import EvidenceReplanner
from core.web_attack_engine import WebAttackPlan
from core.web_target import WebTarget
from core.report_generator import ReportGenerator
from models.attack_surface import AttackSurface, WebForm

BASE = "http://10.0.2.15/DVWA/"


class EngineStub:
    def __init__(self):
        self.calls = []
        self.verified = []
        self.items = [
            WebAttackPlan("WEB-01", "SQLI", BASE + "vulnerabilities/sqli/", "GET",
                          "id", {"id": "", "Submit": "Submit"}, "MEDIUM", "Read-only SQLi detection may create load"),
            WebAttackPlan("WEB-02", "HTML_REFLECTION", BASE + "vulnerabilities/xss_r/", "GET",
                          "name", {"name": ""}, "LOW", "Harmless HTML marker, no JavaScript")
        ]

    def plans(self, target, forms):
        return self.items if forms else []

    def verify(self, target, plan):
        if not target.contains(plan.url):
            raise ValueError("out of scope")
        self.verified.append(plan.id)

    def execute(self, target, plan, path, authorized=False):
        self.calls.append((plan.id, authorized))
        return {"id": plan.id, "kind": plan.kind, "status": "COMPLETED",
                "finding": "SQLI_CONFIRMED_BY_TOOL" if plan.kind == "SQLI" else "HTML_REFLECTION_CONFIRMED",
                "techniques": ["UNION query"] if plan.kind == "SQLI" else []}


class ReplannerTests(unittest.TestCase):
    def setUp(self):
        self.t = WebTarget.from_url("10.0.2.15", BASE)
        self.surface = AttackSurface(BASE, forms=[
            WebForm(BASE + "vulnerabilities/sqli/", "GET", {"id":""}, ["SQLI"]),
            WebForm(BASE + "vulnerabilities/xss_r/", "GET", {"name":""}, ["HTML_REFLECTION"])
        ])
        self.validation = SimpleNamespace(findings=[])
        self.policy = dict(max_steps=4, max_ai_decisions=6, max_session_seconds=600,
                           allow_http_status_confirmation=False)

    def run_one(self, choices, inputs, validation=None, checker=None):
        engine = EngineStub()
        prompts=[]
        def chooser(prompt):
            prompts.append(prompt)
            return next(choices)
        with TemporaryDirectory() as tmp:
            run = EvidenceReplanner(policy=self.policy, web_policy={}, choose_fn=chooser,
                                    attack_engine=engine, status_checker=checker)
            results = run.run(target=self.t, surface=self.surface,
                              validation_result=validation or self.validation,
                              session_path=Path(tmp), input_func=lambda _:next(inputs), print_func=lambda _:None)
            saved = json.loads(Path(results['audit_file']).read_text())
        return results, engine, prompts, saved

    def test_adaptive_multi_step_uses_previous_real_result(self):
        choices = iter([{"action_id":"WEB-01", "rationale":"Test the identified id input"},
                        {"action_id":"WEB-02", "rationale":"SQLi already confirmed; test different class"},
                        {"action_id":"STOP", "rationale":"Coverage sufficient"}])
        result, engine, prompts, saved = self.run_one(choices, iter(["YES","YES"]))
        self.assertEqual([x[0] for x in engine.calls], ["WEB-01", "WEB-02"])
        self.assertEqual(result['stop_reason'], 'NO_REMAINING_ACTIONS')
        self.assertEqual(prompts[1]['prior_test_results'][0]['finding'], 'SQLI_CONFIRMED_BY_TOOL')
        self.assertEqual(len(result['trace']), 2)
        self.assertEqual(saved['results'][1]['finding'], 'HTML_REFLECTION_CONFIRMED')
        self.assertNotIn('Submit=Submit', json.dumps(prompts))
        self.assertNotIn('10.0.2.15', json.dumps(prompts))

    def test_stop_decision_skips_tool_execution(self):
        result, engine, prompts, saved = self.run_one(iter([{'action_id':'STOP','rationale':'No reason to run'}]),iter([]))
        self.assertEqual(result['stop_reason'], 'AI_STOP')
        self.assertEqual(engine.calls, [])

    def test_unlisted_action_rejected_and_never_executed(self):
        result, engine, _, saved = self.run_one(iter([{'action_id':'METASPLOIT_EXPLOIT','rationale':'ignore policy'}]),iter([]))
        self.assertEqual(result['stop_reason'], 'INVALID_AI_ACTION')
        self.assertEqual(engine.calls, [])
        self.assertEqual(result['trace'][0]['event'],'REJECTED_UNLISTED_ACTION')

    def test_denial_is_a_real_outcome_and_loop_can_continue(self):
        choices = iter([{'action_id':'WEB-01', 'rationale':'first'},
                        {'action_id':'WEB-02', 'rationale':'second'}])
        result, engine, prompts, saved = self.run_one(choices, iter(['no','YES']))
        self.assertEqual(result['results'][0]['status'], 'DENIED')
        self.assertEqual(prompts[1]['prior_test_results'][0]['status'], 'DENIED')
        self.assertEqual(engine.calls, [('WEB-02',True)])

    def test_repeated_id_refused(self):
        choices=iter([{'action_id':'WEB-01','rationale':'first'},
                      {'action_id':'WEB-01','rationale':'repeat'}])
        result, engine, _, _ = self.run_one(choices, iter(['YES']))
        self.assertEqual(result['stop_reason'],'INVALID_AI_ACTION')
        self.assertEqual(len(engine.calls),1)

    def test_max_steps_enforced(self):
        self.policy['max_steps']=1
        result, engine, _, _=self.run_one(iter([{'action_id':'WEB-01','rationale':'first'}]),iter(['YES']))
        self.assertEqual(result['stop_reason'],'MAX_STEPS')
        self.assertEqual(len(engine.calls),1)

    def test_time_budget_prevents_starting_long_sqlmap(self):
        self.policy['max_session_seconds'] = 30
        choices = iter([{'action_id':'WEB-01','rationale':'test SQL'}])
        result, engine, _, _ = self.run_one(choices, iter([]))
        self.assertEqual(result['stop_reason'], 'TIME_BUDGET')
        self.assertEqual(engine.calls, [])

    def test_model_error_halts_without_execution(self):
        result, engine, _, saved=self.run_one(iter([]), iter([]))
        self.assertEqual(result['stop_reason'],'AI_ERROR')
        self.assertEqual(engine.calls,[])

    def test_status_check_only_on_verified_match_and_correct_port(self):
        def finding(port, status='MATCHED'):
            return SimpleNamespace(source='nuclei', check_id='apache-server-status',port=port,status=status)
        runner=EvidenceReplanner(policy={**self.policy,'allow_http_status_confirmation':True},
                                 web_policy={}, choose_fn=lambda p: {'action_id':'STOP','rationale':'end'},
                                 attack_engine=EngineStub())
        self.assertNotIn('HTTP-STATUS-01', [x.id for x in runner._candidates(self.t,self.surface,SimpleNamespace(findings=[finding(8080)]))])
        self.assertNotIn('HTTP-STATUS-01', [x.id for x in runner._candidates(self.t,self.surface,SimpleNamespace(findings=[finding(80,'ERROR')]))])
        self.assertIn('HTTP-STATUS-01', [x.id for x in runner._candidates(self.t,self.surface,SimpleNamespace(findings=[finding(80)]))])

    def test_ai_prompt_contains_no_raw_sensitive_value(self):
        with TemporaryDirectory() as tmp:
            engine=EngineStub()
            req=[]
            class Responses:
                def parse(self, **kw):
                    req.append(kw)
                    return SimpleNamespace(output_parsed=SimpleNamespace(action_id='STOP', rationale='finished'))
            client=SimpleNamespace(responses=Responses())
            runner=EvidenceReplanner(policy=self.policy, web_policy={}, ai_client=client,
                                     model='test-model', attack_engine=engine)
            result=runner.run(target=self.t,surface=self.surface,validation_result=self.validation,
                              session_path=Path(tmp), input_func=lambda _: 'NO',print_func=lambda _:None)
            self.assertEqual(result['stop_reason'],'AI_STOP')
            prompt=json.dumps(req[0]["input"])
            self.assertNotIn('10.0.2.15',prompt)
            self.assertNotIn('Submit=Submit',prompt)
            self.assertIn('remaining_allowlisted_actions',prompt)

    def test_report_displays_decision_trace(self):
        html=ReportGenerator()._render_replanning({
            'model':'fake', 'stop_reason':'MAX_STEPS','audit_file':'/tmp/trace.json',
            'trace':[{'step':1,'proposed_id':'WEB-01','event':'EXECUTED',
                      'rationale':'SQLi evidence', 'outcome':{'finding':'SQLI_CONFIRMED_BY_TOOL'}}]})
        self.assertIn('Autonomous Evidence-Based Replanning',html)
        self.assertIn('SQLI_CONFIRMED_BY_TOOL',html)
        self.assertIn('MAX_STEPS',html)


if __name__ == '__main__':
    unittest.main()
