"""Self-contained v2.1 tests; no network access and no real sqlmap required."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from core.web_target import WebTarget
from core.web_discovery import WebDiscovery
from core.web_attack_engine import WebAttackEngine, WebAttackPlan
from core.web_attack_menu import interactive_web_attacks
from models.attack_surface import AttackSurface, WebForm
from core.report_generator import ReportGenerator
from core.followup_planner import FollowupPlanner

BASE = "http://10.0.2.15/DVWA/"

class Response:
    def __init__(self, body: str, status: int=200, content_type='text/html'):
        self.body = body
        self.text = body
        self.encoding = 'utf-8'
        self.status_code = status
        self.headers = {"Content-Type": content_type}
    def iter_content(self, count):
        yield self.body.encode()
    def close(self):
        pass

class FakeSession:
    def __init__(self):
        self.trust_env = True
        self.headers = {}
    def get(self, url, *args, **kwargs):
        if url == BASE:
            return Response('<html><a href="vulnerabilities/sqli/">SQLi</a><a href="vulnerabilities/xss_r/">XSS</a></html>')
        if url == BASE+'vulnerabilities/sqli/':
            return Response('<form action="#" method="GET"><input name="id"><input type="submit" name="Submit" value="Submit"></form>')
        if url == BASE+'vulnerabilities/xss_r/':
            return Response('<form method="GET"><input name="name"><input type="submit" value="Submit"></form>')
        raise RuntimeError('Unexpected URL: '+url)

class TargetTests(unittest.TestCase):
    def test_scope(self):
        t=WebTarget.from_url('10.0.2.15',BASE)
        self.assertTrue(t.contains(BASE+'vulnerabilities/sqli/'))
        self.assertFalse(t.contains('http://10.0.2.16/DVWA/'))
        self.assertFalse(t.contains('http://10.0.2.15/DVWA/../admin/'))
        self.assertFalse(t.contains('http://10.0.2.15/DVWA/%2e%2e/admin'))
        self.assertFalse(t.contains('http://10.0.2.15/logout'))
    def test_out_of_scope_rejected(self):
        with self.assertRaises(ValueError): WebTarget.from_url('10.0.2.15','http://10.0.2.16/DVWA/')
        with self.assertRaises(ValueError): WebTarget.from_url('8.8.8.8','http://8.8.8.8/DVWA/')

class DiscoveryTests(unittest.TestCase):
    @patch('core.web_discovery.requests.Session', return_value=FakeSession())
    def test_crawls_and_finds_dvwa_forms(self,_):
        t=WebTarget.from_url('10.0.2.15',BASE)
        surface=WebDiscovery().discover(t)
        self.assertEqual(len(surface.forms),2)
        types={candidate for form in surface.forms for candidate in form.candidate_tests}
        self.assertEqual(types,{'SQLI','HTML_REFLECTION'})
        self.assertEqual(len(WebAttackEngine().plans(t,surface.forms)),2)
        self.assertEqual({f.url for f in surface.forms}, {BASE+'vulnerabilities/sqli/',BASE+'vulnerabilities/xss_r/'})
        self.assertEqual(surface.errors,[])
    def test_hidden_value_not_serialized(self):
        s=AttackSurface(BASE,forms=[WebForm(BASE,'GET',{'csrf_token':'secret-secret'},[])])
        self.assertNotIn('secret-secret',str(s.as_dict()))

class FakeResponse:
    def __init__(self, value):
        self.status_code=200
        self.text=f'<pre>Hello {value}</pre>'

class FakeRequests:
    trust_env=False
    def get(self, url,params,**kwargs):
        return FakeResponse(params['name'])

class AttackTests(unittest.TestCase):
    def setUp(self):
        self.t=WebTarget.from_url('10.0.2.15',BASE)
        self.p=WebAttackPlan('WEB-1','SQLI',BASE+'vulnerabilities/sqli/','GET','id',{'id':'','Submit':'Submit'},'MEDIUM','test')
    def test_sqlmap_command_bounded(self):
        with tempfile.TemporaryDirectory() as temp, patch('core.web_attack_engine.shutil.which',return_value='/usr/bin/sqlmap'):
            cmd=WebAttackEngine().sqlmap_command(self.p,Path(temp))
            self.assertIn('--risk=1',cmd)
            self.assertIn('--technique=BEU',cmd)
            self.assertNotIn('--dump',cmd)
            self.assertIn('id=1',cmd[2])
    @patch('core.web_attack_engine.shutil.which',return_value='/usr/bin/sqlmap')
    @patch('core.web_attack_engine.subprocess.run')
    def test_sqlmap_parsing_and_evidence(self,run,which):
        run.return_value=SimpleNamespace(returncode=0,stdout="Parameter: id (GET)\nType: UNION query\nTitle: Generic UNION query (NULL)\n",stderr='')
        with tempfile.TemporaryDirectory() as temp:
            result=WebAttackEngine().execute(self.t,self.p,Path(temp),authorized=True)
            self.assertEqual(result['finding'],'SQLI_CONFIRMED_BY_TOOL')
            self.assertTrue(Path(result['evidence_file']).exists())
            self.assertFalse(run.call_args.kwargs['shell'])
    @patch('core.web_attack_engine.requests.Session',return_value=FakeRequests())
    def test_html_reflection_not_claimed_xss(self,_):
        plan=WebAttackPlan('WEB-2','HTML_REFLECTION',BASE+'vulnerabilities/xss_r/','GET','name',{'name':''},'LOW','test')
        with tempfile.TemporaryDirectory() as temp:
            result=WebAttackEngine().execute(self.t,plan,Path(temp),authorized=True)
            self.assertEqual(result['finding'],'HTML_REFLECTION_CONFIRMED')
            self.assertNotIn('XSS_EXECUTION_CONFIRMED',str(result))
    def test_requires_approval(self):
        with tempfile.TemporaryDirectory() as temp:
            result=WebAttackEngine().execute(self.t,self.p,Path(temp),authorized=False)
            self.assertEqual(result['status'],'DENIED')
    def test_multiselect_and_finish(self):
        forms=[WebForm(BASE+'vulnerabilities/sqli/','GET',{'id':'1'},['SQLI']),
               WebForm(BASE+'vulnerabilities/xss_r/','GET',{'name':'1'},['HTML_REFLECTION'])]
        inputs=iter(['1,2','no','no'])
        with tempfile.TemporaryDirectory() as temp, patch('core.web_attack_menu.shutil.which',return_value='/usr/bin/sqlmap'):
            result=interactive_web_attacks(self.t,AttackSurface(BASE,forms=forms),Path(temp),input_func=lambda _:next(inputs),print_func=lambda _:None)
            self.assertEqual(len(result),2)
            self.assertTrue(all(x['status']=='DENIED' for x in result))

class IntegrationTests(unittest.TestCase):
    def test_followup_preserves_path(self):
        planner=FollowupPlanner(policy_path=Path(__file__).resolve().parents[1]/'config'/'followup_policy.yaml') if (Path(__file__).resolve().parents[1]/'config'/'followup_policy.yaml').exists() else None
        if planner is None: self.skipTest('followup policy supplied by existing project')
        planner.web_target=WebTarget.from_url('10.0.2.15',BASE)
        self.assertEqual(planner._build_url('10.0.2.15',{'port':80,'service':'http'}),BASE)
    def test_html_report(self):
        from core.report_generator import ReportGenerator
        r=ReportGenerator()
        rendered=r._render_web_attacks({'web_target':BASE,
                'attack_surface':{'pages':[BASE],'forms':[{'method':'GET','url':BASE,'parameters':['id'],'candidate_tests':['SQLI']}]},
                'web_attack_results':[{'kind':'SQLI','finding':'SQLI_CONFIRMED_BY_TOOL','url':BASE,'parameter':'id','status':'COMPLETED','approval':'explicit_yes','techniques':['UNION query']} ]})
        self.assertIn('SQLI_CONFIRMED_BY_TOOL',rendered)
        self.assertIn('Application-Aware Security Testing',rendered)

if __name__ == '__main__': unittest.main()

class NucleiRoutingTests(unittest.TestCase):
    def test_nuclei_url_uses_application_base(self):
        from core.validation_engine import ValidationEngine
        from models.validation_result import ValidationResult
        base = Path(__file__).resolve().parents[1]
        engine = ValidationEngine(base/'config'/'validation_policy.yaml')
        url_captured = []
        def fake_cmd(nuclei, url):
            url_captured.append(url)
            return ['/usr/bin/nuclei','-u',url]
        with tempfile.TemporaryDirectory() as tmp, \
             patch('core.validation_engine.shutil.which',return_value='/usr/bin/nuclei'), \
             patch.object(engine,'_build_nuclei_command',side_effect=fake_cmd), \
             patch('core.validation_engine.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout='',stderr='')):
            engine._run_nuclei_checks('10.0.2.15',[{'port':80,'protocol':'tcp','service':'http','product':'Apache','state':'open'}],Path(tmp),ValidationResult(),WebTarget.from_url('10.0.2.15',BASE))
            self.assertEqual(url_captured,[BASE])
