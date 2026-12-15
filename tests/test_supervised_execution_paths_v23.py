"""Network-free tests for generalized supervised checks and repeatable path discovery."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.metasploit_supervised_execution import MetasploitSupervisedExecution, check_classification
from core.web_discovery import WebDiscovery, merge_discovery
from core.web_target import WebTarget


HOST='10.50.0.12'
MODULE='exploit/linux/sample/product_cve_2020_1234'


def candidate(cves=None):
    return {'module':MODULE,'title':MODULE,'host':HOST,'target':f'{HOST}:8080','port':8080,
            'evidence_cves':cves if cves is not None else ['CVE-2020-1234']}


class FakeMsf:
    def __init__(self, output='[+] The target is vulnerable', exit_code=0):
        self.calls=[];self.resources=[];self.output=output;self.exit_code=exit_code
    def __call__(self,args,**kwargs):
        self.calls.append(args)
        self.resources.append(Path(args[-1]).read_text())
        return subprocess.CompletedProcess(args,self.exit_code,self.output,'')


class SupervisedExecutionTests(unittest.TestCase):
    def positive_policy(self):
        return {'enable_module_checks':True,'enable_exploit_execution':True,
                'approved_exploit_modules':{MODULE:{'approved_target':HOST,'approved_port':8080,
                   'required_cves':['CVE-2020-1234'],
                   'non_destructive_review_completed':True,'options':{'TARGETURI':'/service/'}}}}

    def test_module_check_without_allowlist_never_exploits(self):
        fake=FakeMsf()
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution({'enable_module_checks':True,'enable_exploit_execution':True},runner=fake)
            result=ctl.interact(candidate(),Path(d),input_fn=lambda _: 'CHECK',output_fn=lambda _:None)
            self.assertEqual(result['check_status'],'CHECK_POSITIVE')
            self.assertEqual(result['execution_status'],'NOT_EXECUTED')
            self.assertEqual(len(fake.calls),1)
            self.assertIn('\ncheck\n',fake.resources[0])
            self.assertNotIn('\nexploit',fake.resources[0])

    def test_explicit_reviewed_module_and_exact_approval_can_run_once(self):
        fake=FakeMsf()
        responses=iter(['CHECK',f'EXECUTE {MODULE} ON {HOST}:8080'])
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution(self.positive_policy(),runner=fake)
            record=ctl.interact(candidate(),Path(d),input_fn=lambda _:next(responses),output_fn=lambda _:None)
            self.assertEqual(record['check_status'],'CHECK_POSITIVE')
            self.assertEqual(record['execution_status'],'ATTEMPTED_UNVERIFIED')
            self.assertEqual(len(fake.calls),2)
            self.assertIn(f'set RHOSTS {HOST}',fake.resources[0])
            self.assertIn('set TARGETURI /service/',fake.resources[1])
            self.assertIn('\nexploit -z\n',fake.resources[1])
            self.assertTrue(Path(record['evidence_file']).is_file())
            self.assertFalse(any(Path(d).glob('**/*.rc')))

    def test_weak_product_match_never_executes_even_with_whitelist(self):
        fake=FakeMsf()
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution(self.positive_policy(),runner=fake)
            record=ctl.interact(candidate([]),Path(d),input_fn=lambda _: 'CHECK',output_fn=lambda _:None)
            self.assertEqual(record['execution_status'],'NOT_EXECUTED')
            self.assertIn('no confirmed matching CVE or independently documented compatibility',record['execution_blockers'])
            self.assertEqual(len(fake.calls),1)

    def test_documented_non_cve_compatibility_with_positive_check_and_approval(self):
        fake=FakeMsf()
        approved=self.positive_policy()
        entry=approved['approved_exploit_modules'][MODULE]
        entry['required_cves']=[]
        entry['manual_compatibility_verified']=True
        responses=iter(['CHECK',f'EXECUTE {MODULE} ON {HOST}:8080'])
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution(approved,runner=fake)
            record=ctl.interact(candidate([]),Path(d),input_fn=lambda _:next(responses),output_fn=lambda _:None)
            self.assertEqual(record['policy_compatibility_basis'],'MANUALLY_VERIFIED')
            self.assertEqual(record['execution_status'],'ATTEMPTED_UNVERIFIED')
            self.assertEqual(len(fake.calls),2)

    def test_negative_check_blocks_execution(self):
        fake=FakeMsf('[*] The target is not vulnerable')
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution(self.positive_policy(),runner=fake)
            record=ctl.interact(candidate(),Path(d),input_fn=lambda _: 'CHECK',output_fn=lambda _:None)
            self.assertEqual(record['check_status'],'CHECK_NEGATIVE')
            self.assertEqual(len(fake.calls),1)

    def test_unsafe_policy_resource_arguments_cannot_inject_metacommands(self):
        fake=FakeMsf()
        bad=self.positive_policy();bad['approved_exploit_modules'][MODULE]['options']['TARGETURI']='/\nexploit'
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution(bad,runner=fake)
            with self.assertRaises(ValueError):
                ctl.interact(candidate(),Path(d),input_fn=lambda _:'CHECK',output_fn=lambda _:None)
            self.assertEqual(fake.calls,[])

    def test_default_check_decline_sends_no_command(self):
        fake=FakeMsf()
        with tempfile.TemporaryDirectory() as d:
            ctl=MetasploitSupervisedExecution(self.positive_policy(),runner=fake)
            record=ctl.interact(candidate(),Path(d),input_fn=lambda _:'no',output_fn=lambda _:None)
            self.assertEqual(record['check_status'],'OPERATOR_DECLINED')
            self.assertEqual(fake.calls,[])

    def test_check_classifications(self):
        self.assertEqual(check_classification('[-] Check method is not implemented'),'CHECK_UNSUPPORTED')
        self.assertEqual(check_classification('The target is vulnerable'),'CHECK_POSITIVE')
        self.assertEqual(check_classification('Unknown'),'CHECK_INCONCLUSIVE')


class FakeResponse:
    def __init__(self,body):
        self.status_code=200
        self.headers={'Content-Type':'text/html'}
        self.encoding='utf-8'
        self.body=body.encode()
    def iter_content(self,size): yield self.body
    def close(self):pass

class FakeWebSession:
    def __init__(self):
        self.headers={};self.trust_env=True;self.seen=[]
    def get(self,url,**kwargs):
        self.seen.append(url)
        if url.endswith('/internal/'):
            return FakeResponse('<html><form method="post" action="/internal/upload">'
                    '<input type="file" name="upload"><input type="submit" name="Submit"></form></html>')
        if url.endswith('/admin/'):
            return FakeResponse('<html><h1>Admin index</h1></html>')
        return FakeResponse('<html><h1>Homepage</h1></html>')

class AdditionalPathsTests(unittest.TestCase):
    def setUp(self): self.target=WebTarget.from_url(HOST,f'http://{HOST}:3333/')

    def test_repeatable_paths_merge_without_overwriting(self):
        fake=FakeWebSession()
        with patch('core.web_discovery.requests.Session',return_value=fake):
            first=WebDiscovery(max_pages=5).discover(self.target)
            self.assertEqual(len(first.forms),0)
            add1=WebDiscovery(max_pages=5,supplemental_paths=['/admin/']).discover(self.target,seed_paths_only=True)
            self.assertEqual(len(add1.forms),0)
            merged=merge_discovery(first,add1)
            add2=WebDiscovery(max_pages=5,supplemental_paths=['/internal/']).discover(self.target,seed_paths_only=True)
            merged=merge_discovery(merged,add2)
        self.assertIn(f'http://{HOST}:3333/admin/',merged.pages)
        self.assertIn(f'http://{HOST}:3333/internal/',merged.pages)
        self.assertEqual(len(merged.forms),1)
        self.assertEqual(merged.forms[0].method,'POST')
        self.assertEqual(merged.coverage['operator_supplied_paths_inspected'],2)

    def test_unsafe_out_of_scope_seed_never_requested(self):
        fake=FakeWebSession()
        with patch('core.web_discovery.requests.Session',return_value=fake):
            result=WebDiscovery(supplemental_paths=['/../../outside/','//evil.example/']).discover(self.target,seed_paths_only=True)
        self.assertEqual(fake.seen,[])
        self.assertEqual(result.pages,[])

    def test_duplicate_merged_path_and_form_not_repeated(self):
        fake=FakeWebSession()
        with patch('core.web_discovery.requests.Session',return_value=fake):
            a=WebDiscovery(supplemental_paths=['/internal/']).discover(self.target,seed_paths_only=True)
            b=WebDiscovery(supplemental_paths=['/internal/']).discover(self.target,seed_paths_only=True)
        out=merge_discovery(a,b)
        self.assertEqual(len(out.forms),1)
        self.assertEqual(len(out.pages),1)

if __name__=='__main__':unittest.main()
