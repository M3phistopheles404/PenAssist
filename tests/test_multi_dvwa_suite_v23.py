import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from models.attack_surface import AttackSurface, WebForm
from core.web_target import WebTarget
from core.dvwa_lab_suite import LabSuite, _parse_dummy_accounts, _script_reflects, _capture_script, FORMS, CHOICES

BASE = "http://10.0.2.15/DVWA/"


def surface():
    forms=[]
    for name, method, field in FORMS.values():
        forms.append(WebForm(url=BASE+"vulnerabilities/"+name+"/", method=method, parameters={field:""}))
    return AttackSurface(base_url=BASE, forms=forms)


class FakeResp:
    def __init__(self, html, status=200):
        self.text=html
        self.status_code=status
    def __enter__(self): return self
    def __exit__(self, *_): return False
    def iter_content(self, size): yield self.text.encode('utf-8')


class FakeClient:
    def __init__(self):
        self.trust_env=False
        self.pending_stored=""
        self.php_content=""
    def get(self, url, **kw):
        if 'hackable/uploads/' in url:
            import re
            m=re.search(r'"(PENASSIST_PHP_[A-F0-9]+)"',self.php_content)
            return FakeResp(m.group(1) if m else '')
        form=""
        p=urlsplit(url).path
        if 'sqli/' in p: form='<form method="GET"><input name="id"></form>'
        elif 'xss_r/' in p: form='<form method="GET"><input name="name"></form>'
        elif 'xss_s/' in p: form='<form method="POST"><input name="mtxMessage"></form>'
        elif 'upload/' in p: form='<form method="POST"><input name="Upload"></form>'
        if kw.get('params') and 'id' in kw['params']:
            form+='<pre>ID: injected<br />First name: admin<br />Surname: 5f4dcc3b5aa765d61d8327deb882cf99</pre>'
        if kw.get('params') and 'name' in kw['params']:
            form+='<pre>Hello '+kw['params']['name']+'</pre>'
        if self.pending_stored and 'xss_s/' in p:
            form+='<pre>'+self.pending_stored+'</pre>'
        return FakeResp(form)
    def post(self, url, **kw):
        if 'xss_s/' in url:
            self.pending_stored=kw['data']['mtxMessage']
        if 'upload/' in url:
            self.php_content=kw['files']['uploaded'][1]
        return FakeResp('<p>saved</p>')
    def close(self): pass


class MultiDVWATests(unittest.TestCase):
    def setUp(self):
        self.target=WebTarget.from_url('10.0.2.15', BASE)
        self.surface=surface()
        self.suite=LabSuite({'enabled':True,'allowed_hosts':['10.0.2.15']},session_factory=FakeClient)
        self.tmp=tempfile.TemporaryDirectory()
    def tearDown(self): self.tmp.cleanup()

    def test_expected_cases(self): self.assertEqual(len(CHOICES),5)
    def test_scope_restricts_other_host(self):
        t=WebTarget.from_url('10.0.2.16','http://10.0.2.16/DVWA/')
        self.assertFalse(self.suite.candidate(t,self.surface,'DVWA_SQLI_DUMMY_CREDENTIALS'))
    def test_disallows_wrong_base_path(self):
        t=WebTarget.from_url('10.0.2.15','http://10.0.2.15/other/')
        self.assertFalse(self.suite.candidate(t,self.surface,'DVWA_XSS_REFLECTED'))
    def test_missing_form_blocks(self):
        self.assertFalse(self.suite.candidate(self.target, AttackSurface(base_url=BASE),'DVWA_XSS_STORED'))
    def test_unapproved_does_not_contact(self):
        r=self.suite.run(self.target,self.surface,self.tmp.name,'DVWA_SQLI_DUMMY_CREDENTIALS',authorized=False)
        self.assertEqual(r['status'],'DENIED')
        self.assertTrue(Path(r['evidence_file']).exists())
    def test_sql_extracts_only_training_hashes(self):
        r=self.suite.run(self.target,self.surface,self.tmp.name,'DVWA_SQLI_DUMMY_CREDENTIALS',authorized=True)
        self.assertEqual(r['finding'],'DVWA_DUMMY_HASHES_EXTRACTED')
        self.assertIn('admin',r['command_output'])
        self.assertEqual(len(r['dummy_accounts']),1)
    def test_xss_reflected_pending_browser(self):
        r=self.suite.run(self.target,self.surface,self.tmp.name,'DVWA_XSS_REFLECTED',authorized=True)
        self.assertEqual(r['finding'],'XSS_SCRIPT_IN_RESPONSE_BROWSER_CHECK_REQUIRED')
        self.assertTrue(r['browser_url'].startswith(BASE+'vulnerabilities/xss_r/?'))
    def test_xss_dummy_capture_no_network_io_in_script(self):
        js=_capture_script('PA23_TEST')
        self.assertNotIn('fetch(',js)
        self.assertNotIn('XMLHttpRequest',js)
        self.assertNotIn('document.cookie',js)
        r=self.suite.run(self.target,self.surface,self.tmp.name,'DVWA_XSS_DUMMY_CAPTURE',authorized=True)
        self.assertEqual(r['status'],'COMPLETED')
    def test_stored_xss_retrieved_separately(self):
        r=self.suite.run(self.target,self.surface,self.tmp.name,'DVWA_XSS_STORED',authorized=True)
        self.assertEqual(r['finding'],'STORED_XSS_SCRIPT_PRESENT_BROWSER_CHECK_REQUIRED')
    def test_upload_proves_php_execution(self):
        r=self.suite.run(self.target,self.surface,self.tmp.name,'DVWA_PHP_UPLOAD_PROOF',authorized=True)
        self.assertEqual(r['finding'],'PHP_UPLOAD_EXECUTION_DEMONSTRATED')
        self.assertIn('PENASSIST_PHP_',r['command_output'])
    def test_sqli_parser_refuses_plaintext(self):
        self.assertEqual([], _parse_dummy_accounts('<pre>First name: admin<br>Surname: password123</pre>'))
    def test_xss_requires_script_node(self):
        self.assertFalse(_script_reflects('<div>PA23_TEST</div>','PA23_TEST'))
        self.assertTrue(_script_reflects('<script>alert("PA23_TEST")</script>','PA23_TEST'))

if __name__=='__main__':unittest.main()
