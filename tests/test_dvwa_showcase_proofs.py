"""Offline tests for scoped DVWA browser demos; no network exploitation is performed."""
from __future__ import annotations

import hashlib
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.dvwa_adaptive_exploits import (
    AdaptiveDvwaAdapter, _lab_password_evidence, _uploaded_php_form,
    _xss_browser_payload, interactive_all_dvwa_levels,
)
from core.browser_verification import verify_javascript_alert


class DvwaShowcaseTests(unittest.TestCase):
    def test_known_training_hash_is_locally_verified_not_assumed(self):
        digest = hashlib.md5(b'charley').hexdigest()
        found = _lab_password_evidence([{'username': '1337', 'password_md5': digest}])
        self.assertEqual(found['recovered_count'], 1)
        self.assertEqual(found['results'][0]['plaintext'], 'charley')
        not_found = _lab_password_evidence([{'username': '1337', 'password_md5': '0'*32}],
            {'results': [{'username': '1337','recovered': True,'plaintext': 'charley'}]})
        self.assertEqual(not_found['recovered_count'], 0)
        self.assertIsNone(not_found['results'][0]['plaintext'])

    def test_php_proof_has_safe_echo_form_and_strict_verify_mode(self):
        content=_uploaded_php_form('PA_PHP_1234567890ABCDEF')
        self.assertIn('name="text"',content)
        self.assertIn('htmlspecialchars($pa_text, ENT_QUOTES | ENT_SUBSTITUTE',content)
        self.assertIn('$_GET["pa_verify"]',content)
        self.assertIn('exit;',content)
        self.assertNotIn('shell_exec',content)
        self.assertNotIn('system(',content)
        self.assertNotIn('passthru(',content)
        self.assertNotIn('eval(',content)

    def test_xss_proof_has_alert_banner_and_custom_string_at_every_level(self):
        marker='PA_XSS_ABCDEF123456'
        for level in ('low','medium','high'):
            with self.subTest(level=level):
                payload, expected = _xss_browser_payload(level, marker, 'Professor Demo')
                self.assertIn('Professor Demo',expected)
                self.assertIn(marker,expected)
                self.assertIn('alert(',payload)
                self.assertIn('penassist-xss-proof',payload)
                self.assertIn(marker,payload)
        bad_input = '</script><img src=x>'
        from core.dvwa_adaptive_exploits import _XSS_MESSAGE_PATTERN
        self.assertIsNone(_XSS_MESSAGE_PATTERN.fullmatch(bad_input))

    def test_php_upload_checks_exact_marker_and_browser_form_as_separate_gets(self):
        adapter=AdaptiveDvwaAdapter({'enabled':True, 'allowed_hosts':['10.0.2.15']}, level='low')
        called=[]
        def fake_request(client,method,url,**kwargs):
            called.append((method,url))
            if method=='POST':
                filename,payload,typ=kwargs['files']['uploaded']
                marker=re.search(r'PA_PHP_[A-F0-9]{16}',payload).group(0)
                self.assertTrue(filename.endswith('.php'))
                self.assertIn('name="text"',payload)
                fake_request.marker=marker
                return 200,'<p>File successfully uploaded</p>'
            if url.endswith('/vulnerabilities/upload/'):
                return 200,'<form method="POST"><input name="Upload"></form>'
            if url.endswith('?pa_verify=1'):
                return 200,fake_request.marker
            return 200, '<html><title>PenAssist Controlled Upload Proof</title><input id="pa_text"></html>'
        adapter._request=fake_request
        rec={}
        adapter._upload_proof(object(),'http://10.0.2.15/DVWA',rec)
        self.assertEqual(rec['finding'],'PHP_UPLOAD_EXECUTION_DEMONSTRATED')
        self.assertTrue(rec['browser_page_verified'])
        self.assertTrue(rec['browser_url'].endswith('.php'))
        self.assertTrue(any(url.endswith('?pa_verify=1') for _,url in called))
        self.assertTrue(any(url.endswith('.php') for _,url in called))

    def test_php_upload_404_is_not_reported_as_success(self):
        adapter=AdaptiveDvwaAdapter({'enabled':True,'allowed_hosts':['10.0.2.15']},level='low')
        def fake_request(client,method,url,**kwargs):
            if method=='POST':return 200,'File successfully uploaded'
            if url.endswith('/vulnerabilities/upload/'):
                return 200,'<form method="POST"><input name="Upload"></form>'
            return 404,'Not Found'
        adapter._request=fake_request
        rec={}
        adapter._upload_proof(object(),'http://10.0.2.15/DVWA',rec)
        self.assertEqual(rec['finding'],'UPLOAD_PROOF_NOT_FOUND_AFTER_POST')
        self.assertFalse(rec['execution_verified'])
        self.assertFalse(rec.get('browser_page_verified',False))

    def test_xss_response_proof_not_mislabeled_browser_execution(self):
        adapter=AdaptiveDvwaAdapter({'enabled':True,'allowed_hosts':['10.0.2.15']},level='high')
        def fake_request(client,method,url,**kwargs):
            if not kwargs.get('params'):
                return 200,'<form method="GET"><input name="name"></form>'
            return 200,'<html><body>Hello '+kwargs['params']['name']+'</body></html>'
        adapter._request=fake_request
        rec={}
        adapter._xss_proof(object(),'http://10.0.2.15/DVWA',rec,'Live Demo')
        self.assertEqual(rec['finding'],'XSS_PAYLOAD_PRESENT_BROWSER_CHECK_REQUIRED')
        self.assertEqual(rec['browser_verification'],'PENDING')
        self.assertIn('Live Demo',rec['browser_expected_alert'])
        self.assertIn('name=',rec['browser_url'])
        self.assertEqual(rec['browser_required_security_level'],'HIGH')

    def test_original_automated_browser_injection_api_stays_supported(self):
        class Target:
            url='http://10.0.2.15/DVWA/'
            def contains(self,url):return url.startswith(self.url)
        class Dialog:
            text='PenAssist XSS PROOF [PA_XSS_ABCDEF123456]'
            def accept(self):pass
        class Driver:
            def __init__(self):self.cookies=[]
            def set_page_load_timeout(self,x):pass
            def get(self,x):pass
            def add_cookie(self,c):self.cookies.append(c)
            def save_screenshot(self,path):Path(path).write_bytes(b'fake-png');return True
            def quit(self):pass
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'screenshots'/'proof.png'
            out=verify_javascript_alert(Target(),
                'http://10.0.2.15/DVWA/vulnerabilities/xss_r/?name=sample',
                'PA_XSS_ABCDEF123456',cookies={'security':'high'},
                driver_factory=Driver,alert_waiter=lambda d:Dialog(),screenshot_path=path)
            self.assertEqual(out['browser_verification'],'VERIFIED')
            self.assertEqual(out['browser_screenshot'],str(path))
            self.assertTrue(path.is_file())


if __name__ == '__main__':
    unittest.main()
