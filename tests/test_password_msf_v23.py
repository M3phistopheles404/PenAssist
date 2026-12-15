"""Offline compatibility/security tests. No target network requests and no msfconsole invocation."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import hashlib
import json
import unittest

from core.dvwa_password_recovery import recover_md5
from core.metasploit_dvwa_exploit import MsfDvwaExploitEngine, START, END
from core.dvwa_exploit_catalog import build_exploit_catalog
from core.web_target import WebTarget
from models.attack_surface import AttackSurface, WebForm
from core.dvwa_lab_suite import interactive_dvwa_lab_suite, LabSuite
from core.report_generator import ReportGenerator

URL = 'http://10.0.2.15/DVWA/'
POLICY = {'enabled': True, 'allowed_hosts':['10.0.2.15']}

def target():return WebTarget.from_url('10.0.2.15',URL)
def surface():
    return AttackSurface(base_url=URL, forms=[
        WebForm(url=URL+'vulnerabilities/sqli/',method='GET',parameters={'id':''}),
        WebForm(url=URL+'vulnerabilities/exec/',method='POST',parameters={'ip':''})])

class FakeMsf:
    def __init__(self,stdout=None,returncode=0):
        self.calls=[];self.stdout=stdout if stdout is not None else START+'\nwww-data\n'+END+'\n'
        self.returncode=returncode
    def __call__(self,args,**kwargs):
        self.calls.append((args,kwargs))
        rc=Path(args[-1]).read_text()
        assert 'use exploit/multi/http/penassist_dvwa_exec_proof' in rc
        assert 'set TARGETURI /DVWA/' in rc
        return SimpleNamespace(stdout=self.stdout,stderr='',returncode=self.returncode)

class RecoveryAndMSFTests(unittest.TestCase):
    def test_actual_user_hashes_recover_all_four(self):
        cases={'admin':('5f4dcc3b5aa765d61d8327deb882cf99','password'),
               'gordonb':('e99a18c428cb38d5f260853678922e03','abc123'),
               '1337':('8d3533d75ae2c3966d7e0d4fcc69216b','charley'),
               'pablo':('0d107d09f5bbe40cade3de5c71e9e9b7','letmein')}
        result=recover_md5([{'username':name,'password_md5':h} for name,(h,p) in cases.items()])
        self.assertEqual(result['recovered_count'],4)
        for item in result['results']:
            self.assertEqual(item['plaintext'],cases[item['username']][1])
            self.assertEqual(hashlib.md5(item['plaintext'].encode()).hexdigest(),item['password_md5'])
    def test_hash_that_is_not_in_dictionary_remains_unknown(self):
        d=hashlib.md5(b'NotACommonRandomLongDVWASamplePassword').hexdigest()
        x=recover_md5([{'username':'sample','password_md5':d}],max_guesses=3)
        self.assertFalse(x['results'][0]['recovered'])
        self.assertIsNone(x['results'][0]['plaintext'])
        self.assertEqual(x['stop_reason'],'GUESS_LIMIT')
    def test_user_supplied_wordlist_only_offline(self):
        with TemporaryDirectory() as td:
            f=Path(td)/'dict.txt';f.write_text('wrong\ncatfish\n')
            d=hashlib.md5(b'catfish').hexdigest()
            result=recover_md5([{'username':'alice','password_md5':d}],wordlist=f)
            self.assertEqual(result['results'][0]['plaintext'],'catfish')
            self.assertEqual(result['tested_candidates'],2)
    def test_catalog_msf_option_requires_actual_form(self):
        c=build_exploit_catalog(target(),surface(),POLICY)
        self.assertTrue(next(x for x in c if x['number']=='7')['eligible'])
        no=build_exploit_catalog(target(),AttackSurface(base_url=URL),POLICY)
        self.assertFalse(next(x for x in no if x['number']=='7')['eligible'])
    def test_msf_denied_never_calls_runner(self):
        fake=FakeMsf()
        e=MsfDvwaExploitEngine(POLICY,runner=fake,executable='/usr/bin/msfconsole')
        with TemporaryDirectory() as td:
            res=e.run(target(),surface(),td,authorized=False)
            self.assertEqual(res['status'],'DENIED')
            self.assertFalse(fake.calls)
    def test_msf_proof_visible_and_evidence_saved(self):
        fake=FakeMsf()
        e=MsfDvwaExploitEngine(POLICY,runner=fake,executable='/usr/bin/msfconsole')
        with TemporaryDirectory() as td:
            res=e.run(target(),surface(),td,authorized=True,command='whoami')
            self.assertEqual(res['finding'],'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED')
            self.assertEqual(res['command_output'],'www-data')
            self.assertTrue(Path(res['evidence_file']).is_file())
            content=json.loads(Path(res['evidence_file']).read_text())
            self.assertNotIn('password',content)
    def test_msf_no_server_proof_is_not_success(self):
        fake=FakeMsf(stdout='Exploit completed but no session was created',returncode=0)
        e=MsfDvwaExploitEngine(POLICY,runner=fake,executable='/usr/bin/msfconsole')
        with TemporaryDirectory() as td:
            r=e.run(target(),surface(),td,authorized=True)
            self.assertEqual(r['status'],'INCONCLUSIVE')
            self.assertNotEqual(r['finding'],'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED')
    def test_bad_commands_rejected_before_runner(self):
        fake=FakeMsf();e=MsfDvwaExploitEngine(POLICY,runner=fake,executable='/usr/bin/msfconsole')
        with TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                e.run(target(),surface(),td,authorized=True,command='id;cat /etc/passwd')
            self.assertFalse(fake.calls)
    def test_report_plaintext_explained_and_escaped(self):
        text=Path(__file__).resolve().parent.parent/'core'/'report_generator.py'
        s=text.read_text()
        self.assertIn('Offline Dictionary Recovery',s)
        self.assertIn('Metasploit exploit module confirmed',s)
        self.assertIn('self._escape(passwd)',s)
    def test_bundled_ruby_is_exploit_module(self):
        file=Path(__file__).resolve().parent.parent/'msf_modules/exploits/multi/http/penassist_dvwa_exec_proof.rb'
        ruby=file.read_text()
        self.assertIn('class MetasploitModule < Msf::Exploit::Remote',ruby)
        self.assertIn('PENASSIST_MSF_PROOF_BEGIN',ruby)
        self.assertNotIn('reverse_tcp',ruby)

if __name__=='__main__':unittest.main()
