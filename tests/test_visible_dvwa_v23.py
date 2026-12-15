"""Regression tests for interactive visible output and non-reflection proof."""
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from core.dvwa_demo_exploits import DvwaDemoEngine, interactive_dvwa_demo
from core.report_generator import ReportGenerator
from core.web_target import WebTarget
from models.attack_surface import AttackSurface, WebForm

class Response:
    def __init__(self, text, status=200):
        self.text=text
        self.status_code=status
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def iter_content(self, size): yield self.text.encode('utf8')

class Server:
    def __init__(self, mode='success'):
        self.mode=mode
        self.sent=[]
        self.trust_env=True
    def get(self,*args,**kwargs):
        return Response('<form method="POST"><input name="ip"><input name="Submit"></form>')
    @staticmethod
    def decode(text):
        return ''.join(chr(int(x,8)) for x in re.findall(r'\\0([0-7]{3})', text))
    def post(self, url, data, **kwargs):
        self.sent.append((url,data,kwargs))
        payload=data['ip']
        quoted_printfs=re.findall(r"printf '%b' '([^']*)'",payload)
        decoded=[self.decode(x) for x in quoted_printfs]
        if self.mode=='reflection':
            return Response('<div>'+payload+'</div><pre>no command output</pre>')
        if self.mode=='markers_outside_pre':
            return Response('<div>'+decoded[0]+'www-data'+decoded[-1]+'</div><pre>nothing</pre>')
        if len(decoded)<2:
            raise AssertionError('Missing markers')
        if '; whoami;' in payload:
            stdout='www-data\n'
        elif '; hostname;' in payload:
            stdout='dvwa-lab\n'
        elif '; id;' in payload:
            stdout='uid=33(www-data) gid=33(www-data)\n'
        else:
            stdout=decoded[1]
        return Response('<html><pre>ping output\n'+decoded[0]+stdout+decoded[-1]+'</pre></html>')
    def close(self): pass

class VisibleDemoTests(unittest.TestCase):
    def setUp(self):
        self.target=WebTarget.from_url('10.0.2.15','http://10.0.2.15/DVWA/')
        self.surface=AttackSurface(base_url=self.target.url, forms=[WebForm(url='http://10.0.2.15/DVWA/vulnerabilities/exec/', method='POST',parameters={'ip':'','Submit':'Submit'})])
        self.policy={'enabled':True,'allowed_hosts':['10.0.2.15']}

    def test_whoami_output_and_report(self):
        server=Server()
        with TemporaryDirectory() as root:
            result=DvwaDemoEngine(self.policy,session_factory=lambda:server).run(self.target,self.surface,Path(root),authorized=True,command='whoami')
            self.assertEqual(result['finding'],'COMMAND_EXECUTION_DEMONSTRATED')
            self.assertEqual(result['command_output'],'www-data')
            self.assertTrue(result['observed_marker'])
            self.assertNotIn('PENASSIST_BEGIN_',server.sent[0][1]['ip'])
            self.assertNotIn('PENASSIST_END_',server.sent[0][1]['ip'])
            html=ReportGenerator()._render_dvwa_demo([result])
            self.assertIn('Actual server output returned',html)
            self.assertIn('www-data',html)
            saved=Path(result['evidence_file']).read_text()
            self.assertIn('"command_output": "www-data"',saved)

    def test_echo_custom_message_display(self):
        server=Server()
        lines=[]
        answers=iter(['yes','echo','HELLO_FROM_PENASSIST','EXPLOIT DVWA'])
        with TemporaryDirectory() as root:
            rows=interactive_dvwa_demo(self.target,self.surface,Path(root),self.policy,
                        input_func=lambda _:next(answers), print_func=lines.append,
                        engine=DvwaDemoEngine(self.policy,session_factory=lambda:server))
        self.assertEqual(rows[0]['command_output'],'HELLO_FROM_PENASSIST')
        self.assertIn('ACTUAL OUTPUT RETURNED BY DVWA SERVER','\n'.join(lines))
        self.assertIn('HELLO_FROM_PENASSIST','\n'.join(lines))
        sent=server.sent[0][1]['ip']
        self.assertNotIn('HELLO_FROM_PENASSIST',sent)  # custom input encoded in request

    def test_no_false_positive_if_reflected_or_outside_pre(self):
        for mode in ('reflection','markers_outside_pre'):
            with self.subTest(mode=mode),TemporaryDirectory() as root:
                result=DvwaDemoEngine(self.policy,session_factory=lambda:Server(mode)).run(self.target,self.surface,Path(root),authorized=True,command='whoami')
            self.assertEqual(result['finding'],'COMMAND_EXECUTION_NOT_CONFIRMED')

    def test_command_allowlist_rejects_shell_injection_before_traffic(self):
        server=Server()
        with TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError,'Allowed DVWA demo'):
                DvwaDemoEngine(self.policy,session_factory=lambda:server).run(self.target,self.surface,Path(root),authorized=True,command='cat /etc/shadow')
        self.assertEqual(server.sent,[])

    def test_invalid_echo_input_is_rejected(self):
        server=Server()
        with TemporaryDirectory() as root:
            with self.assertRaises(ValueError):
                DvwaDemoEngine(self.policy,session_factory=lambda:server).run(self.target,self.surface,Path(root),authorized=True,command='echo',message='HI; cat secret')
        self.assertEqual(server.sent,[])

    def test_invalid_consent_prevents_post(self):
        server=Server()
        answers=iter(['yes','whoami','yes'])
        with TemporaryDirectory() as root:
            rows=interactive_dvwa_demo(self.target,self.surface,Path(root),self.policy,
                        input_func=lambda _:next(answers),print_func=lambda _:None,
                        engine=DvwaDemoEngine(self.policy,session_factory=lambda:server))
        self.assertEqual(rows[0]['status'],'DENIED')
        self.assertEqual(server.sent,[])

    def test_report_html_escapes_command_output(self):
        html=ReportGenerator()._render_dvwa_demo([{'kind':'DVWA_COMMAND_EXEC_DEMO','status':'COMPLETED','finding':'COMMAND_EXECUTION_DEMONSTRATED','display_command':'whoami','command_output':'<script>x</script>','input_preview':'<input>'}])
        self.assertNotIn('<script>x</script>',html)
        self.assertIn('&lt;script&gt;',html)
        self.assertIn('&lt;input&gt;',html)

if __name__=='__main__': unittest.main()
