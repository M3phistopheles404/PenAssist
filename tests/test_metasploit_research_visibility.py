"""Offline tests: no Metasploit executable is invoked."""
import unittest
from pathlib import Path
from dataclasses import dataclass
from core.metasploit_research_visibility import (
    expand_metasploit_research, review_metasploit_research, show_metasploit_research,
)

@dataclass
class FakeEntry:
    module: str

class FakePlanner:
    def __init__(self):
        self.calls = 0
    def inventory(self):
        self.calls += 1
        return [
            FakeEntry('exploit/multi/http/apache_normalize_path_rce'),
            FakeEntry('exploit/multi/http/apache_mod_cgi_bash_env_exec'),
            FakeEntry('exploit/multi/http/apache_airflow_foo'),
            FakeEntry('exploit/multi/http/apache_ofbiz_rce'),
            FakeEntry('exploit/multi/http/cmd_inject_form'),
            FakeEntry('exploit/multi/http/php_upload_probe'),
            FakeEntry('exploit/multi/http/sql_injection_rce'),
            FakeEntry('exploit/multi/ssh/other'),
        ]

PARSED={'hosts':[{'addresses':[{'type':'ipv4','address':'10.0.2.15'}],
                  'open_ports':[{'port':80,'state':'open','service':'http',
                                 'product':'Apache httpd','version':'2.4.68'}]}]}

class TestResearchVisibility(unittest.TestCase):
    def test_apache_only_research_not_executable(self):
        previous={'candidates':[], 'indexed_module_count':8, 'status':'NO_SUPPORTED_MATCH'}
        result=expand_metasploit_research(previous, FakePlanner(), PARSED)
        names={r['module'] for r in result['research_leads']}
        self.assertIn('exploit/multi/http/apache_normalize_path_rce',names)
        self.assertIn('exploit/multi/http/apache_mod_cgi_bash_env_exec',names)
        self.assertNotIn('exploit/multi/http/apache_airflow_foo',names)
        self.assertNotIn('exploit/multi/http/apache_ofbiz_rce',names)
        self.assertNotIn('exploit/multi/http/cmd_inject_form',names)
        self.assertEqual(result['candidates'],[])
        self.assertEqual(previous,{'candidates':[], 'indexed_module_count':8, 'status':'NO_SUPPORTED_MATCH'})
        self.assertTrue(all(x['status']=='RESEARCH_ONLY' and not x['eligible_for_execution']
                            and x['compatibility']=='NOT_VERIFIED' for x in result['research_leads']))
    def test_existing_supervised_candidates_unchanged(self):
        candidate={'module':'exploit/unix/ftp/sample','target':'10.0.2.15'}
        review={'candidates':[candidate]}
        enriched=expand_metasploit_research(review,FakePlanner(),PARSED)
        self.assertEqual(enriched['candidates'],[candidate])
        self.assertEqual(review,{'candidates':[candidate]})
    def test_completed_app_evidence_expands_read_only(self):
        proof=[{'status':'COMPLETED','finding':'COMMAND_EXECUTION_DEMONSTRATED'},
               {'status':'COMPLETED','finding':'PHP_UPLOAD_EXECUTION_DEMONSTRATED'},
               {'status':'COMPLETED','finding':'DVWA_DATABASE_ROWS_EXTRACTED'}]
        result=expand_metasploit_research({'candidates':[]},FakePlanner(),PARSED,proof)
        names={x['module'] for x in result['research_leads']}
        self.assertIn('exploit/multi/http/cmd_inject_form',names)
        self.assertIn('exploit/multi/http/php_upload_probe',names)
        self.assertIn('exploit/multi/http/sql_injection_rce',names)
    def test_unconfirmed_app_evidence_ignored(self):
        proof=[{'status':'INCONCLUSIVE','finding':'COMMAND_EXECUTION_DEMONSTRATED'},
               {'status':'COMPLETED','finding':'XSS_PAYLOAD_PRESENT_BROWSER_CHECK_REQUIRED'}]
        result=expand_metasploit_research({}, FakePlanner(), PARSED, proof)
        self.assertNotIn('exploit/multi/http/cmd_inject_form',
                         {x['module'] for x in result['research_leads']})
    def test_unobserved_target_cannot_be_invented(self):
        other={'hosts':[{'addresses':[{'type':'ipv4','address':'not an ip'}],
                         'open_ports':[{'port':80,'service':'http','product':'Apache httpd'}]}]}
        result=expand_metasploit_research({},FakePlanner(),other)
        self.assertEqual(result['research_leads'],[])
    def test_optional_review_never_runs_an_exploit(self):
        enriched=expand_metasploit_research({},FakePlanner(),PARSED)
        lines=[]
        selection=review_metasploit_research(enriched,input_fn=lambda _: '1',output_fn=lines.append)
        self.assertEqual(selection['execution_status'],'NOT_EXECUTED')
        self.assertTrue(any('NOT_EXECUTED' in line for line in lines))
    def test_menu_output_distinguishes_leads(self):
        enriched=expand_metasploit_research({},FakePlanner(),PARSED)
        lines=[]
        show_metasploit_research(enriched,output_fn=lines.append)
        self.assertTrue(any('NONE newly authorized for execution' in x for x in lines))

if __name__=='__main__':
    unittest.main()
