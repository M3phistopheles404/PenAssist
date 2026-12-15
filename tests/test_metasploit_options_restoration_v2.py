"""Metasploit regression: preserve review and restore Nmap-evidenced auxiliary menu.

No live Metasploit command or network access during these tests.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from core.metasploit_option_registry import (
    create_metasploit_options, present_metasploit_options, review_metasploit_exploit_feasibility,
)
from core.metasploit_integration import MetasploitIntegration


class MetasploitRestorationTests(TestCase):
    @staticmethod
    def scan(*services):
        return {'hosts':[{'addresses':[{'type':'ipv4','address':'10.0.2.15'}],
                          'open_ports':[{'port':p,'state':'open','service':s,'product':prod}
                                        for p,s,prod in services]}]}

    @staticmethod
    def integration():
        return MetasploitIntegration('config/metasploit_policy.yaml')

    def test_apache_only_no_exploit_still_offers_two_msf_service_modules(self):
        scan=self.scan((80,'http','Apache httpd'))
        ai={'assessment_summary':'Apache TCP/80 observed. SQL injection requires validation.'}
        opts=create_metasploit_options(scan, ai,
                 {'status':'NO_SUPPORTED_MATCH','indexed_module_count':42,'candidates':[]},
                 self.integration(),web_url='http://10.0.2.15/DVWA/')
        self.assertFalse(opts.has_exploit_review)
        self.assertTrue(opts.has_auxiliary)
        self.assertEqual(len(opts.auxiliary),2)
        modules={p.module for p in opts.auxiliary}
        self.assertIn('auxiliary/scanner/http/title',modules)
        self.assertIn('auxiliary/scanner/http/http_version',modules)
        self.assertTrue(all(p.target=='10.0.2.15' for p in opts.auxiliary))
        self.assertEqual([p.path for p in opts.auxiliary if p.action_id=='msf_http_title'], ['/DVWA/'])
        output=[]
        present_metasploit_options(opts,output_fn=output.append)
        text='\n'.join(output)
        self.assertIn('2 approved service-check',text)
        self.assertIn('0 local exploit-module research',text)
        self.assertIn('No compatible exploit-module lead',text)
        self.assertIn('AI context — unverified advice',text)
        self.assertNotIn('CONFIRMED EXPLOIT',text)

    def test_nondvwa_ssh_ftp_service_modules_preserved(self):
        scan=self.scan((22,'ssh','OpenSSH'), (21,'ftp','vsftpd'))
        opts=create_metasploit_options(scan, {'assessment_summary':'SSH and FTP require review'},
                                       None,self.integration(),web_url=None)
        self.assertEqual({p.module for p in opts.auxiliary},
                         {'auxiliary/scanner/ssh/ssh_version','auxiliary/scanner/ftp/ftp_version'})
        self.assertTrue(all(p.target=='10.0.2.15' for p in opts.auxiliary))

    def test_existing_exploit_research_candidates_not_removed(self):
        scan=self.scan((445,'netbios-ssn','Samba smbd'))
        candidate={'module':'exploit/multi/samba/example','target':'10.0.2.15',
                   'port':445,'status':'POTENTIAL_MODULE_MATCH',
                   'match_basis':['Product-name overlap: samba']}
        opts=create_metasploit_options(scan,{}, {'candidates':[candidate], 'indexed_module_count':2000},
                                       self.integration())
        self.assertTrue(opts.has_exploit_review)
        self.assertEqual(opts.exploit_candidates[0]['module'],candidate['module'])
        self.assertFalse(opts.has_auxiliary)  # no unapproved SMB scanners injected
        messages=[]
        present_metasploit_options(opts,output_fn=messages.append)
        self.assertIn('MODULE RESEARCH','\n'.join(messages))

    def test_user_policy_can_disable_just_auxiliary_menu(self):
        scan=self.scan((80,'http','Apache httpd'))
        opts=create_metasploit_options(scan,None,{'candidates':[]},
                                       self.integration(),allow_auxiliary=False)
        self.assertFalse(opts.has_auxiliary)

    def test_only_scanned_private_hosts_and_open_ports(self):
        scan={'hosts':[{'addresses':[{'type':'ipv4','address':'8.8.8.8'}],
                        'open_ports':[{'port':80,'state':'open','service':'http'}]},
                       {'addresses':[{'type':'ipv4','address':'10.0.2.15'}],
                        'open_ports':[{'port':22,'state':'closed','service':'ssh'}]}]}
        opts=create_metasploit_options(scan,None,None,self.integration())
        self.assertFalse(opts.has_auxiliary)

    def test_compatible_cve_module_from_recon_and_validation_is_exploit_option(self):
        """AI cannot invent a CVE; verified host CVE can match local module metadata."""
        from core.metasploit_exploit_workflow import MetasploitExploitWorkflow, ModuleEntry
        scan = self.scan((80, 'http', 'Apache httpd'))
        validation = {'findings': [{'host': '10.0.2.15', 'port': 80, 'status': 'MATCHED',
                                   'cve_ids': ['CVE-2024-12345']} ]}
        module = ModuleEntry('exploit/multi/http/apache_httpd_demo', Path('/unread/demo.rb'),
                             frozenset({'apache', 'httpd'}), frozenset({'CVE-2024-12345'}))
        with mock.patch.object(MetasploitExploitWorkflow, 'inventory', return_value=[module]):
            review = MetasploitExploitWorkflow().propose(
                scan, validation, {'assessment_summary': 'Prioritize the observed Apache service'})
        self.assertEqual(review['candidate_count'], 1)
        options = create_metasploit_options(scan, {'assessment_summary': 'Apache needs evaluation'},
                                           review, self.integration())
        self.assertTrue(options.has_exploit_review)
        self.assertEqual(options.exploit_candidates[0]['module'], module.module)
        self.assertIn('CVE-2024-12345', options.exploit_candidates[0]['evidence_cves'])
        self.assertEqual(options.exploit_candidates[0]['status'], 'POTENTIAL_MODULE_MATCH')

    def test_primary_msf_exploit_feasibility_when_no_module_matches(self):
        opts=create_metasploit_options(self.scan((80,'http','Apache httpd')),
             {'assessment_summary':'SQLi can be tested but no CVE was established'},
             {'status':'NO_SUPPORTED_MATCH','candidates':[], 'indexed_module_count':50},
             self.integration())
        out=[]
        result=review_metasploit_exploit_feasibility(opts,output_fn=out.append)
        self.assertEqual(result['status'],'REVIEW_ONLY')
        self.assertEqual(result['finding'],'NO_CORRELATED_EXPLOIT_MODULE')
        self.assertIn('no evidence-linked exploit module', '\n'.join(out).lower())

    def test_preexisting_msf_auxiliary_selections_still_approve_individual_runs(self):
        # This uses the real earlier MetasploitIntegration interactive menu
        # but a mocked command runner; it makes no network connection.
        integration=self.integration()
        scan=self.scan((80,'http','Apache httpd'))
        answers=iter(['yes', '1', 'yes', '0'])
        fake_result={"status":"completed","module":"auxiliary/scanner/http/title",
                     "action_id":"msf_http_title","target":"10.0.2.15",
                     "port":80,"finding_confirmed":False}
        outputs=[]
        with TemporaryDirectory() as td, mock.patch('shutil.which',return_value='/usr/bin/msfconsole'), \
             mock.patch.object(integration,'execute',return_value=fake_result) as execute:
            results=integration.interactive(scan,Path(td),web_base_url='http://10.0.2.15/DVWA/',
                                            input_fn=lambda _:next(answers),output_fn=outputs.append)
            self.assertEqual(len(results),1)
            self.assertEqual(results[0]['status'],'completed')
            self.assertFalse(results[0]['finding_confirmed'])
            self.assertEqual(execute.call_count,1)

    def test_app_keeps_all_features_and_msf_result_aggregation(self):
        app=Path('app.py').read_text(encoding='utf-8')
        self.assertIn('run_assessment_action_menu(',app)
        self.assertIn('interactive_all_dvwa_levels(',app)
        self.assertIn('create_metasploit_options(',app)
        self.assertIn('present_metasploit_options(',app)
        self.assertIn('MSF_AUXILIARY_CHECKS',app)
        self.assertIn('MSF_MODULE_REVIEW',app)
        self.assertIn('MSF_EXPLOIT_FEASIBILITY',app)
        self.assertIn('Possible exploitation paths — Metasploit',app)
        self.assertIn('metasploit_results.extend(results)',app)
        self.assertIn('"metasploit_results": metasploit_results',app)
        self.assertIn('"metasploit_exploit_review": metasploit_exploit_review',app)
        self.assertIn('EvidenceReplanner(',app)
        self.assertIn('"assessment_action_history": assessment_action_history',app)
        self.assertIn('"demo_exploitation_results": demo_exploitation_results',app)
        self.assertIn('enable_legacy_auxiliary',app)
