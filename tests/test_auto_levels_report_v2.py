"""Report-level regression tests for the three-profile comparison UI."""
from pathlib import Path
from unittest import TestCase
from core.report_theme import dashboard, _security_level_matrix


class ProfileMatrixTests(TestCase):
    def test_per_profile_outcome_distinguished(self):
        data={
            'session':{'requested_target':'10.0.2.15','session_id':'demo'},
            'summary':{}, 'scans':[{
                'target':'10.0.2.15',
                'demo_exploitation_results':[
                    {'kind':'DVWA_LEVEL_SQLI_DISCLOSURE','security_profile':'LOW','status':'COMPLETED',
                     'finding':'DVWA_DATABASE_ROWS_EXTRACTED','verified_security_profile':True},
                    {'kind':'DVWA_LEVEL_SQLI_DISCLOSURE','security_profile':'MEDIUM','status':'INCONCLUSIVE',
                     'finding':'SQLI_DISCLOSURE_NOT_CONFIRMED','verified_security_profile':True},
                    {'kind':'DVWA_LEVEL_SQLI_DISCLOSURE','security_profile':'HIGH','status':'DENIED',
                     'finding':'NOT_TESTED','verified_security_profile':False},
                    {'kind':'DVWA_LEVEL_UPLOAD_PHP_PROOF','security_profile':'HIGH','status':'NOT_SUPPORTED',
                     'finding':'NO_VALIDATED_HIGH_UPLOAD_ADAPTER','verified_security_profile':False},
                ],
                'web_attack_results': [], 'validation':{}
            }]
        }
        html=dashboard(data)
        self.assertIn('Low / Medium / High comparison',html)
        self.assertIn('SQL injection / account disclosure',html)
        self.assertIn('NOT_SUPPORTED',html)
        self.assertIn('INCONCLUSIVE',html)
        self.assertIn('DENIED',html)
        self.assertIn('NOT_TESTED',html)
        self.assertIn('Profile verified',html)
        self.assertIn('no validated adapter'.lower(), html.lower())

    def test_html_escapes_untrusted_content(self):
        html=_security_level_matrix([{'kind':'DVWA_LEVEL_SQLI_DISCLOSURE',
            'security_profile':'LOW','status':'NOT_SUPPORTED',
            'finding':'<script>abc</script>','verified_security_profile':False}])
        self.assertNotIn('<script>abc</script>',html)

    def test_no_security_level_prompt_in_main(self):
        source=Path(__file__).parents[1].joinpath('app.py').read_text(encoding='utf-8')
        self.assertNotIn('DVWA security level [low/medium/high;',source)
        self.assertIn('interactive_all_dvwa_levels(',source)
