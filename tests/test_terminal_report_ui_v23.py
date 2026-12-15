"""Presentation-only regression checks for the Penassist V2 UI update."""
import io
import sys
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from core.terminal_ui import TerminalUI
from core.report_theme import dashboard, render_report_shell


class TerminalDisplayTests(unittest.TestCase):
    def test_heading_is_exactly_requested(self):
        ui = TerminalUI()
        with patch('core.terminal_ui.Console', None):
            with redirect_stdout(io.StringIO()) as output:
                ui.banner()
        self.assertIn('Penassist V2', output.getvalue())
        self.assertNotIn('v2.3 Demo', output.getvalue())

    def test_plain_fallback_preserves_approval_and_result(self):
        ui = TerminalUI()
        with patch('core.terminal_ui.Console', None):
            with redirect_stdout(io.StringIO()) as output:
                ui.line('[RESULT] INCONCLUSIVE / MSF_EXECUTION_NOT_CONFIRMED')
                ui.line('[ACTUAL SERVER OUTPUT]\nwww-data')
        self.assertIn('INCONCLUSIVE', output.getvalue())
        self.assertIn('www-data', output.getvalue())

    def test_rich_colored_result_cannot_turn_inconclusive_green(self):
        from core.terminal_ui import TerminalUI
        self.assertEqual(TerminalUI._style('[!] no result'), 'bold yellow')
        self.assertEqual(TerminalUI._style('[RESULT] COMPLETED / DVWA_DATABASE_ROWS_EXTRACTED'), 'bold green')
        self.assertEqual(TerminalUI._style('[RESULT] INCONCLUSIVE / MSF_EXECUTION_NOT_CONFIRMED'), 'bold yellow')

    def test_verbose_retains_repeated_evidence(self):
        ui = TerminalUI()
        ui.configure(verbose=True)
        with patch('core.terminal_ui.Console', None):
            with redirect_stdout(io.StringIO()) as output:
                ui.line('      Meaning: verification cannot prove exploitation')
        self.assertIn('Meaning:', output.getvalue())

    def test_short_mode_reduces_repeated_evidence(self):
        ui = TerminalUI()
        with patch('core.terminal_ui.Console', None):
            with redirect_stdout(io.StringIO()) as output:
                ui.line('      Meaning: repetitive text')
        self.assertEqual(output.getvalue(), '')


class HTMLReportDisplayTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            'session': {'session_id': 'LAB-2026-11', 'requested_target': '10.0.2.15'},
            'summary': {'confirmed_sqli': 2},
            'scans': [{
                'target': '10.0.2.15',
                'validation': {'error_count': 1, 'findings': []},
                'attack_surface': {'pages': [1, 2], 'forms': [1]},
                'web_attack_results': [{'status': 'COMPLETED', 'finding': 'SQLI_CONFIRMED_BY_TOOL', 'url': '/DVWA/vulnerabilities/sqli/'}],
                'demo_exploitation_results': [
                    {'status': 'COMPLETED', 'finding': 'COMMAND_EXECUTION_DEMONSTRATED', 'command_output': 'www-data'},
                    {'status': 'INCONCLUSIVE', 'finding': 'PHP_UPLOAD_EXECUTION_NOT_CONFIRMED', 'evidence_note': 'No output matched'},
                    {'status': 'COMPLETED', 'finding': 'HTML_REFLECTION_CONFIRMED'},
                ],
                'replanning': {'trace': [{'action': {'kind': 'SQLI'}, 'event': 'EXECUTED',
                                           'outcome': {'status': 'COMPLETED', 'finding': 'SQLI_CONFIRMED_BY_TOOL'},
                                           'rationale': 'Form evidence linked to parameter id'}]},
                'metasploit_exploit_review': {'candidates': []}
            }]
        }

    def test_report_has_sidebar_and_full_technical_details(self):
        html = render_report_shell(self.data, '<div>DISCOVERY-ORIGINAL</div>', '<div>ORIGINAL-TECHNICAL</div>')
        self.assertIn('href="#verified"', html)
        self.assertIn('<details id="technical"', html)
        self.assertIn('DISCOVERY-ORIGINAL', html)
        self.assertIn('ORIGINAL-TECHNICAL', html)

    def test_result_classification_never_labels_inconclusive_as_success(self):
        html = dashboard(self.data)
        self.assertIn('No output matched', html)
        self.assertIn('Inconclusive demos', html)
        self.assertIn('www-data', html)
        self.assertIn('SQL injection — tool confirmed', html)
        self.assertNotIn('PHP upload — server execution', html)

    def test_user_controlled_evidence_is_escaped(self):
        self.data['scans'][0]['demo_exploitation_results'][0]['command_output'] = '<script>alert(1)</script>'
        self.data['session']['session_id'] = '\"><img src=x onerror=alert(1)>'
        html = render_report_shell(self.data, '', '')
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertNotIn('<img src=x onerror=alert(1)>', html)
        self.assertIn('&lt;script&gt;', html)

    def test_report_is_offline_and_has_no_external_assets(self):
        html = render_report_shell(self.data, '', '')
        self.assertNotIn('cdnjs', html)
        self.assertNotIn('<link rel="stylesheet"', html)
        self.assertIn('Metasploit module review', html)


if __name__ == '__main__':
    unittest.main()
