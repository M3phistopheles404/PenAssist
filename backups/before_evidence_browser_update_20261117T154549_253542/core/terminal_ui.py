"""Human-readable in-terminal presentation for Penassist V2.

Display only: no control over the scanner, policy gates, authorization or targets.
Rich is optional; if unavailable, all messages still print normally.  All untrusted
text is rendered as literal text (never interpreted as Rich markup).
"""
from __future__ import annotations
import builtins
import os
import re
import sys
from typing import Any

try:
    from rich.console import Console
    from rich.text import Text
    from rich.panel import Panel
    from rich.table import Table
    from rich.rule import Rule
except ImportError:  # existing installations without Rich continue to work
    Console = Text = Panel = Table = Rule = None


class TerminalUI:
    def __init__(self):
        self.verbose = False
        self.no_color = False

    def configure(self, *, verbose: bool = False, no_color: bool = False) -> None:
        self.verbose = bool(verbose)
        self.no_color = bool(no_color or os.environ.get('NO_COLOR'))

    def _console(self):
        if Console is None:
            return None
        return Console(file=sys.stdout, markup=False, highlight=False,
                       no_color=self.no_color, soft_wrap=False)

    def banner(self) -> None:
        console = self._console()
        if console is None:
            builtins.print('=============================\n        Penassist V2\n=============================')
            return
        console.print(Panel(Text('Penassist V2', justify='center', style='bold bright_white'),
                            border_style='bright_blue', expand=False, padding=(0, 3)))
        console.print(Text('  Authorized security assessments only', style='dim'))

    def section(self, title: str, *, step: str | None = None) -> None:
        label = (f'{step}  ' if step else '') + title
        console = self._console()
        if console is None:
            builtins.print('\n' + label + '\n' + '─' * 48)
        else:
            console.print(Rule(Text(label, style='bold cyan'), style='dim blue'))

    def fields(self, mapping: dict[str, Any], title: str = '') -> None:
        console = self._console()
        if title:
            self.section(title)
        if console is None:
            for key, val in mapping.items():
                builtins.print(f'{key}: {val}')
            return
        t = Table(show_header=False, box=None, pad_edge=False, expand=False)
        t.add_column(style='dim', min_width=14)
        t.add_column(style='bright_white', overflow='fold')
        for key, val in mapping.items():
            t.add_row(str(key), str(val))
        console.print(t)

    def services(self, target: str, hosts: list[dict]) -> None:
        self.section(f'Reconnaissance · {target}')
        entries = [port for host in hosts for port in (host.get('open_ports') or [])]
        self.line(f'[+] {len(entries)} open port(s) discovered')
        console = self._console()
        if console is None:
            for p in entries:
                builtins.print(f" {p.get('port')}/{p.get('protocol','tcp')} {p.get('service') or '-'} {p.get('product') or ''} {p.get('version') or ''}")
            return
        table = Table(show_header=True, header_style='bold bright_blue', border_style='dim', expand=False)
        for col in ('Port', 'Service', 'Product', 'Version'):
            table.add_column(col, overflow='fold')
        for p in entries:
            table.add_row(f"{p.get('port')}/{p.get('protocol','tcp')}", str(p.get('service') or '-'),
                          str(p.get('product') or '-'), str(p.get('version') or '-'))
        if entries:
            console.print(table)

    def validation(self, result, explanations) -> None:
        self.section('Validation · Nuclei / NSE')
        findings = list(getattr(result, 'findings', []) or [])
        counts = {k: sum(f.status == k for f in findings) for k in ('MATCHED', 'OBSERVED', 'NO_FINDING', 'ERROR')}
        self.line(f"[+] {len(findings)} records | MATCHED {counts['MATCHED']} · OBSERVED {counts['OBSERVED']} · ERRORS {counts['ERROR']}")
        console = self._console()
        # Summarize actionable and contextual checks without reproducing whole NSE responses.
        visible = [f for f in findings if f.status in ('MATCHED', 'ERROR')]
        if self.verbose:
            visible = findings
        visible = visible[:25 if self.verbose else 8]
        if console is not None:
            table = Table(box=None, show_header=True, header_style='bold blue', expand=True)
            table.add_column('Check', ratio=3, overflow='fold')
            table.add_column('Status', ratio=1)
            table.add_column('Meaning', ratio=5, overflow='fold')
            for f in visible:
                explanation = explanations(f.check_id, f.status, f.name)
                color = 'yellow' if f.status == 'ERROR' else 'green' if f.status == 'MATCHED' else 'dim'
                table.add_row(str(f.name), Text(str(f.status), style=color), explanation.get('meaning', ''))
            if visible:
                console.print(table)
        else:
            for f in visible:
                builtins.print(' -', f.name, f.status)
        if len(findings) > len(visible):
            self.line(f'[i] {len(findings) - len(visible)} additional entries in the HTML/JSON report (or --verbose).')
        for error in getattr(result, 'errors', []) or []:
            self.line('[!] ' + str(error))

    def ai_assessment(self, result) -> None:
        self.section('AI Assessment')
        self.line(str(getattr(result, 'assessment_summary', '')).strip())
        findings = list(getattr(result, 'prioritized_findings', []) or [])
        if findings:
            self.line('Prioritized findings')
            for i, f in enumerate(findings if self.verbose else findings[:4], 1):
                self.line(f'  {i}. {f}')
        hypotheses = list(getattr(result, 'attack_hypotheses', []) or [])
        if hypotheses:
            self.line('Possible investigation paths')
            for i, h in enumerate(hypotheses if self.verbose else hypotheses[:3], 1):
                self.line(f'  {i}. {h.title} · port {h.port} · {h.risk} risk')
                if self.verbose:
                    self.line(f'      {h.description}\n      Goal: {h.validation_goal}')
        action = getattr(result, 'recommended_action', None)
        if action and getattr(action, 'action', 'none') != 'none':
            self.line(f"[i] Recommendation: {action.action} — {action.purpose}")
        if self.verbose:
            for limitation in getattr(result, 'limitations', []) or []:
                self.line('[caution] ' + str(limitation))

    @staticmethod
    def _style(message: str):
        prefix = message.strip().lower()
        if '[result] completed' in prefix or 'confirmed' in prefix and prefix.startswith('result: completed'):
            return 'bold green'
        if any(s in prefix for s in ('[!]','[error]', '[warning]', '[caution]', 'inconclusive', 'not confirmed', 'denied')):
            return 'bold yellow'
        if prefix.startswith(('[+]','[demo] completed','[recovery]')):
            return 'green'
        if prefix.startswith(('[ai', 'proposed:', '[selected]', '[expected]', '[scope]', '[risk]')):
            return 'bold cyan'
        if prefix.startswith(('[meaning]', '[what it does]', '[recon evidence]', '[verified previously]')):
            return 'white'
        if prefix.startswith(('[evidence]', '[coverage]', '[i]', '[status]', '[browser]', '[cleanup]')):
            return 'dim'
        if prefix.startswith(('[actual server output]', '[actual]', '[submitted input]')):
            return 'bold bright_white'
        return None

    def line(self, *args, sep=' ', end='\n', file=None, flush=False) -> None:
        # Keep regular Python print semantics. This is NOT a print-hook/monkeypatch.
        if file is not None and file is not sys.stdout:
            builtins.print(*args, sep=sep, end=end, file=file, flush=flush)
            return
        raw = sep.join(str(x) for x in args)
        # Terminal-safe rendering: never let scanner/LLM text emit escape controls.
        raw = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', raw)
        raw = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', '', raw)
        if not raw.strip():
            if self.verbose:
                builtins.print(end=end)
            return
        if not self.verbose:
            if raw.lstrip().startswith('Command: '):
                raw = '[i] Command prepared (full arguments available with --verbose and in session evidence).'
            # Hide repetitive fixed explanations, but never hide action consequences/results.
            if raw.lstrip().startswith(('Meaning:', 'Expected: Compatibility research',
                                        'Caution:')):
                return
            # Full paths still persist in on-disk files; in short view show filename.
            if raw.startswith(('[evidence] ', '[+] Decision trace:', '[+] Session directory:')):
                raw = re.sub(r'(/(?:[^\s]+/)+)([^/\s]+)', r'…/\2', raw)
        console = self._console()
        if console is None:
            builtins.print(raw, end=end, flush=flush)
            return
        # A result panel puts real exploit output before the next prompt.
        if raw.lstrip().startswith('[ACTUAL SERVER OUTPUT]'):
            label, _, actual = raw.partition('\n')
            console.print(Text(label, style='bold cyan'))
            if actual.strip():
                console.print(Panel(Text(actual.strip(), style='bold bright_green'),
                                    title='Actual target output', border_style='green', expand=False))
            return
        if raw.startswith('[RESULT] '):
            status = 'green' if 'COMPLETED' in raw and 'INCONCLUSIVE' not in raw else 'yellow'
            console.print(Panel(Text(raw, style='bold '+status), border_style=status,
                                expand=False, padding=(0, 1)))
            return
        if raw.startswith('[AI replanning step'):
            self.section(raw.strip('[]'))
            return
        if raw.strip().startswith('[EXPLOITATION]'):
            self.section(raw.strip())
            return
        if re.match(r'^\s*\[(\d+)/(\d+)\]', raw):
            self.section(raw.strip())
            return
        if raw.strip().startswith(('===', '---')) and len(raw.strip()) > 15:
            return
        t = Text(raw, style=self._style(raw) or '')
        console.print(t, end=end)


terminal = TerminalUI()
