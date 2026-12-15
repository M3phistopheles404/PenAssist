"""Restore evidence-linked Metasploit menu visibility without claiming exploits.

Observed Nmap services identify fixed, policy-allowed auxiliary checks. The
separate exploit-module index supplies research candidates and supervised
execution ONLY when its own compatibility and approval gates succeed.
LLM text can explain priorities but cannot add a target, module or permission.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class MetasploitOptions:
    auxiliary: tuple[Any, ...]
    exploit_candidates: tuple[dict, ...]
    indexed_count: int
    review_status: str
    ai_context: str

    @property
    def has_auxiliary(self) -> bool:
        return bool(self.auxiliary)

    @property
    def has_exploit_review(self) -> bool:
        return bool(self.exploit_candidates)


def _ai_context(ai_result: Any) -> str:
    if ai_result is None:
        return ''
    if isinstance(ai_result, dict):
        fields = (ai_result.get('assessment_summary'), ai_result.get('possible_attack_paths'))
    else:
        fields = (getattr(ai_result, 'assessment_summary', None),
                  getattr(ai_result, 'possible_attack_paths', None))
    content = ' '.join(str(value) for value in fields if value)
    # A short human-readable note only. Do not derive module identities from AI text.
    return ' '.join(content.split())[:280]


def create_metasploit_options(parsed_output: dict, ai_result: Any,
                              module_review: dict | None, auxiliary_engine: Any,
                              web_url: str | None = None, *,
                              allow_auxiliary: bool = True) -> MetasploitOptions:
    auxiliary = tuple(auxiliary_engine.candidates(parsed_output, web_url)) if allow_auxiliary else ()
    candidates = tuple(item for item in (module_review or {}).get('candidates', [])
                       if isinstance(item, dict) and item.get('module') and item.get('target'))
    return MetasploitOptions(
        auxiliary=auxiliary,
        exploit_candidates=candidates,
        indexed_count=int((module_review or {}).get('indexed_module_count') or 0),
        review_status=str((module_review or {}).get('status') or 'NOT_ANALYZED'),
        ai_context=_ai_context(ai_result),
    )


def present_metasploit_options(options: MetasploitOptions, *,
                               output_fn: Callable[[str],None] = print) -> None:
    """Show why module options are (or are not) currently available."""
    output_fn('\n[METASPLOIT] Evidence-linked options from observed reconnaissance')
    output_fn(f'[metasploit] {len(options.auxiliary)} approved service-check option(s) | '
              f'{len(options.exploit_candidates)} local exploit-module research candidate(s)')
    if options.ai_context:
        output_fn('[AI context — unverified advice] ' + options.ai_context)
    for plan in options.auxiliary[:12]:
        output_fn('  [SERVICE CHECK] ' + str(plan.label)
                  + ' | ' + str(plan.module)
                  + ' | ' + str(plan.target) + ':' + str(plan.port)
                  + ' | path=' + str(plan.path) + ' | risk=' + str(plan.risk))
        output_fn('    Evidence: Open '+str(plan.family).upper()+' service on scanned private host. '
                  'Low-impact auxiliary check, not proof of vulnerability.')
    for candidate in options.exploit_candidates[:8]:
        output_fn('  [MODULE RESEARCH] ' + str(candidate['module'])
                  + ' | ' + str(candidate['target']) + ':' + str(candidate.get('port'))
                  + ' | ' + str(candidate.get('status') or 'REVIEW_REQUIRED'))
        output_fn('    Evidence: '+ '; '.join(str(x) for x in candidate.get('match_basis',[]))[:350])
    if not options.exploit_candidates:
        output_fn('[metasploit] No compatible exploit-module lead was established from this scan. '
                  'This does not mean the application is secure or that the service is exploitable.')
        if options.indexed_count == 0:
            output_fn('[metasploit] No local exploit-module source files were indexed; '
                      'check installed Metasploit module metadata and module_roots if needed.')
    if not options.auxiliary:
        output_fn('[metasploit] No approved auxiliary check matches the observed open services/policy.')
    output_fn('[metasploit] AI suggestions cannot authorize a module or replace module compatibility checks.')


def review_metasploit_exploit_feasibility(options: MetasploitOptions, *,
                                         output_fn: Callable[[str],None] = print) -> dict[str, str]:
    """Operator-facing, read-only outcome when Nmap/AI yield no module candidate.

    Preserve Metasploit as a visible primary exploit path in the assessment,
    without pretending an Apache banner or an LLM hypothesis is an exploit.
    """
    present_metasploit_options(options, output_fn=output_fn)
    output_fn('[metasploit] No evidence-linked exploit module is available for supervised execution.')
    output_fn('[next] Verify the precise application/product version, a relevant CVE, '
              'and an installed compatible exploit module before using an execution path.')
    return {'status': 'REVIEW_ONLY', 'finding': 'NO_CORRELATED_EXPLOIT_MODULE',
            'interpretation': 'No exploit module was executed; this is a research result.'}
