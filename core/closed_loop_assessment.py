"""Evidence-gated, AI-advised post-action assessment loop for authorized targets.

Never executes tests or constructs new commands. A structured LLM may only select
an ID from the current local action registry or STOP. The operator retains the
menu and each action's existing scope, risk, and approval gates. Persist only
status/finding metadata: no HTTP bodies, payloads, hashes, cookies, or passwords.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
import json
import os
import re
import tempfile

from pydantic import BaseModel, Field


class ClosedLoopChoice(BaseModel):
    action_id: str = Field(description="Exact available action key, or STOP")
    rationale: str = Field(description="Brief evidence-grounded explanation without commands or payloads")


# Only established internal finding tokens can be passed into AI or written to
# the action summary. Unknown strings may contain raw application output.
CONFIRMED_FINDINGS = frozenset({
    'SQLI_CONFIRMED_BY_TOOL',
    'DVWA_DATABASE_ROWS_EXTRACTED', 'DVWA_DUMMY_HASHES_EXTRACTED',
    'COMMAND_EXECUTION_DEMONSTRATED',
    'PHP_UPLOAD_EXECUTION_DEMONSTRATED',
    'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED',
    'BROWSER_XSS_EXECUTION_CONFIRMED',
})
OBSERVED_FINDINGS = frozenset({
    'HTML_REFLECTION_CONFIRMED', 'HTTP_IDENTITY_OBSERVED',
    'XSS_PAYLOAD_PRESENT_BROWSER_CHECK_REQUIRED',
    'NO_CORRELATED_EXPLOIT_MODULE',
    'UPLOAD_PROOF_NOT_FOUND_AFTER_POST', 'UPLOAD_REJECTED_BY_APPLICATION',
    'UPLOAD_STORAGE_FAILED', 'UPLOADED_PROOF_ACCESS_DENIED',
})
KNOWN_RESULTS = CONFIRMED_FINDINGS | OBSERVED_FINDINGS | frozenset({
    'NOT_VERIFIED', 'NOT_TESTED', 'NO_VALIDATED_HIGH_UPLOAD_ADAPTER',
    'NO_SUPPORTED_MATCH', 'NOT_CONFIRMED',
})
ALLOWED_STATES = frozenset({
    'CONFIRMED', 'OBSERVED', 'INCONCLUSIVE', 'NOT_TESTED', 'NOT_SUPPORTED',
    'ERROR', 'REVIEW_ONLY',
})


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _plain_reason(value: Any) -> str:
    """Render untrusted LLM prose as a single safe, bounded terminal line."""
    value = re.sub(r'[\x00-\x1f\x7f-\x9f\x1b]', ' ', str(value))
    return ' '.join(value.split())[:240]


def _recognized_finding(record: dict[str, Any]) -> str:
    candidate = str(record.get('finding') or '')
    return candidate if candidate in KNOWN_RESULTS else 'UNCLASSIFIED_OBSERVATION'


def _state(record: dict[str, Any]) -> str:
    status = str(record.get('status') or record.get('execution_status') or '').upper()
    finding = _recognized_finding(record)
    if status in {'DENIED', 'NOT_TESTED', 'SKIPPED', 'REJECTED_BY_OPERATOR'}:
        return 'NOT_TESTED'
    if status in {'NOT_SUPPORTED', 'UNSUPPORTED'}:
        return 'NOT_SUPPORTED'
    if status in {'ERROR', 'FAILED', 'EXCEPTION'}:
        return 'ERROR'
    if status in {'REVIEW_ONLY', 'REVIEW_REQUIRED', 'NO_SELECTION'}:
        return 'REVIEW_ONLY'
    # A verified finding must also have a successful execution state.
    if status == 'COMPLETED' and finding in CONFIRMED_FINDINGS:
        if finding == 'BROWSER_XSS_EXECUTION_CONFIRMED' and record.get('browser_confirmation') != 'BROWSER_AUTOMATED_VERIFIED':
            return 'OBSERVED'
        return 'CONFIRMED'
    if finding in OBSERVED_FINDINGS or status in {'OBSERVED', 'MATCHED'}:
        return 'OBSERVED'
    if status == 'COMPLETED' and str(record.get('module') or '').startswith('auxiliary/'):
        return 'OBSERVED'
    if status in {'COMPLETED', 'INCONCLUSIVE', 'NOT_VERIFIED', 'UNAVAILABLE'}:
        return 'INCONCLUSIVE'
    # Auxiliary Metasploit uses 'completed'; it is only a service observation.
    if status == 'COMPLETED_AUXILIARY' or status == 'COMPLETED_SERVICE':
        return 'OBSERVED'
    return 'INCONCLUSIVE'


def _public_item(record: dict[str, Any], action_key: str) -> dict[str, str]:
    raw = str(record.get('security_profile') or record.get('observed_security_profile') or '').upper()
    profile = raw if raw in {'LOW', 'MEDIUM', 'HIGH', 'IMPOSSIBLE'} else 'UNSPECIFIED'
    finding = _recognized_finding(record)
    # Never serialize arbitrary keys/labels from a tool. The menu owns the key.
    return {'action_id': action_key, 'profile': profile,
            'state': _state(record), 'finding': finding}


def _compact_results(value: Any, action_key: str) -> list[dict[str, str]]:
    records = value if isinstance(value, list) else [value]
    safe: list[dict[str, str]] = []
    for item in records[:40]:
        if isinstance(item, dict):
            safe.append(_public_item(item, action_key))
        else:
            safe.append({'action_id': action_key, 'profile': 'UNSPECIFIED',
                         'state': 'REVIEW_ONLY', 'finding': 'UNCLASSIFIED_OBSERVATION'})
    return safe


SYSTEM_PROMPT = """You are the evidence-feedback advisor for an authorized, human-supervised security assessment.
Choose ONLY one listed action_id or STOP. The available actions were built and scoped
by deterministic local modules. Do not invent any new module, CVE, exploit, endpoint,
command, payload, access, privilege, or permission. A scanner match is not exploitation;
HTML reflection is not confirmed browser execution; an operator denial is not a failed
attack. Prefer actions that address unverified evidence without redundant work.
Your response is advice only and NEVER causes action execution. Keep rationale concise."""


class ClosedLoopAssessment:
    """Maintain the evidence ledger and re-evaluate *existing* menu options.

    The same class works for app-specific adapters, generic web verifiers and
    Metasploit review. AI unavailability never prevents operator-led testing.
    """

    def __init__(self, session_path: Path | str, *, ai_client: Any = None,
                 model: str = 'gpt-5.6',
                 choose_fn: Callable[[dict], Any] | None = None,
                 max_ai_calls: int = 20):
        self.session_path = Path(session_path)
        self.ai_client = ai_client
        self.model = model
        self.choose_fn = choose_fn
        self.max_ai_calls = max(0, min(max_ai_calls, 40))
        self._ai_calls = 0
        self.events: list[dict[str, Any]] = []
        self.initial_evidence: list[dict[str, str]] = []
        self.recon_signals: list[dict[str, str]] = []
        self.current_suggestion: dict[str, str] | None = None
        self.path = self.session_path / 'exploitation' / 'closed_loop_evidence.json'

    def seed_initial_replanning(self, results: Iterable[dict[str, Any]]) -> None:
        """Seed initial bounded checks without copying raw verification responses."""
        for item in list(results)[:32]:
            if not isinstance(item, dict):
                continue
            kind = str(item.get('kind') or '').upper()
            kind = kind if kind in {'SQLI', 'HTML_REFLECTION', 'HTTP_IDENTITY', 'SSH_ALGORITHMS',
                                    'SMB_SIGNING', 'PROXY_ACL', 'FTP_BANNER'} else 'OTHER_TEST'
            self.initial_evidence.append(_public_item(item, 'INITIAL-'+kind))
        # No paths, arbitrary strings or target identifiers are written.

    def seed_reconnaissance(self, parsed_output: dict[str, Any],
                            validation_result: Any,
                            metasploit_options: Any = None) -> None:
        """Provide evidence-labeled service/check signals, never raw logs or IPs."""
        allowed_services = {'http', 'https', 'ssl/http', 'ssh', 'ftp', 'smtp',
                            'netbios-ssn', 'microsoft-ds', 'smb', 'http-proxy',
                            'mysql', 'postgresql', 'rdp', 'telnet', 'dns'}
        signals = []
        for host in (parsed_output or {}).get('hosts', [])[:20]:
            if not isinstance(host, dict):
                continue
            for port in (host.get('open_ports') or [])[:30]:
                try:
                    number = int(port.get('port'))
                except (TypeError, ValueError, AttributeError):
                    continue
                service = str(port.get('service') or '').lower()
                if 1 <= number <= 65535 and port.get('state', 'open') == 'open' and service in allowed_services:
                    signals.append({'source':'NMAP', 'port':str(number),
                                    'service':service, 'status':'OPEN'})
        findings = (validation_result.get('findings', [])
                    if isinstance(validation_result, dict)
                    else getattr(validation_result, 'findings', []) or [])
        for finding in findings[:32]:
            get = finding.get if isinstance(finding,dict) else lambda k,d=None: getattr(finding,k,d)
            check = str(get('check_id',''))
            status = str(get('status','')).upper()
            source = str(get('source','')).upper()
            if (re.fullmatch(r'[A-Za-z0-9_-]{1,70}', check)
                    and status in {'MATCHED','OBSERVED','NO_FINDING','ERROR'}
                    and source in {'NUCLEI','NSE','PROXY'}):
                signals.append({'source':source,'check':check,'status':status})
        if metasploit_options is not None:
            signals.append({'source':'METASPLOIT_LOCAL_INDEX',
                            'candidate_count':str(min(len(metasploit_options.exploit_candidates),100)),
                            'status':'RESEARCH_ONLY'})
        self.recon_signals = signals[:48]

    @staticmethod
    def _action_metadata(actions: list[Any]) -> list[dict[str, str]]:
        result = []
        for action in actions[:60]:
            key = str(action.key)
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key):
                continue
            category = str(action.category)
            known_category = ('METASPLOIT' if 'metasploit' in category.lower() else
                              'WEB_VERIFICATION' if 'web verification' in category.lower() else
                              'SUPPORTED_PROOF' if 'proof' in category.lower() else 'OTHER')
            result.append({'id': key, 'category': known_category,
                           'repeatable': 'yes' if action.repeatable else 'no'})
        return result

    @staticmethod
    def _deterministic_choice(actions: list[dict[str, str]], evidence: list[dict[str, str]]) -> str:
        """Evidence-based safe fallback, never an AI claim or an execution grant."""
        if not actions:
            return 'STOP'
        previous_keys = {e['action_id'] for e in evidence if e['state'] in ('CONFIRMED','OBSERVED')}
        unseen = [a for a in actions if a['id'] not in previous_keys]
        if not unseen:
            unseen = actions
        ranking = {'WEB_VERIFICATION': 0, 'METASPLOIT': 1, 'SUPPORTED_PROOF': 2, 'OTHER': 3}
        return sorted(unseen, key=lambda a: (ranking.get(a['category'], 5), a['id']))[0]['id']

    def _choose(self, actions: list[dict[str, str]], evidence: list[dict[str, str]]) -> dict[str, str]:
        ids = {x['id'] for x in actions}
        if not ids:
            return {'action_id': 'STOP', 'mode': 'NO_AVAILABLE_ACTIONS',
                    'rationale': 'No further locally supported actions are available.'}
        prompt = {
            'objective': 'Recommend one existing candidate or STOP. Operator chooses independently.',
            'available_actions': actions,
            'initial_recon_validation_signals': self.recon_signals[-48:],
            'initial_bounded_checks': self.initial_evidence[-16:],
            'recent_execution_evidence': evidence[-24:],
            'constraints': 'No new exploits/commands/targets. Denied != failure; observed != confirmed.',
        }
        if self._ai_calls < self.max_ai_calls and (self.choose_fn is not None or self.ai_client is not None):
            self._ai_calls += 1
            try:
                if self.choose_fn:
                    raw = self.choose_fn(prompt)
                    choice = raw if isinstance(raw, ClosedLoopChoice) else ClosedLoopChoice.model_validate(raw)
                else:
                    client = (self.ai_client.with_options(timeout=20.0, max_retries=0)
                              if hasattr(self.ai_client, 'with_options') else self.ai_client)
                    response = client.responses.parse(
                        model=self.model,
                        input=[{'role': 'system', 'content': SYSTEM_PROMPT},
                               {'role': 'user', 'content': json.dumps(prompt)}],
                        text_format=ClosedLoopChoice,
                    )
                    if response.output_parsed is None:
                        raise ValueError('Structured AI response missing')
                    choice = response.output_parsed
                if choice.action_id == 'STOP' or choice.action_id in ids:
                    return {'action_id': choice.action_id, 'mode': 'AI_STRUCTURED',
                            'rationale': _plain_reason(choice.rationale)}
                # Never surface an unregistered candidate as executable.
            except Exception:
                pass  # Keep the underlying assessment menu alive on AI/network failures.
        fallback = self._deterministic_choice(actions, evidence)
        return {'action_id': fallback, 'mode': 'DETERMINISTIC_FALLBACK',
                'rationale': ('Existing supported action suggested from recorded evidence; '
                              'AI was unavailable or its choice was invalid.')}

    def observe(self, *, action_key: str, result: Any, remaining_actions: list[Any],
                execution_error: bool = False) -> dict[str, str]:
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', action_key):
            raise ValueError('Invalid assessment action key')
        safe_results = (_compact_results(result, action_key) if not execution_error else
                        [{'action_id': action_key, 'profile': 'UNSPECIFIED',
                          'state': 'ERROR', 'finding': 'UNCLASSIFIED_OBSERVATION'}])
        available = self._action_metadata(remaining_actions)
        recent = [r for event in self.events for r in event['results']]
        suggestion = self._choose(available, recent + safe_results)
        event = {'step': len(self.events)+1, 'timestamp': _utc(), 'action_id': action_key,
                 'results': safe_results, 'remaining_candidate_ids': [x['id'] for x in available],
                 'suggestion': suggestion}
        self.events.append(event)
        self.current_suggestion = suggestion
        self._save()
        return suggestion

    def snapshot(self) -> dict[str, Any]:
        return {'schema_version': 1,
                'interpretation': 'AI advisory only. All execution remains locally verified and human approved.',
                'initial_recon_validation_signals': list(self.recon_signals),
                'initial_bounded_checks': list(self.initial_evidence),
                'events': list(self.events),
                'latest_suggestion': dict(self.current_suggestion or {}),
                'evidence_file': str(self.path) if self.events else None}

    def _save(self) -> None:
        folder = self.path.parent
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o700)
        if self.path.is_symlink():
            raise ValueError('Refusing symlink evidence path')
        fd, temp = tempfile.mkstemp(prefix='.pa_loop_', suffix='.tmp', dir=folder)
        path = Path(temp)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as out:
                json.dump(self.snapshot(), out, indent=2, ensure_ascii=False)
            os.replace(path, self.path)
            self.path.chmod(0o600)
        finally:
            path.unlink(missing_ok=True)
