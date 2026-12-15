"""Human-supervised Metasploit preflight and opt-in single-module execution.

The LLM never provides executable code or module options. No bulk targets,
post-exploitation modules, automatic payload selection, or shell expansion.
Exploit attempts require a separately audited exact-module policy entry and
positive compatibility evidence; a service-name overlap is never sufficient.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Callable

MODULE = re.compile(r'^exploit/[a-z0-9_/-]{3,150}$')
OPTION = re.compile(r'^[A-Z][A-Z0-9_]{0,30}$')
VALUE = re.compile(r'^[A-Za-z0-9_./:\-]{1,160}$')
CVE = re.compile(r'^CVE-\d{4}-\d{4,8}$')
CHECK_VULNERABLE = re.compile(r'(?im)(?:\bthe target is vulnerable\b|\btarget appears to be vulnerable\b|\bcheckcode::vulnerable\b)')
CHECK_SAFE = re.compile(r'(?im)(?:\btarget is not vulnerable\b|\bthe target is safe\b|\bcheckcode::safe\b)')
CHECK_UNSUPPORTED = re.compile(r'(?im)(?:does not support check|does not implement a check|check method is not implemented|no check method|not supported.*check)')
SENSITIVE_KEYS = {'PASSWORD','PASS','SMBPASS','USERNAME','SMBUSER','TOKEN','APIKEY','API_KEY','CMD','COMMAND'}
ALLOW_OPTIONS = {'TARGET','TARGETURI','SSL','VHOST','LHOST','LPORT'}


def check_classification(output: str) -> str:
    if CHECK_UNSUPPORTED.search(output):
        return 'CHECK_UNSUPPORTED'
    if CHECK_SAFE.search(output):
        return 'CHECK_NEGATIVE'
    if CHECK_VULNERABLE.search(output):
        return 'CHECK_POSITIVE'
    return 'CHECK_INCONCLUSIVE'


def _validated_candidate(candidate: dict) -> tuple[str, str, int]:
    module = str(candidate.get('title') or candidate.get('module') or '')
    if not MODULE.fullmatch(module):
        raise ValueError('Invalid or unsupported Metasploit module identifier')
    host = str(candidate.get('host') or candidate.get('target') or '').split(':', 1)[0]
    # Catalog entries use host:port; exploit review entries keep target and port separate.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError('Module candidate must use a validated IP host') from None
    if not ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise ValueError('Only explicitly authorized private lab IPs are supported')
    port = candidate.get('port')
    if port is None:
        endpoint = str(candidate.get('target') or '')
        if ':' not in endpoint:
            raise ValueError('Missing confirmed port for module candidate')
        port = endpoint.rsplit(':', 1)[-1]
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError('Invalid target port')
    return module, str(ip), port


def _safe_options(values: Any) -> dict[str, str]:
    if values is None:
        return {}
    if not isinstance(values, dict) or len(values) > 8:
        raise ValueError('Module options must be a small policy-defined map')
    selected = {}
    for k,v in values.items():
        name = str(k).upper()
        content = str(v)
        if (not OPTION.fullmatch(name) or name in SENSITIVE_KEYS or
                name not in ALLOW_OPTIONS or not VALUE.fullmatch(content)):
            raise ValueError('Unsafe or unsupported policy option: '+name)
        selected[name] = content
    return selected


class MetasploitSupervisedExecution:
    def __init__(self, policy: dict | None = None, *,
                 runner: Callable[..., Any] = subprocess.run,
                 msf_path: str = 'msfconsole'):
        self.policy = policy or {}
        self.runner = runner
        self.msf_path = msf_path

    def _run_resource(self, action: str, module: str, host: str, port: int,
                      session_path: Path, options: dict[str,str]) -> dict:
        if action not in {'check','exploit'}:
            raise ValueError('Unsupported Metasploit action')
        session = Path(session_path).resolve()
        evidence_dir = session / 'exploitation'
        evidence_dir.mkdir(parents=True, exist_ok=True)
        # Resource scripts are fixed commands, never LLM-generated or shell-executed.
        # Escape characters, whitespace, semicolons and arbitrary option names are rejected.
        lines = [f'use {module}', f'set RHOSTS {host}', f'set RPORT {port}']
        lines.extend(f'set {name} {value}' for name,value in options.items())
        lines.extend(['show options','show targets', action + (' -z' if action == 'exploit' else ''), 'exit -y'])
        fd, name = tempfile.mkstemp(prefix='.penassist_msf_', suffix='.rc', dir=evidence_dir)
        os.chmod(name, 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write('\n'.join(lines)+'\n')
            if shutil.which(self.msf_path) is None and self.runner is subprocess.run:
                return {'state':'METASPLOIT_NOT_INSTALLED','exit_code':None,'output':''}
            timeout = max(15,min(int(self.policy.get('metasploit_timeout_seconds',120)),300))
            try:
                p = self.runner([self.msf_path, '-q', '-r', name],
                                capture_output=True, text=True, timeout=timeout, check=False,
                                cwd=str(session))
                output = (str(p.stdout or '')+'\n'+str(p.stderr or ''))[:500_000]
                state = 'COMPLETED' if p.returncode == 0 else 'METASPLOIT_ERROR'
                return {'state':state,'exit_code':p.returncode,'output':output}
            except subprocess.TimeoutExpired:
                return {'state':'TIMEOUT','exit_code':None,'output':''}
            except OSError as exc:
                return {'state':'STARTUP_ERROR','exit_code':None,'output':type(exc).__name__}
        finally:
            Path(name).unlink(missing_ok=True)

    def interact(self, candidate: dict, session_path: Path, *,
                 input_fn: Callable[[str],str]=input,
                 output_fn: Callable[[str],None]=print) -> dict[str,Any]:
        module, host, port = _validated_candidate(candidate)
        folder = Path(session_path)/'exploitation'
        folder.mkdir(parents=True,exist_ok=True)
        evidence_cves = [str(x).upper() for x in candidate.get('evidence_cves',[])
                         if CVE.fullmatch(str(x).upper())]
        entry = (self.policy.get('approved_exploit_modules') or {}).get(module)
        if entry is not None and not isinstance(entry, dict):
            raise ValueError('Module approval policy entry must be a mapping')
        allow_entry = entry or {}
        output_fn(f'[metasploit] Module: {module} | Target: {host}:{port}')
        output_fn('[metasploit] Preflight check is not an exploit; it may still send active traffic.')
        record = {'module':module,'host':host,'port':port,'observed_cves':evidence_cves,
                  'started_at':datetime.now(timezone.utc).isoformat(),
                  'check_status':'NOT_RUN','execution_status':'NOT_EXECUTED'}
        if not self.policy.get('enable_module_checks',True):
            record['check_status']='CHECK_DISABLED_BY_POLICY'
        elif input_fn('Run the module vulnerability CHECK against this IP? Type CHECK to authorize: ').strip()=='CHECK':
            # Check configuration is non-sensitive and controlled by the operator's policy.
            options = _safe_options(allow_entry.get('options'))
            result = self._run_resource('check',module,host,port,Path(session_path),options)
            check_state = check_classification(result['output']) if result['state']=='COMPLETED' else result['state']
            record.update(check_status=check_state, check_exit_code=result['exit_code'])
            log_path=folder/f'msf_{datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")}_check.txt'
            log_path.write_text(result['output'],encoding='utf-8')
            log_path.chmod(0o600)
            record['check_log']=str(log_path)
            output_fn(f'[check] {check_state} — saved to {log_path.name}')
        else:
            record['check_status']='OPERATOR_DECLINED'
            output_fn('[check] Declined: no Metasploit command executed.')
        # General execution is available only through a separately vetted exact
        # module policy, matched CVE evidence, positive check and two approvals.
        mode_enabled = bool(self.policy.get('enable_exploit_execution',False))
        allowed_cves = [str(x).upper() for x in allow_entry.get('required_cves',[])]
        evidence_match = bool(set(allowed_cves)&set(evidence_cves))
        # A non-CVE module may instead be considered when the operator has
        # separately documented exact application/version compatibility; a
        # positive module check is still mandatory in every case.
        manual_basis = bool(allow_entry.get('manual_compatibility_verified',False)) and not allowed_cves
        compatibility_basis = evidence_match or manual_basis
        verified = record['check_status']=='CHECK_POSITIVE'
        allowed_endpoint = (str(allow_entry.get('approved_target',''))==host and
                            int(allow_entry.get('approved_port',0))==port)
        permitted = (mode_enabled and bool(entry) and compatibility_basis and
                     verified and allowed_endpoint and
                     bool(allow_entry.get('non_destructive_review_completed',False)))
        if not permitted:
            reasons=[]
            if not mode_enabled: reasons.append('global exploit execution disabled')
            if not entry: reasons.append('module not in audited exact-module allowlist')
            if not compatibility_basis: reasons.append('no confirmed matching CVE or independently documented compatibility')
            if not verified: reasons.append('module check not positive')
            if not allowed_endpoint: reasons.append('target and port not explicitly approved in policy')
            if not allow_entry.get('non_destructive_review_completed',False): reasons.append('manual impact review not documented')
            record['execution_blockers']=reasons
            output_fn('[exploit] NOT_EXECUTED: '+ '; '.join(reasons))
        else:
            phrase=f'EXECUTE {module} ON {host}:{port}'
            output_fn('[exploit] Risk: HIGH. This module may alter or crash the target; check results are not guarantees.')
            if input_fn(f'Type exactly "{phrase}" to authorize one attempt: ').strip()==phrase:
                options = _safe_options(allow_entry.get('options'))
                result = self._run_resource('exploit',module,host,port,Path(session_path),options)
                record['execution_status']='ATTEMPTED_UNVERIFIED' if result['state']=='COMPLETED' else result['state']
                record['execution_exit_code']=result['exit_code']
                log_path=folder/f'msf_{datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")}_exploit.txt'
                log_path.write_text(result['output'],encoding='utf-8')
                log_path.chmod(0o600)
                record['execution_log']=str(log_path)
                output_fn(f'[exploit] {record["execution_status"]} — inspect {log_path.name} for independent proof')
            else:
                record['execution_status']='OPERATOR_DECLINED'
                output_fn('[exploit] Operator declined. No exploit attempt launched.')
        record['policy_compatibility_basis'] = ('MATCHED_CVE' if evidence_match else ('MANUALLY_VERIFIED' if manual_basis else 'UNVERIFIED'))
        record['ended_at']=datetime.now(timezone.utc).isoformat()
        evidence_file=folder/f'msf_supervised_{datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")}.json'
        evidence_file.write_text(json.dumps(record,indent=2),encoding='utf-8')
        evidence_file.chmod(0o600)
        record['evidence_file']=str(evidence_file)
        return record
