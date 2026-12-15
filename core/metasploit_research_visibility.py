"""Read-only, evidence-grounded Metasploit research leads for PenAssist V2.

IMPORTANT: This module NEVER changes the workflow's `candidates` list, and
never runs Metasploit. All current supervised checks and execution policies
remain governed by the existing module/candidate compatibility pipeline.

The intent is to restore exploratory VISIBILITY without turning an Apache
banner, a vulnerability *category*, or AI narrative into exploit permission.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Callable

# Names of other products maintained by the Apache Software Foundation (or
# commonly confused with Apache HTTP Server) must not match an Apache httpd
# fingerprint merely because they share the word "apache".
_UNRELATED_APACHE_PRODUCTS = (
    'airflow', 'ofbiz', 'nifi', 'solr', 'struts', 'spark', 'couchdb',
    'hadoop', 'tika', 'druid', 'activemq', 'tomcat', 'kafka', 'superset',
    'shiro', 'roller', 'karaf', 'camel', 'apacheds', 'subversion',
)
# Path-fragment evidence that the installed module concerns Apache HTTP
# Server rather than some unrelated "Apache" product. Intentionally
# conservative; these are read-only research hints, not compatibility proof.
_HTTPD_PATH_HINTS = (
    'apache_http_server', 'apache_httpd', 'apache_mod_',
    'apache_normalize_path', 'apache_chunked', 'apache_path',
    'apache_range', 'apache_2_4_', 'apache_2_2_', 'httpd_',
)
# Fixed, auditable mapping. The LLM is not consulted to create terms.
_APP_PROOF_TERMS = {
    'COMMAND_EXECUTION_DEMONSTRATED': (
        'cmd_inject', 'command_inject', 'command_exec', 'cmd_exec',
        'shell_exec', 'os_command',
    ),
    'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED': (
        'cmd_inject', 'command_inject', 'command_exec', 'cmd_exec',
        'shell_exec', 'os_command',
    ),
    'DVWA_DATABASE_ROWS_EXTRACTED': ('sql_injection', 'sql_inject', 'sqli'),
    'SQLI_CONFIRMED_BY_TOOL': ('sql_injection', 'sql_inject', 'sqli'),
    'PHP_UPLOAD_EXECUTION_DEMONSTRATED': (
        'php_upload', 'file_upload', 'upload_exec', 'upload_rce',
    ),
    'BROWSER_XSS_EXECUTION_CONFIRMED': ('_xss', 'cross_site_script'),
}


def _observed_endpoints(parsed_output: dict) -> list[dict[str, Any]]:
    """Only real IPs and open Nmap ports; no AI-supplied targets."""
    out = []
    for host in (parsed_output or {}).get('hosts', []):
        if not isinstance(host, dict):
            continue
        ip = None
        for addr in host.get('addresses', []):
            if isinstance(addr, dict) and addr.get('type') in ('ipv4', 'ipv6'):
                try:
                    ip = str(ipaddress.ip_address(str(addr.get('address'))))
                    break
                except ValueError:
                    continue
        if not ip:
            continue
        for row in host.get('open_ports', []):
            if not isinstance(row, dict) or str(row.get('state','open')).lower() != 'open':
                continue
            try:
                port = int(row.get('port'))
            except (ValueError, TypeError):
                continue
            if not 1 <= port <= 65535:
                continue
            out.append({'target': ip, 'port': port,
                        'product': str(row.get('product') or '')[:100],
                        'version': str(row.get('version') or '')[:60],
                        'service': str(row.get('service') or '')[:40].lower()})
    return out[:80]


def _verified_findings(application_evidence: Any) -> set[str]:
    """Accept only completed, established finding tokens; ignore prose."""
    if not isinstance(application_evidence, (list, tuple)):
        return set()
    supported = set(_APP_PROOF_TERMS)
    return {str(row.get('finding')) for row in application_evidence[:60]
            if isinstance(row, dict)
            and str(row.get('status')).upper() == 'COMPLETED'
            and str(row.get('finding')) in supported}


def _is_httpd_module(module: str) -> bool:
    text = str(module).lower()
    if not text.startswith('exploit/') or '/http/' not in text:
        return False
    if any(k in text for k in _UNRELATED_APACHE_PRODUCTS):
        return False
    return any(k in text for k in _HTTPD_PATH_HINTS)


def expand_metasploit_research(review: dict | None, planner: Any,
                               parsed_output: dict,
                               application_evidence: Any = None, *,
                               max_research: int = 12) -> dict:
    """Append clearly non-executable leads to existing review *without mutation*.

    `review['candidates']` is copied unchanged. Thus the current catalog,
    supervised exploit review/checks, and execution gates are NOT widened.
    This function indexes installed Ruby module file names; it does not run
    module commands, trust a model's proposed modules or infer CVEs.
    """
    result = dict(review or {})
    endpoints = _observed_endpoints(parsed_output)
    confirmed = _verified_findings(application_evidence)
    limit = max(1, min(int(max_research), 30))
    entries = planner.inventory()
    leads = []
    seen = set()
    for endpoint in endpoints:
        product = endpoint['product'].lower()
        httpd_observed = ('apache httpd' in product or 'apache http server' in product
                          or 'apache httpd' in product.replace('-', ' '))
        is_http = (endpoint['service'] in ('http', 'https', 'ssl/http', 'http-proxy')
                   or 'http' in endpoint['service'] or httpd_observed)
        if not is_http:
            continue
        for entry in entries:
            module = str(entry.module)
            # Entries come from the existing locally installed module
            # inventory. Never use AI-invented names or a second module root.
            if not module.startswith('exploit/'):
                continue
            reasons=[]
            category=None
            if httpd_observed and _is_httpd_module(module):
                reasons.append('Observed Apache HTTP Server on an open Nmap endpoint; installed module path suggests an httpd-related feature')
                category='APACHE_HTTP_SERVER_FAMILY'
            if '/http/' in module.lower():
                for finding in sorted(confirmed):
                    terms = _APP_PROOF_TERMS[finding]
                    if any(term in module.lower() for term in terms):
                        reasons.append('Completed application proof: ' + finding + '; module name suggests a related vulnerability category')
                        category = category or 'APPLICATION_PROOF_FAMILY'
                        break
            if not reasons:
                continue
            key=(module,endpoint['target'],endpoint['port'])
            if key in seen:
                continue
            seen.add(key)
            leads.append({'module': module,
                          'target': endpoint['target'], 'port': endpoint['port'],
                          'product':endpoint['product'], 'version':endpoint['version'],
                          'service':endpoint['service'], 'research_category':category,
                          'match_basis':reasons,
                          'status':'RESEARCH_ONLY',
                          'compatibility':'NOT_VERIFIED',
                          'execution_status':'NOT_EXECUTED',
                          'eligible_for_execution':False,
                          'note':'Module is installed locally. Exact software version, vulnerability applicability, options and prerequisites have NOT been validated.'})
    # Preserve strong app-specific evidence but prevent a large false-positive
    # product-path cohort from burying it. Deterministic and bounded.
    leads.sort(key=lambda x:(x['research_category'] != 'APPLICATION_PROOF_FAMILY',
                             x['module'], x['target'], x['port']))
    result['research_leads'] = leads[:limit]
    result['research_total_before_cap'] = len(leads)
    result['research_lead_count'] = len(result['research_leads'])
    result['research_execution_policy'] = 'READ_ONLY_NO_CHECK_NO_EXPLOIT_NO_PAYLOAD'
    result['research_notes'] = [
        'Research leads are not inserted into candidates and are never execution eligible.',
        'No CVE, module compatibility, vulnerability or exploitability is inferred from Apache naming alone.',
        'Only the existing supervised candidate workflow may evaluate execution eligibility.',
        'Application proof family matches indicate topic overlap, not a working Metasploit exploit.',
    ]
    return result


def show_metasploit_research(review: dict | None, *,
                             output_fn: Callable[[str], None] = print,
                             max_display: int = 8) -> None:
    research = list((review or {}).get('research_leads') or [])
    if not research:
        output_fn('[metasploit research] No matching installed read-only module research leads. Existing exploit/module checks are unchanged.')
        return
    output_fn('[metasploit research] ' + str(len(research))
              + ' installed module research lead(s); NONE newly authorized for execution.')
    for row in research[:max_display]:
        output_fn('  [RESEARCH ONLY] ' + row['module']
                  + ' | ' + str(row['target']) + ':' + str(row['port']))
        output_fn('    Basis: ' + '; '.join(row['match_basis'])[:270])
        output_fn('    Compatibility: NOT VERIFIED | Execution: NOT EXECUTED')
    if len(research) > max_display:
        output_fn('[metasploit research] ' + str(len(research)-max_display)
                  + ' additional research leads stored in session JSON.')


def review_metasploit_research(review: dict | None, *,
                                input_fn: Callable[[str], str] = input,
                                output_fn: Callable[[str], None] = print) -> dict:
    """Optional selection for OFFLINE research. Never calls Metasploit."""
    rows = list((review or {}).get('research_leads') or [])
    show_metasploit_research(review, output_fn=output_fn, max_display=len(rows))
    if not rows:
        return {'status':'REVIEW_ONLY', 'finding':'NO_RESEARCH_LEADS',
                'execution_status':'NOT_EXECUTED'}
    answer = input_fn('Inspect a research lead number (Enter=skip): ').strip()
    if not answer.isascii() or not answer.isdecimal() or not 1 <= int(answer) <= len(rows):
        return {'status':'REVIEW_ONLY', 'finding':'NOT_SELECTED',
                'execution_status':'NOT_EXECUTED'}
    chosen=rows[int(answer)-1]
    output_fn('[module research] '+chosen['module'])
    output_fn('[basis] '+'; '.join(chosen['match_basis']))
    output_fn('[next] Check the module metadata, exact affected version, platform, prerequisites and scope before considering a separate supported execution path.')
    output_fn('[status] NOT_EXECUTED. This action cannot run a module or change authorization.')
    return {'status':'REVIEW_ONLY','finding':'MODULE_RESEARCH_REVIEWED',
            'module':chosen['module'], 'execution_status':'NOT_EXECUTED'}
