"""Standalone, offline HTML presentation for PenAssist reports.

The full technical report is retained unchanged inside an expandable section;
this layer only organizes the already-serialized session evidence.
"""
from __future__ import annotations
import html


def esc(value) -> str:
    return html.escape(str('' if value is None else value), quote=True)


def _tone(status: str) -> str:
    s = str(status).upper()
    if 'INCONCLUSIVE' in s or 'NOT_CONFIRMED' in s or 'TIMEOUT' in s or 'ERROR' in s or 'PENDING' in s:
        return 'amber'
    if 'DENIED' in s or 'BLOCKED' in s:
        return 'red'
    if s in ('COMPLETED', 'CONFIRMED') or 'CONFIRMED_BY_TOOL' in s or 'DEMONSTRATED' in s or 'EXTRACTED' in s:
        return 'green'
    return 'neutral'


def _tag(label: str) -> str:
    return f'<span class="tag { _tone(label) }">{esc(label)}</span>'


def _verified_demo(record: dict) -> bool:
    if record.get('status') != 'COMPLETED':
        return False
    if record.get('finding') == 'BROWSER_XSS_EXECUTION_CONFIRMED':
        return record.get('browser_confirmation') == 'BROWSER_AUTOMATED_VERIFIED'
    return record.get('finding') in {
        'DVWA_DATABASE_ROWS_EXTRACTED', 'DVWA_DUMMY_HASHES_EXTRACTED',
        'COMMAND_EXECUTION_DEMONSTRATED', 'PHP_UPLOAD_EXECUTION_DEMONSTRATED',
        'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED',
    }



def _security_level_matrix(records: list[dict]) -> str:
    """Render a factual per-profile comparison without upgrading weak evidence."""
    profile_records = [r for r in records if str(r.get('security_profile','')).upper()
                       in ('LOW','MEDIUM','HIGH')]
    if not profile_records:
        return ''
    kinds = (
        ('DVWA_LEVEL_SQLI_DISCLOSURE', 'SQL injection / account disclosure'),
        ('DVWA_LEVEL_COMMAND_PROOF', 'Command execution / output'),
        ('DVWA_LEVEL_REFLECTED_XSS_PROOF', 'Reflected XSS / browser proof'),
        ('DVWA_LEVEL_UPLOAD_PHP_PROOF', 'PHP upload / server execution'),
    )
    mapping = {(str(r.get('kind')),str(r.get('security_profile')).upper()):r
               for r in profile_records}
    rows=[]
    for kind,label in kinds:
        cells=[]
        for level in ('LOW','MEDIUM','HIGH'):
            record=mapping.get((kind,level))
            if not record:
                cells.append('<td>'+_tag('NOT_TESTED')+'</td>')
                continue
            status=str(record.get('status','UNKNOWN'))
            finding=str(record.get('finding',''))
            if finding=='BROWSER_XSS_EXECUTION_CONFIRMED' and record.get('browser_confirmation')=='BROWSER_AUTOMATED_VERIFIED':
                cells.append('<td>'+_tag('CONFIRMED')+'<small>Firefox marker alert verified</small></td>')
            elif 'XSS_PAYLOAD_PRESENT' in finding and status=='COMPLETED':
                detail = ('Browser user-confirmed' if record.get('browser_confirmation')=='USER_ATTESTED_EXECUTION'
                          else 'HTML proof; browser unconfirmed')
                cells.append('<td>'+_tag('OBSERVED')+'<small>'+esc(detail)+'</small></td>')
            else:
                detail=('Profile verified' if record.get('verified_security_profile') else
                        'Profile not verified') if status not in ('NOT_SUPPORTED','DENIED') else finding
                cells.append('<td>'+_tag(status)+'<small>'+esc(detail)+'</small></td>')
        rows.append('<tr><th>'+esc(label)+'</th>'+''.join(cells)+'</tr>')
    return ('<section id="profiles"><h2>Low / Medium / High comparison</h2>'
        '<p class="muted">Each profile is requested and verified independently. '
        'COMPLETED denotes observed proof for that test; it does not imply every vulnerability is exploitable. '
        'NOT_SUPPORTED means there is no validated adapter, not that a defense blocked an attack.</p>'
        '<div class="table-wrap"><table class="level-matrix"><thead><tr><th>Test family</th>'
        '<th>LOW</th><th>MEDIUM</th><th>HIGH</th></tr></thead><tbody>'+''.join(rows)+
        '</tbody></table></div></section>')

def dashboard(data: dict) -> str:
    summary = data.get('summary') or {}
    scans = data.get('scans') or []
    demo = [r for scan in scans for r in (scan.get('demo_exploitation_results') or [])]
    web = [r for scan in scans for r in (scan.get('web_attack_results') or [])]
    sql = [r for r in web if r.get('status') == 'COMPLETED' and r.get('finding') == 'SQLI_CONFIRMED_BY_TOOL']
    verified = [r for r in demo if _verified_demo(r)]
    unresolved = [r for r in demo if r.get('status') in ('INCONCLUSIVE','ERROR','FAILED','BLOCKED','DENIED')]
    active_levels = sorted({str(r.get('security_profile')) for r in demo if r.get('security_profile')})
    level_context = (('<div class="alert">Observed application security profile(s): <strong>' +
        esc(', '.join(active_levels)) + '</strong>. Each supported level-aware proof verifies the selected level before testing.</div>')
        if active_levels else '')
    profile_matrix = _security_level_matrix(demo)
    total_pages = sum(len((s.get('attack_surface') or {}).get('pages') or []) for s in scans)
    total_forms = sum(len((s.get('attack_surface') or {}).get('forms') or []) for s in scans)
    cards = [
        ('SQLi inputs verified', len(sql)), ('Execution proofs', sum(x.get('finding') in ('COMMAND_EXECUTION_DEMONSTRATED','PHP_UPLOAD_EXECUTION_DEMONSTRATED','METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED') for x in verified)),
        ('Pages / forms mapped', f'{total_pages} / {total_forms}'),
        ('Inconclusive demos', len(unresolved)),
    ]
    metrics = ''.join('<div class="metric"><strong>'+esc(v)+'</strong><span>'+esc(k)+'</span></div>' for k,v in cards)
    warnings = []
    for s in scans:
        validation = s.get('validation') or {}
        if validation.get('error_count'):
            warnings.append(f'{validation.get("error_count")} validation check(s) incomplete on {s.get("target")}; partial evidence is not proof of a negative result.')
    warning_html = ''.join('<div class="alert amber">'+esc(message)+'</div>' for message in warnings)
    findings = []
    for r in sql:
        findings.append(('<strong>SQL injection — tool confirmed</strong>',
                         f'An input accepted SQL syntax in a way the detector identified as injectable. Endpoint: {r.get("url", "unknown")}.',
                         'CONFIRMED'))
    for r in verified:
        finding = str(r.get('finding'))
        title = {
            'DVWA_DATABASE_ROWS_EXTRACTED':'SQL injection — database records disclosed',
            'DVWA_DUMMY_HASHES_EXTRACTED':'SQL injection — sample hashes extracted',
            'COMMAND_EXECUTION_DEMONSTRATED':'Command injection — server execution',
            'PHP_UPLOAD_EXECUTION_DEMONSTRATED':'PHP upload — server execution',
            'BROWSER_XSS_EXECUTION_CONFIRMED':'Reflected XSS — browser execution verified',
            'METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED':'Metasploit — command execution proof'
        }.get(finding, finding.replace('_',' ').title())
        output = (r.get('command_output') or '').strip()
        evidence = f'Output observed: {output[:210]}' if output else str(r.get('evidence_note') or '')[:210]
        findings.append((f'<strong>{esc(title)}</strong>', esc(evidence), 'CONFIRMED'))
    # HTTP-reflected script with pending browser verification is an observation,
    # not a confirmed exploit. Do not omit it from the overview entirely.
    for r in demo:
        if r.get('status')=='COMPLETED' and r.get('finding')=='XSS_PAYLOAD_PRESENT_BROWSER_CHECK_REQUIRED':
            findings.append(('<strong>Executable HTML observed — browser proof pending</strong>',
                             'A candidate event/script was returned, but automatic browser execution was not verified.', 'OBSERVED'))
    # HTML-reflection is a result but not an XSS execution proof.
    for r in web:
        if r.get('status')=='COMPLETED' and r.get('finding')=='HTML_REFLECTION_CONFIRMED':
            findings.append(('<strong>HTML reflection — verified</strong>',
                             'An HTML marker was returned without escaping; browser JavaScript execution was not proven.',
                             'OBSERVED'))
    cards_html = ''.join('<article class="finding"><div class="finding-head">'+title+_tag(status)+'</div><p>'+desc+'</p></article>'
                         for title,desc,status in findings[:18]) or '<p class="muted">No confirmed application-level finding in this session. See technical observations.</p>'
    unresolved_html = ''.join('<article class="finding"><div class="finding-head"><strong>'+esc(r.get('display_command') or r.get('kind') or 'Action')+'</strong>'+_tag(r.get('status'))+'</div><p>'+esc(r.get('evidence_note') or 'Expected proof was not verified.')+'</p></article>' for r in unresolved[:15]) or '<p class="muted">No inconclusive exploitation demonstrations recorded.</p>'
    events = [e for s in scans for e in (s.get('replanning') or {}).get('trace', []) if e.get('action')]
    timeline_rows = ''.join('<tr><td>'+esc(i)+'</td><td>'+esc((e.get('action') or {}).get('kind') or e.get('proposed_id'))+'</td><td>'+_tag((e.get('outcome') or {}).get('status') or e.get('event'))+'</td><td>'+esc((e.get('outcome') or {}).get('finding') or '-')+'</td><td>'+esc(e.get('rationale') or '')+'</td></tr>' for i,e in enumerate(events[:45],1))
    timeline = ('<div class="table-wrap"><table><thead><tr><th>Step</th><th>Action</th><th>Outcome</th><th>Finding</th><th>Why AI selected it</th></tr></thead><tbody>'+timeline_rows+'</tbody></table></div>') if events else '<p class="muted">No AI replanning decisions recorded for this assessment.</p>'
    msf = [s.get('metasploit_exploit_review') or {} for s in scans]
    msf_count = sum(len(r.get('candidates') or []) for r in msf)
    opportunities = [x for scan in scans for x in (scan.get('exploitation_catalog') or [])]
    readiness = {
        'APPROVAL_REQUIRED': sum(x.get('capability') == 'APPROVAL_REQUIRED' for x in opportunities),
        'ALREADY_VERIFIED': sum(x.get('capability') == 'ALREADY_VERIFIED' for x in opportunities),
        'REVIEW_ONLY': sum(x.get('capability') == 'REVIEW_ONLY' for x in opportunities),
    }
    opportunity_rows = ''.join('<tr><td>'+esc(x.get('title'))+'</td><td>'+esc(x.get('target'))+
        '</td><td>'+_tag(x.get('capability'))+'</td><td>'+esc(x.get('check_status') or '-')+'</td><td>'+esc(x.get('execution_status') or '-')+'</td><td>'+esc(x.get('evidence'))+'</td></tr>'
        for x in opportunities[:18])
    opportunity_section = ('<div class="table-wrap"><table><thead><tr><th>Candidate</th><th>Target</th><th>Eligibility</th><th>Module check</th><th>Exploit attempt</th><th>Evidence</th></tr></thead><tbody>'+
         opportunity_rows+'</tbody></table></div>') if opportunity_rows else '<p class="muted">No supported exploitation action established by these observations; this does not mean the target is secure.</p>'
    return f'''<section id="overview"><p class="eyebrow">PENETRATION TEST · SESSION REPORT</p>
<h1>Assessment overview</h1><p class="muted">Target: {esc(data.get('session',{}).get('requested_target'))} · Session: {esc(data.get('session',{}).get('session_id'))}</p>
<div class="metrics">{metrics}</div>{level_context}{warning_html}</section>
<section id="verified"><h2>Verified findings</h2><p class="muted">These cards reflect completed verification evidence, not scanner matches alone.</p>{cards_html}</section>
{profile_matrix}
<section id="unresolved"><h2>Unresolved or unsuccessful demonstrations</h2>{unresolved_html}</section>
<section id="timeline"><h2>AI decision timeline</h2>{timeline}</section>
<section id="opportunities"><h2>Evidence-based exploitation readiness</h2><p>Already verified: {readiness['ALREADY_VERIFIED']} · Bounded verification candidates: {readiness['APPROVAL_REQUIRED']} · Research leads: {readiness['REVIEW_ONLY']}. An available test is not proof of exploitability.</p>{opportunity_section}</section>
<section id="metasploit"><h2>Metasploit module review</h2><p>{msf_count} module candidate(s) listed from reconnaissance and local module metadata. Matches are <strong>not proof of exploitability</strong>; module review alone is not execution. Individually approved checks or attempts are recorded separately in the table and technical report.</p></section>
<section id="scope"><h2>Scope and evidence limitations</h2><p class="muted">Only authorized targets and completed tests are covered. Scanner matches, user-attested browser actions, missing proof and incomplete scans remain explicitly distinguished. The complete unabridged technical record follows.</p></section>'''


CSS = r'''
.level-matrix small{display:block;color:#657995;font-size:10px;line-height:1.5;margin-top:5px}.level-matrix td{min-width:112px;vertical-align:top}.level-matrix th{text-align:left}
:root{--ink:#19283a;--muted:#657995;--blue:#2366a2;--line:#dce4ed;--paper:#f3f6fa;--nav:#182a43}
*{box-sizing:border-box} html{scroll-behavior:smooth} body{margin:0;color:var(--ink);background:var(--paper);font:14px/1.62 system-ui,-apple-system,"Segoe UI",Arial,sans-serif}
a{color:#205f9f;text-decoration:none} a:hover{text-decoration:underline}
.layout{display:flex;min-height:100vh} .side{width:232px;flex-shrink:0;background:var(--nav);color:#dfeafa;padding:25px 18px;position:sticky;top:0;height:100vh;overflow-y:auto}
.brand{font-size:22px;font-weight:800;color:white;letter-spacing:-.5px}.brand-note{font-size:10px;letter-spacing:1px;color:#a8bfd7;text-transform:uppercase;margin:0 0 28px}
.side a{display:block;color:#c4d5e9;margin:3px 0;padding:10px 12px;border-radius:8px;font-weight:550;font-size:12px}.side a:hover,.side a:focus{background:#2c507a;color:white;text-decoration:none}
.content{min-width:0;max-width:1150px;width:100%;margin:0 auto;padding:30px 34px 55px}
.eyebrow{font-size:11px;font-weight:800;letter-spacing:1px;color:var(--blue);margin:0 0 4px}
h1{font-size:29px;line-height:1.23;margin:0 0 8px;letter-spacing:-.55px} h2{font-size:19px;margin:0 0 12px}h3{font-size:16px;margin:22px 0 8px} h4{font-size:14px;margin:17px 0 7px}
.muted{color:var(--muted)}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:20px 0}.metric{background:white;border:1px solid var(--line);border-radius:10px;padding:17px}.metric strong{display:block;font-size:26px;line-height:1.2}.metric span{display:block;color:var(--muted);font-size:12px;margin-top:6px}
#overview,#verified,#profiles,#unresolved,#timeline,#metasploit,#scope{margin-bottom:26px;scroll-margin-top:18px}
.finding{border:1px solid var(--line);background:white;padding:16px 18px;margin:10px 0;border-radius:10px;box-shadow:0 1px 2px #1d2e3f0a}.finding-head{display:flex;justify-content:space-between;gap:12px;align-items:center}.finding p{color:#586e88;margin:7px 0 0;overflow-wrap:anywhere}
.tag{display:inline-block;padding:4px 8px;border-radius:5px;text-transform:uppercase;font-size:10px;font-weight:800;letter-spacing:.3px;white-space:nowrap}.tag.green{background:#dff6eb;color:#087851}.tag.amber{background:#fff1d7;color:#985a00}.tag.red{background:#fde4e8;color:#a22a43}.tag.neutral{background:#e9f0f9;color:#365d8c}
.alert{padding:12px 15px;border-radius:7px;border:1px solid #f2d59a;background:#fff8e9;color:#815600;margin:11px 0}
#timeline .table-wrap{background:white;border-radius:10px;border:1px solid var(--line)}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{padding:11px 12px;vertical-align:top;text-align:left;border-bottom:1px solid var(--line);overflow-wrap:anywhere} th{background:#f0f4f9;color:#48617b;font-weight:750;white-space:nowrap} .table-wrap{overflow-x:auto;max-width:100%}
.technical{background:white;border:1px solid var(--line);border-radius:12px;margin-top:22px;padding:0 20px 20px;scroll-margin-top:18px}
.technical>summary{padding:20px 2px;cursor:pointer;font-weight:750;font-size:17px;color:#205f9f}.technical[open]>summary{border-bottom:1px solid var(--line)}
.technical .card{margin:18px 0;padding:17px;background:#fff;border:1px solid var(--line);border-radius:9px;box-shadow:none;min-width:0}
.technical .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:9px}.technical .box{background:#f3f6fa;padding:10px;border-radius:6px}.technical .box span{font-weight:800;font-size:21px;display:block}
.technical .notice{background:#f3f7fa;border-left:4px solid #64829e;padding:13px;margin:14px 0}.technical .warning{color:#915e00}.technical .error{color:#a52d36}
code{background:#edf2f8;border-radius:5px;padding:2px 5px;overflow-wrap:anywhere}pre{background:#182438;color:#d9e5f5;padding:13px;border-radius:7px;white-space:pre-wrap;word-break:break-word;max-height:420px;overflow:auto}
body.technical-expanded .technical{outline:1px solid #bad2ec}
@media(max-width:850px){.layout{display:block}.side{width:100%;height:auto;position:static;padding:15px}.side a{display:inline-block;padding:8px}.content{padding:18px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media print{.side{display:none}.content{padding:0}.technical{break-before:page}.technical:not([open])>*:not(summary){display:block!important} .finding,.metric{break-inside:avoid} a{color:inherit}}
'''


def render_report_shell(data: dict, discovery_html: str, scans_html: str) -> str:
    session = data.get('session') or {}
    title = 'PenAssist Security Assessment Report'
    nav = [('overview','Overview'),('verified','Verified findings'),('profiles','Security profiles'),('unresolved','Unresolved tests'),('timeline','Decision timeline'),('opportunities','Exploitation readiness'),('metasploit','Metasploit review'),('scope','Scope & limitations'),('technical','Full technical evidence')]
    sidebar = ''.join(f'<a href="#{esc(href)}">{esc(label)}</a>' for href,label in nav)
    heading = f'{esc(title)} · {esc(session.get("session_id"))}'
    # No external CDNs, scripts or fonts required; file:// works offline.
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{heading}</title><style>{CSS}</style></head><body><div class="layout">'
            f'<aside class="side"><div class="brand">PenAssist</div><p class="brand-note">SECURITY ASSESSMENT</p><nav>{sidebar}</nav></aside>'
            f'<main class="content">{dashboard(data)}'
            f'<details id="technical" class="technical"><summary>Show complete technical report and raw evidence</summary>'
            f'<div class="notice">All original findings, Nmap results, command and risk details, AI assessment, evidence paths, exploitation records and limitations are preserved. Browser-visible script execution must be confirmed separately.</div>'
            f'{discovery_html}{scans_html}</details>'
            f'<p class="muted" style="margin-top:24px;font-size:12px">Generated locally by PenAssist · Evidence-based findings require analyst interpretation.</p>'
            '</main></div><script>document.querySelectorAll(\'a[href="#technical"]\').forEach(a=>a.addEventListener("click",()=>{document.getElementById("technical").open=true;}));</script></body></html>')

