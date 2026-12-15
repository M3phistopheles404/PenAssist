# PenAssist v2.1 — Application-Aware Controlled Web Testing

This is an **upgrade package for an existing working PenAssist v2.0 installation**, not a standalone repository: it retains the unchanged Nmap, Metasploit auxiliary, execution, command-verification, session management, and policy files from the installed project.

## New behavior

- One optional canonical web application URL, for example `http://10.0.2.15/DVWA/`, is used by **Nuclei** and the existing curl/WhatWeb follow-ups. **Nmap** still receives the host IP. Metasploit HTTP-title already supports `/DVWA/`.
- Bounded same-application HTML crawling discovers GET/POST forms and input **names** without submitting forms or browsing external hosts. Candidate tests are *heuristics*, not vulnerability findings.
- User selects one or more discovered **GET** test paths. Each action needs the typed confirmation `YES`. A denied action is recorded as denied, not a finding.
- `sqlmap` performs low-risk *detection only* with fixed switches `--level=1 --risk=1 --technique=BEU --threads=1 --timeout=8 --retries=0`. No DB dumping, file reads or shells. The output parser records `SQLI_CONFIRMED_BY_TOOL` only with evidence from the tool. A limit of 180 seconds is configurable.
- HTML reflection validator uses `<b>PenAssist...random...</b>`; raw HTML reflection is **not** reported as JavaScript XSS execution. It does not run scripts.
- Reports include application URLs, discovered form names, selected actions, risk approval, result categories, and evidence file references. Hidden form values are excluded from reports and AI prompts.
- Existing multi-path curl/WhatWeb and Metasploit menus remain available. HTTP follow-up evidence filenames are unique to prevent overwrites.

## Install on Kali

1. You must already have PenAssist v2.0 in `~/Projects/penassist` and be able to run `python app.py`.
2. Unzip `PenAssist_v2_1_Application_Aware_Update.zip` in your Downloads folder.
3. Enter the extracted folder and run:

```bash
python3 install_update.py ~/Projects/penassist
cd ~/Projects/penassist
source venv/bin/activate
python -m pip install requests beautifulsoup4 pyyaml
python -m compileall -q app.py core models
python -m unittest discover -s tests -v
python app.py
```

The installer backs up overwritten files under `~/Projects/penassist/.penassist_backups/pre_v2_1_YYYYMMDD_HHMMSS`.

## DVWA demonstration

Confirm your *isolated, explicitly authorized lab* is reachable and set to Low security with authentication disabled.

```bash
curl -sSL http://10.0.2.15/DVWA/vulnerabilities/sqli/ | grep -i '<title>'
curl -sSL http://10.0.2.15/DVWA/vulnerabilities/xss_r/ | grep -i '<title>'
```

Run PenAssist and enter:

```text
Enter private IP or CIDR network: 10.0.2.15
Optional web application URL for ALL web checks: http://10.0.2.15/DVWA/
```

1. PenAssist executes Nmap and normal validation, directing Nuclei to `/DVWA/`.
2. The crawler finds application paths and form input names. The AI receives only sanitized input metadata, if OpenAI is configured.
3. Choose to finish or run the existing AI-recommended curl/WhatWeb follow-ups.
4. A new **Application test paths** menu appears; select one or several, e.g. `1,2`, and approve each independently by typing `YES`.
5. The existing Metasploit auxiliary menu remains after web testing.
6. Review `sessions/<session-id>/reports/report.html` and `report.json`. Detailed web evidence is in `sessions/<session-id>/web_attacks/`.

## Safety, accuracy and limitations

- A web URL is allowed only if it matches the private host IP exactly and its requested path stays within that application prefix. Only manually approved actions execute.
- SQLmap may generate SQL/database errors and additional HTTP requests even at risk level 1. Do not run it against third-party sites without explicit authorization.
- The SQLmap `--output-dir` directory stores tool-generated session files. Protect it as sensitive and do not share blindly.
- No confirmed JavaScript XSS is claimed; this release validates **unescaped HTML reflection**, not browser-side execution.
- Crawling is HTML-only, no JavaScript SPA rendering, no login automation, and no POST submission. It may miss paths or forms that require authentication or browser interaction.
- The module shortlist uses field names and known path names as *heuristics*. Other application types may need additional patterns.
- We did **not** test against your Kali VM; local simulation tests and compilation passing do not guarantee the same findings on your environment.
- Metasploit remains **auxiliary reconnaissance**, not automatic exploitation/payload execution. No unrestricted/high-impact actions were added.
- Use low-security, isolated DVWA for demos; never expose it publicly. Disable the testing mode when finished.

## Changed files

- `app.py`
- `core/validation_engine.py`
- `core/ai_reasoner.py`
- `core/followup_planner.py`
- `core/followup_executor.py`
- `core/report_generator.py`

## New files

- `core/web_target.py`
- `core/web_discovery.py`
- `core/web_attack_engine.py`
- `core/web_attack_menu.py`
- `models/attack_surface.py`
- `config/web_attack_policy.yaml`
- `tests/test_web_application_v21.py`

Run `python3 -m unittest discover -s tests -v` to verify in your actual installation. The archive also includes prior Metasploit tests for reference.
