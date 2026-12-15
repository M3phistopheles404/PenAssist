# PenAssist — A Verified and Controlled AI-Assisted Penetration Testing Framework

**Python · OpenAI API · Nmap · Nuclei · Metasploit · Kali Linux · DVWA**

PenAssist is a modular, human-supervised security-assessment framework that combines AI-assisted planning with deterministic execution controls. Instead of allowing a language model to run arbitrary commands, it separates **reasoning**, **command verification**, **risk assessment**, **operator authorization**, **execution**, and **evidence-based reporting**.

> **Project scope:** Developed and evaluated for authorized, private-laboratory penetration testing. Do not use on systems without explicit permission.

## Why I built it

Reconnaissance and vulnerability scanners produce useful but heterogeneous outputs. An LLM can help interpret results and propose next steps, but an AI recommendation is not proof that a command is valid, authorized, safe, or applicable to the target. PenAssist places independently implemented controls between AI suggestions and any executable testing action.

## Main capabilities

- **Scoped reconnaissance:** Nmap host/service discovery with structured XML parsing and per-session evidence.
- **Service validation:** Nuclei templates and selected Nmap NSE checks, with observations separated from confirmed findings.
- **Application discovery:** Bounded discovery of in-scope pages, HTTP forms, and parameters.
- **Command Verifier:** Deterministic checks for registered tools, argument grammar, target scope, phase, prohibited constructions, and output paths.
- **Risk Analyzer:** Explainable, rule-based scores used to apply execution and authorization policies.
- **AI-assisted planning:** Evidence-grounded investigation hypotheses and bounded selection from registered action identifiers.
- **Controlled proof adapters:** Authorized laboratory demonstrations of SQL injection, command injection, reflected XSS, and PHP file-upload execution.
- **Metasploit research and checks:** Installed-module research, compatibility review, and supported auxiliary checks. A research lead is **not** an execution-approved exploit.
- **Closed-loop evidence feedback:** Completed results are classified and can inform the next eligible action.
- **Session reports:** Structured JSON and human-readable HTML output with traceable evidence.

## Execution flow

1. Validate target scope and create a new session.
2. Run policy-checked Nmap reconnaissance; parse observations.
3. Collect service-validation and bounded application-discovery evidence.
4. Summarize evidence and construct a registered candidate-action pool.
5. Present eligible checks and research leads to the operator.
6. Apply the applicable verifier, risk, compatibility, and consent gates to the selected action.
7. Execute the bounded action **only when authorized**; capture its actual result.
8. Classify the evidence, update the assessment ledger, and optionally recommend another registered action.
9. Generate session-specific HTML and JSON reports.

<!-- Optional: copy a sanitized version of your original diagram to docs/images/execution-flow.png, then uncomment:
![PenAssist execution flow](docs/images/execution-flow.png)
-->

## Main implementation components

| Component | Responsibility |
| --- | --- |
| `app.py` | Workflow orchestration |
| `core/session_manager.py` | Session creation and evidence organization |
| `core/verifier.py` | Deterministic command validation |
| `core/risk_analyzer.py` | Rule-based impact scoring and authorization disposition |
| `core/validation_engine.py` | Nuclei / NSE checks and evidence normalization |
| `core/web_discovery.py` | Scoped application page and form discovery |
| `core/ai_reasoner.py` | AI-assisted evidence interpretation |
| `core/evidence_replanner.py` | Bounded initial action selection |
| `core/metasploit_exploit_workflow.py` | Metasploit module assessment and research leads |
| `core/assessment_action_menu.py` | Operator-facing testing choices |
| `core/closed_loop_assessment.py` | Outcome classification and next-action advice |
| `core/report_generator.py` | HTML and JSON reporting |

*Module names reflect the documented project design. Confirm file paths against your final checkout before publishing.*

## Laboratory results

The authorized DVWA evaluations established successful application-level proofs including:

| Test | Evidence standard |
| --- | --- |
| SQL injection | Database-derived training records returned |
| Command injection | Expected output of a bounded server-side command |
| PHP upload | Uploaded PHP file returned a fresh execution marker |
| Reflected XSS | Active payload reflection; later browser execution manually observed in a laboratory session |

Not every scanner candidate was confirmed. Generic SQL injection checks could remain `NOT_VERIFIED` even when a separate application-aware proof succeeded. Metasploit research matches were **not** presented as compatible exploits without supporting evidence.

The software test suite and live laboratory exercises are separate evaluation categories; passing offline regression tests does not imply an equal number of successful exploitations.

## Running locally

**Prerequisites:** Kali Linux or a compatible Linux environment, Python virtual environment, and the externally installed tools needed for your chosen test path (such as Nmap, Nuclei and Metasploit). LLM-dependent functions require a separately configured API credential.

```bash
cd penassist
python3 -m venv venv
source venv/bin/activate

# Install the dependencies declared by the FINAL source checkout.
# If your project has requirements.txt:
pip install -r requirements.txt

# Store credentials only in local environment variables or an ignored .env file.
python app.py
```

**Before using the commands above:** Verify that the published project's dependency file and configuration instructions match your final local implementation. Only run assessments against systems you own or are explicitly authorized to test.

## Security and responsible disclosure

- The repository should contain source code and **sanitized demonstration artifacts**, not live credentials, session cookies, or secrets.
- Real session data, generated payload files, uploaded exploit proofs, internal network details, and captured evidence are excluded from the public repository by default.
- AI suggestions are advisory; the execution controls and operator decisions remain authoritative.
- Do not interpret `COMPLETED`, `OBSERVED`, `NOT_VERIFIED`, or a Metasploit module-name match as confirmed exploitability.

## Limitations

Current evaluation is based primarily on authorized laboratory targets and does not establish general exploit coverage or superiority to independent penetration-testing frameworks. Generic web-verification coverage, browser automation, and strict Metasploit compatibility assessment remain areas for improvement.

## Project context

M.Tech Cybersecurity project at the **Indian Institute of Information Technology Kottayam**.

**Author:** Avinash Thomas George

**Supervisor:** Dr. Sreelakshmy I J

---

**Recruiter note:** This project demonstrates Python security automation, deterministic policy enforcement, investigation workflows, evidence handling, validation, and technical reporting—skills applicable to security engineering and security operations roles.
