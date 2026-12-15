"""Deterministic plain-English explanations layered onto technical evidence.

Never assert exploitability based solely on a scanner match or tool exit status.
No calls to an LLM, no external dependencies and no raw secrets in descriptions.
"""
from __future__ import annotations

_FINDINGS = {
    "cookies-without-httponly": (
        "A session cookie may be readable by JavaScript in the browser.",
        "Inspect the Set-Cookie header. This matters most if script injection is also possible; the cookie finding alone does not prove theft."),
    "cookies-without-secure": (
        "A session cookie is not marked HTTPS-only.",
        "Check whether HTTPS is enforced; this setting alone does not show that a cookie was intercepted."),
    "apache-server-status": (
        "The web server may expose an operational status page.",
        "Confirm what an unauthenticated visitor can actually read; a scanner signature is not enough."),
    "smb2-security-mode": (
        "SMB file sharing may allow connections without mandatory message signing.",
        "This can matter for relay risks in some networks, but does not prove that an attack is possible."),
    "ftp-anon": (
        "The scanner checked whether anonymous FTP access is possible.",
        "No reportable result does not prove that all FTP permissions are safe."),
    "google-api-key": (
        "The website contained text resembling a Google API key.",
        "A pattern match does not prove the key works or grants sensitive access; avoid exposing the value."),
    "waf-detect": (
        "The scanner detected a web-technology or WAF-like signature.",
        "Generic fingerprints can be wrong and are not vulnerabilities by themselves."),
    "apache-detect": (
        "The target responded like an Apache web server.",
        "Server identification helps choose relevant checks, but a version string is not proof of a flaw."),
    "http-title": (
        "The scanner collected the name of the web page.",
        "This is reconnaissance information, not exploitation."),
    "http-headers": (
        "The scanner inspected metadata returned by the website.",
        "Headers help identify configuration and technology, but do not automatically indicate compromise."),
}
_ACTIONS = {
    "HTML_REFLECTION": ("Checks whether a harmless HTML tag is returned as active HTML.",
                        "Unescaped HTML is not the same as browser-confirmed JavaScript execution."),
    "SQLI": ("Checks whether a web input changes the database query unexpectedly.",
             "Tool-confirmed SQL injection is a real vulnerability signal, but this check does not extract user records."),
    "HTTP_IDENTITY": ("Identifies which website or application answers on the selected port.",
                      "This is a service observation, not an attack."),
    "HTTP_SECRET_PATTERN": ("Checks whether a previously detected key-shaped string can be found again.",
                            "Matching text alone does not prove a usable credential."),
    "SMB_SIGNING": ("Checks whether file-sharing connections must be digitally signed.",
                    "Optional signing is a configuration concern, not evidence of a successful relay attack."),
    "SMB_GUEST_LIST": ("Asks whether share names can be listed without a password.",
                       "A list of shares is not proof that files can be read or changed."),
    "FTP_BANNER": ("Reads the greeting from the FTP service.",
                   "A service greeting helps identify software, but proves no vulnerability."),
    "SSH_ALGORITHMS": ("Lists the encryption and key-exchange methods offered by SSH.",
                       "The list must be compared with a security policy to determine risk."),
    "PROXY_ACL": ("Checks whether a proxy permits a single benign request.",
                  "One blocked request does not establish complete proxy security."),
    "APACHE_STATUS_VERIFY": ("Checks whether an Apache diagnostics page can be read.",
                             "Only a matching response with expected status fields verifies exposure."),
    "DVWA_SQLI_ACCOUNT_HASH_DISCLOSURE": ("A SQL injection query read real rows from DVWA’s seeded users table.",
                              "The stored password values are MD5 hashes, not recovered plaintext passwords."),
    "DVWA_SQLI_DUMMY_CREDENTIALS": ("A SQL injection query read actual usernames and stored password hashes from the running DVWA training database.",
                                     "These are DVWA's seeded lab accounts, not real-world identities, and hashes are not plaintext passwords."),
    "DVWA_XSS_REFLECTED": ("The application returned a script supplied through a URL parameter.",
                            "Opening the proof link in a browser is required to observe actual JavaScript execution."),
    "DVWA_XSS_STORED": ("A script placed in the demo guestbook appears again on a later page load.",
                         "It remains in the guestbook until you reset the demo data; browser execution requires visual confirmation."),
    "DVWA_XSS_COOKIE_READ": ("Injected JavaScript reads document.cookie and displays the browser's accessible session data on the DVWA page.",
                              "No cookie is sent off-host; HttpOnly cookies are not available to JavaScript. Browser execution must be observed by the operator."),
    "DVWA_XSS_DUMMY_CAPTURE": ("An injected demo form shows that JavaScript can read fake values typed into the form.",
                                "No credentials are transmitted and never use real passwords in this exercise."),
    "DVWA_PHP_UPLOAD_PROOF": ("DVWA accepted a PHP file and returned the output that PHP generated on the server.",
                              "The fixed file only prints a marker; remove the uploaded artifact after the demo."),
    "DVWA_COMMAND_EXEC_DEMO": ("Sends a specifically approved harmless command through DVWA's vulnerable IP field and displays what the server printed.",
                               "Two one-time output markers distinguish actual command output from simple input reflection; this is not a general shell."),
    "DVWA_METASPLOIT_COMMAND_EXEC": ("Uses a dedicated Metasploit exploit module to submit a harmless command through the DVWA ping form and display its server-side output.",
                                      "A discovered form is only a candidate. Success requires marker-delimited command output, not just an msfconsole success code. No reverse shell is created."),
}
_OUTCOMES = {
    "DVWA_DATABASE_ROWS_EXTRACTED": "An injected SQL query returned actual username and stored hash rows from DVWA’s users database.",
    "DVWA_DUMMY_HASHES_EXTRACTED": "An actual injected SQL query returned usernames and stored hashes from this DVWA database.",
    "BROWSER_USER_CONFIRMED": "A human operator observed the browser execute the XSS proof, but this observation was not automatically instrumented.",
    "XSS_SCRIPT_IN_RESPONSE_BROWSER_CHECK_REQUIRED": "The web response contained the script; open the saved proof link to confirm browser execution.",
    "STORED_XSS_SCRIPT_PRESENT_BROWSER_CHECK_REQUIRED": "A later guestbook page contained the stored script; open the page to verify the popup.",
    "PHP_UPLOAD_EXECUTION_DEMONSTRATED": "The server executed the uploaded PHP proof and returned its unique marker.",
    "SQLI_CONFIRMED_BY_TOOL": "The SQL injection detector reported a vulnerable input. Review the saved evidence before drawing conclusions about impact.",
    "HTML_REFLECTION_CONFIRMED": "The server returned an HTML tag without escaping it. JavaScript execution was not demonstrated.",
    "COMMAND_EXECUTION_DEMONSTRATED": "DVWA returned the approved command output between one-time proof markers. This demonstrates bounded server-side execution in the permitted lab, not broader compromise.",
    "METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED": "A Metasploit exploit module verified that DVWA executed the permitted operating-system command and returned its output. No session or persistence was created.",
    "MSF_EXECUTION_NOT_CONFIRMED": "The Metasploit module did not provide valid proof of server-side execution, so the exploit cannot be claimed as successful.",
    "COMMAND_EXECUTION_NOT_CONFIRMED": "The expected marker was absent; command execution was not demonstrated.",
    "SMB_SIGNING_NOT_REQUIRED": "The SMB service accepted a configuration where message signing is optional. This is not proof of successful relay.",
    "SECRET_PATTERN_NOT_REPRODUCED": "A previous key-shaped finding was not repeated by this request; that does not always mean the earlier match was false.",
    "HTTP_IDENTITY_OBSERVED": "The responding web application's identity was observed; no vulnerability was proven.",
    "SMB_GUEST_LIST_AVAILABLE": "The server provided share-listing information without credentials; file contents were not accessed.",
    "FTP_BANNER_OBSERVED": "The FTP greeting was read; no vulnerability was established.",
    "SSH_ALGORITHMS_ENUMERATED": "The SSH algorithm list was collected; it is configuration information only.",
    "NO_FINDING": "This check did not produce a reportable result; it does not guarantee that the target is secure.",
    "NOT_VERIFIED": "This check did not establish the suspected condition.",
    "NOT_TESTED": "No security test was performed.",
}


def finding_explanation(check_id: str, status: str = "", name: str = "") -> dict[str, str]:
    key = str(check_id).strip().lower()
    plain, caution = _FINDINGS.get(key, (
        "This check collected a scanner observation about the target.",
        "Review its evidence and status before treating it as a vulnerability."))
    status = str(status).upper()
    if status == "NO_FINDING":
        return {"meaning": "The check returned no reportable issue.", "caution": "This is limited negative evidence, not a guarantee of security."}
    if status == "ERROR":
        return {"meaning": "The check could not finish normally.", "caution": "No security conclusion should be drawn from an unsuccessful check."}
    return {"meaning": plain, "caution": caution}


def action_explanation(kind: str, finding: str = "", status: str = "") -> dict[str, str]:
    meaning, caution = _ACTIONS.get(str(kind).upper(), (
        "PenAssist ran an authorized, scoped verification action.",
        "A completed tool run does not automatically mean a vulnerability was exploited."))
    finding = str(finding)
    outcome = _OUTCOMES.get(finding, "")
    if str(status).upper() in ("DENIED", "BLOCKED", "ERROR", "INCOMPLETE_TIMEOUT"):
        outcome = "The requested action was not successfully verified. " + (outcome or "")
    return {"meaning": meaning, "caution": caution, "outcome": outcome}
