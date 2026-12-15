"""Bounded approved web checks. Never accepts AI-generated commands or payloads.

SQLi uses sqlmap detection only (no --dbs/--dump/--os-shell). XSS uses harmless
HTML reflection marker; Javascript execution is intentionally NOT claimed.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
import json
import re
import secrets
import shutil
import subprocess
import time
import requests
import tempfile
from urllib.parse import urlsplit
from core.followup_executor import FollowupExecutor
from core.web_target import WebTarget
from models.attack_surface import WebForm

@dataclass(frozen=True)
class WebAttackPlan:
    id: str
    kind: str
    url: str
    method: str
    parameter: str
    default_values: dict[str, str]
    risk: str
    impact: str

class WebAttackEngine:
    def __init__(self, policy: dict | None = None):
        self.policy = dict(policy or {})
        self.runtime_cookies = dict(self.policy.pop('_runtime_cookies', {}) or {})
        self.runtime_profile = self.policy.pop('_runtime_profile', None)
        self.redactor = FollowupExecutor()

    def plans(self, target: WebTarget, forms: list[WebForm]) -> list[WebAttackPlan]:
        plans: list[WebAttackPlan] = []
        seen = set()
        for form in forms:
            if form.method != "GET" or not target.contains(form.url):
                continue
            for kind in form.candidate_tests:
                if kind not in ("SQLI", "HTML_REFLECTION"):
                    continue
                # Favor the original risky-looking input over submit controls.
                names = [n for n in form.parameters if n.lower() not in ("submit", "btnsubmit", "button")]
                if kind == "SQLI":
                    preferred = [n for n in names if n.lower() in ("id", "user_id", "product_id", "item")]
                    if not preferred and "sqli" not in form.url.lower():
                        continue
                else:
                    preferred = [n for n in names if n.lower() in ("name", "q", "search", "query")]
                    if not preferred and "xss" not in form.url.lower():
                        continue
                if not names:
                    continue
                param = (preferred or names)[0]
                key = (kind, form.url, param)
                if key in seen:
                    continue
                seen.add(key)
                impact = ("SQLi detection may generate numerous HTTP requests, SQL errors and DB load; "
                          "it must only run against the authorized lab and does not extract records."
                          if kind == "SQLI" else
                          "A harmless HTML marker will be reflected; this does not execute JavaScript "
                          "and must not be reported as confirmed browser XSS.")
                plans.append(WebAttackPlan(
                    id=f"WEB-{len(plans)+1:02d}", kind=kind, url=form.url,
                    method=form.method, parameter=param,
                    default_values=dict(form.parameters),
                    risk="MEDIUM" if kind == "SQLI" else "LOW", impact=impact))
        return plans[:min(max(int(self.policy.get("max_candidate_paths", 15)), 1), 30)]

    def verify(self, target: WebTarget, plan: WebAttackPlan) -> None:
        if not target.contains(plan.url) or plan.method != "GET":
            raise ValueError("Blocked: action is outside the allowed web application scope.")
        if plan.parameter not in plan.default_values:
            raise ValueError("Blocked: parameter not present in discovered form.")
        if plan.kind not in ("SQLI", "HTML_REFLECTION"):
            raise ValueError("Blocked: test type is not allow-listed.")
        if any(len(k)>80 or len(v)>100 for k,v in plan.default_values.items()):
            raise ValueError("Blocked: input exceeds local bounds.")

    def _write(self, session_path: Path, kind: str, data: dict) -> str:
        evidence = Path(session_path) / "web_attacks"
        evidence.mkdir(parents=True, exist_ok=True)
        name = f"{kind.lower()}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}_{secrets.token_hex(3)}.json"
        path = evidence / name
        # Do not persist raw cookies or SQLMap's unredacted stdout.
        with path.open("x", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
        path.chmod(0o600)
        return str(path)

    def sqlmap_command(self, plan: WebAttackPlan, session_path: Path) -> list[str]:
        if plan.kind != "SQLI":
            raise ValueError("Wrong test family.")
        executable = shutil.which("sqlmap")
        if executable is None:
            raise FileNotFoundError("sqlmap not installed or not in PATH")
        params = dict(plan.default_values)
        params[plan.parameter] = params.get(plan.parameter) or "1"
        # Keep submit inputs to match the original form. No untrusted shell interpolation.
        url = plan.url + ("&" if "?" in plan.url else "?") + urlencode(params)
        output_dir = Path(session_path) / "web_attacks" / "sqlmap_cache"
        output_dir.mkdir(parents=True, exist_ok=True)
        return [executable, "-u", url, "-p", plan.parameter, "--batch",
                "--level=1", "--risk=1", "--technique=BEU", "--threads=1",
                "--timeout=8", "--retries=0", f"--output-dir={output_dir}"]

    def execute(self, target: WebTarget, plan: WebAttackPlan, session_path: Path,
                authorized: bool = False) -> dict:
        self.verify(target, plan)
        record = {"id": plan.id, "kind": plan.kind, "url": plan.url,
                  "parameter": plan.parameter, "method": plan.method, "risk": plan.risk,
                  "approval": "explicit_yes" if authorized else "not_granted",
                  "timestamp": datetime.now(timezone.utc).isoformat()}
        if self.runtime_profile:
            record['security_profile'] = self.runtime_profile
        if not authorized:
            record.update(status="DENIED", finding="NOT_TESTED")
            record["evidence_file"] = self._write(session_path, plan.kind, record)
            return record
        if plan.kind == "SQLI":
            return self._run_sqlmap(plan, session_path, record)
        return self._run_reflection(plan, session_path, record)

    def _run_sqlmap(self, plan: WebAttackPlan, session_path: Path, record: dict) -> dict:
        try:
            args = self.sqlmap_command(plan, session_path)
            cookie_path = None
            if self.runtime_cookies:
                # An on-disk ephemeral Netscape cookie jar avoids disclosing
                # session credentials in process argv or the saved command.
                folder = Path(session_path) / 'web_attacks'
                folder.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                        prefix='.pa_cookie_', suffix='.txt', dir=folder, delete=False) as jar:
                    cookie_path = Path(jar.name)
                    domain = urlsplit(plan.url).hostname
                    jar.write('# Netscape HTTP Cookie File\n')
                    for name, value in self.runtime_cookies.items():
                        if re.fullmatch(r'[a-zA-Z0-9_\-]{1,48}', str(name)) and isinstance(value,str) and not any(c in value for c in '\r\n\t;'):
                            jar.write(f'{domain}\tFALSE\t/\tFALSE\t0\t{name}\t{value}\n')
                cookie_path.chmod(0o600)
                args.append(f'--load-cookies={cookie_path}')
            # Preserve the fixed command switches but avoid persisting hidden form values/tokens.
            record["command"] = [args[0], "-u", f"{plan.url}?{plan.parameter}=[TEST_VALUE]",
                                 *[a for a in args[3:] if not a.startswith('--load-cookies=')]]
            timeout = min(max(int(self.policy.get("sqlmap_timeout_seconds", 180)), 30), 300)
            try:
                completed = subprocess.run(args, capture_output=True, text=True, input="",
                                           timeout=timeout, shell=False)
                output = (completed.stdout or "") + "\n" + (completed.stderr or "")
                record["return_code"] = completed.returncode
            except subprocess.TimeoutExpired as exc:
                def decode(value):
                    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value or "")
                output = decode(exc.stdout) + "\n" + decode(exc.stderr)
                record.update(status="INCOMPLETE_TIMEOUT", finding="NOT_VERIFIED")
            output = self.redactor._redact_text(output)[:min(int(self.policy.get("max_output_chars", 60000)), 100000)]
            record["output_excerpt"] = output[-12000:]
            if record.get("status") != "INCOMPLETE_TIMEOUT":
                match = re.search(r"Parameter:\s*"+re.escape(plan.parameter)+r"\s*\(GET\)", output, re.I)
                vulnerable_line = re.search(r"parameter\s+['\"]"+re.escape(plan.parameter)+r"['\"]\s+is\s+['\"].*?injectable", output, re.I)
                types = list(dict.fromkeys(re.findall(r"^\s*Type:\s*(.+)$", output, re.M)))
                confirmed = bool(match and types) or bool(vulnerable_line)
                record["techniques"] = types
                record["finding"] = "SQLI_CONFIRMED_BY_TOOL" if confirmed else "NOT_VERIFIED"
                record["status"] = "COMPLETED" if record.get("return_code") in (0,1) else "CHECK_ERROR"
            record["http_500_count"] = _http500_count(output)
        except Exception as exc:
            record.update(status="ERROR", finding="NOT_VERIFIED", error=f"{type(exc).__name__}: {exc}")
        if 'cookie_path' in locals() and cookie_path is not None:
            cookie_path.unlink(missing_ok=True)
        record["evidence_file"] = self._write(session_path, plan.kind, record)
        return record

    def _run_reflection(self, plan: WebAttackPlan, session_path: Path, record: dict) -> dict:
        token = f"PenAssist{secrets.token_hex(6)}"
        marker = f"<b>{token}</b>"
        common = dict(plan.default_values)
        baseline = dict(common); baseline[plan.parameter] = token
        probe = dict(common); probe[plan.parameter] = marker
        client = requests.Session(); client.trust_env = False
        if self.runtime_cookies:
            client.cookies.update(self.runtime_cookies)
        try:
            start = time.monotonic()
            a = client.get(plan.url, params=baseline, timeout=8, allow_redirects=False)
            b = client.get(plan.url, params=probe, timeout=8, allow_redirects=False)
            if a.status_code != 200 or b.status_code != 200:
                record.update(status="INCONCLUSIVE", finding="NOT_VERIFIED",
                              evidence_note=f"HTTP baseline={a.status_code}, probe={b.status_code}; authentication/redirect possible")
            elif marker in b.text and marker not in a.text:
                record.update(status="COMPLETED", finding="HTML_REFLECTION_CONFIRMED",
                              evidence_note="Unescaped harmless HTML marker returned; JavaScript execution NOT tested")
            elif token in b.text:
                record.update(status="COMPLETED", finding="REFLECTION_ONLY",
                              evidence_note="Marker reflected but raw HTML tag was not returned")
            else:
                record.update(status="COMPLETED", finding="NO_FINDING",
                              evidence_note="Marker not found in response")
            record.update(http_codes=[a.status_code,b.status_code], duration_seconds=round(time.monotonic()-start,2),
                          marker=marker, test_request_method="GET", command="requests.Session.get; fixed benign HTML tag")
        except requests.RequestException as exc:
            record.update(status="ERROR", finding="NOT_VERIFIED", error=f"{type(exc).__name__}")
        record["evidence_file"] = self._write(session_path, plan.kind, record)
        return record

def _http500_count(output: str) -> int:
    m = re.search(r"500\s*\(Internal Server Error\)\s*-\s*(\d+)\s*times", output, re.I)
    return int(m.group(1)) if m else 0
