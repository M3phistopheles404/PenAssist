"""Deterministic, private-lab Metasploit auxiliary integration for PenAssist.

Features:
  * observes only single private IPs and Nmap-confirmed open ports
  * only fixed, reviewed modules from config/metasploit_policy.yaml
  * no arbitrary Metasploit command, payload, user option or shell execution
  * optional HTTP TARGETURI for subdirectory applications, e.g. /DVWA/
  * multiple human-selected paths, approvals, evidence and audit resource files
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import yaml

from core.followup_executor import FollowupExecutor

_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]*$")
_MODULE_RE = re.compile(r"^auxiliary/scanner/[a-z0-9_]+/[a-z0-9_]+$")


@dataclass(frozen=True)
class MsfPlan:
    action_id: str
    label: str
    module: str
    target: str
    port: int
    path: str
    risk: str
    timeout_seconds: int
    family: str

    @property
    def script_lines(self) -> list[str]:
        lines = [
            f"use {self.module}",
            f"set RHOSTS {self.target}",
            f"set RPORT {self.port}",
            "set THREADS 1",
            "set VERBOSE false",
        ]
        if self.family == "http":
            lines += [
                f"set SSL {'true' if self.port in (443, 8443, 9443) else 'false'}"
            ]
            if self.module == "auxiliary/scanner/http/title":
                lines.append(f"set TARGETURI {self.path}")
        if self.module == "auxiliary/scanner/ssh/ssh_version":
            lines.append("set EXTENDED_CHECKS false")
        lines += ["run", "exit -y"]
        return lines


class MetasploitIntegration:
    # Hard-coded defence in depth: editing YAML cannot enable arbitrary
    # modules or change 'run' into 'exploit' / payload execution.
    MODULES = {
        "msf_http_title": ("http", "auxiliary/scanner/http/title"),
        "msf_http_version": ("http", "auxiliary/scanner/http/http_version"),
        "msf_ssh_version": ("ssh", "auxiliary/scanner/ssh/ssh_version"),
        "msf_ftp_version": ("ftp", "auxiliary/scanner/ftp/ftp_version"),
    }

    def __init__(self, policy_path: str | Path = "config/metasploit_policy.yaml") -> None:
        self.policy_path = Path(policy_path)
        with self.policy_path.open(encoding="utf-8") as handle:
            self.policy = yaml.safe_load(handle) or {}
        self.max_actions = max(1, min(int(self.policy.get("max_actions_per_host", 6)), 12))
        self.max_output_chars = max(4096, min(int(self.policy.get("max_output_chars", 120000)), 300000))
        self.redactor = FollowupExecutor()

    @staticmethod
    def private_ip(value: str) -> str:
        ip = ipaddress.ip_address(value)
        if not ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
            raise ValueError("Metasploit is restricted to one private, non-loopback lab IP.")
        return str(ip)

    @staticmethod
    def application_path(url: str | None, target: str, port: int) -> str:
        if not url:
            return "/"
        parsed = urlsplit(url.strip())
        if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
            raise ValueError("Application URL must be http(s) without credentials.")
        if parsed.query or parsed.fragment or not parsed.hostname:
            raise ValueError("Application URL must not contain query or fragment.")
        if str(ipaddress.ip_address(parsed.hostname)) != str(ipaddress.ip_address(target)):
            raise ValueError("Application URL host must equal the scanned host IP.")
        requested_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if requested_port != int(port):
            raise ValueError("Application URL port does not match the observed service port.")
        path = parsed.path or "/"
        if not path.startswith("/") or not _PATH_RE.fullmatch(path) or ".." in path:
            raise ValueError("Only a simple application path (e.g. /DVWA/) is supported.")
        return path

    @staticmethod
    def _family(service: dict[str, Any]) -> str | None:
        name = (str(service.get("service", "")) + " " + str(service.get("product", ""))).lower()
        port = int(service.get("port", 0))
        if "http" in name or port in (80, 443, 8000, 8080, 8443, 3333, 4280):
            return "http"
        if "ssh" in name or port == 22:
            return "ssh"
        if "ftp" in name or port == 21:
            return "ftp"
        return None

    def candidates(self, parsed_output: dict[str, Any], web_base_url: str | None = None) -> list[MsfPlan]:
        plans: list[MsfPlan] = []
        for host in parsed_output.get("hosts", []) or []:
            addresses = host.get("addresses", []) or []
            values = [str(a.get("address")) for a in addresses if a.get("type") in ("ipv4", "ipv6")]
            if not values:
                continue
            try:
                target = self.private_ip(values[0])
            except ValueError:
                continue
            for service in host.get("open_ports", []) or []:
                if str(service.get("state", "open")).lower() != "open":
                    continue
                try:
                    port = int(service.get("port", 0))
                    if not 1 <= port <= 65535:
                        continue
                except (TypeError, ValueError):
                    continue
                family = self._family(service)
                if not family:
                    continue
                # URL applies only to its matched port; other HTTP ports use /.
                path = "/"
                if family == "http" and web_base_url:
                    parsed_url = urlsplit(web_base_url)
                    if parsed_url.hostname == target and (parsed_url.port or (443 if parsed_url.scheme == "https" else 80)) == port:
                        path = self.application_path(web_base_url, target, port)
                for action_id, (action_family, module) in self.MODULES.items():
                    conf = (self.policy.get("modules") or {}).get(action_id) or {}
                    if family != action_family or not bool(conf.get("enabled", False)):
                        continue
                    if module != conf.get("module") or not _MODULE_RE.fullmatch(module):
                        continue
                    plans.append(MsfPlan(
                        action_id=action_id,
                        label=str(conf.get("label", action_id)),
                        module=module,
                        target=target,
                        port=port,
                        path=path,
                        risk="MEDIUM" if conf.get("risk") == "MEDIUM" else "LOW",
                        timeout_seconds=max(30, min(int(conf.get("timeout_seconds", 180)), 600)),
                        family=family,
                    ))
        # de-duplicate identical module/host/port targets
        return list({(p.action_id, p.target, p.port): p for p in plans}.values())

    def execute(self, plan: MsfPlan, session_path: Path, sequence: int = 1) -> dict[str, Any]:
        # Independent verifier before execution; do not trust a mutable plan.
        if plan.action_id not in self.MODULES or self.MODULES[plan.action_id] != (plan.family, plan.module):
            raise ValueError("Metasploit module not in the built-in allow-list.")
        target = self.private_ip(plan.target)
        if not 1 <= plan.port <= 65535 or not _PATH_RE.fullmatch(plan.path) or ".." in plan.path:
            raise ValueError("Invalid Metasploit target port or path.")
        executable = shutil.which("msfconsole")
        if not executable:
            return self._failed(plan, "msfconsole executable not found; install metasploit-framework.")
        evidence_dir = Path(session_path) / "followup"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        base = f"msf_{sequence:02d}_{plan.action_id}_{target.replace(':', '_')}_{plan.port}"
        resource = evidence_dir / f"{base}.rc"
        output_path = evidence_dir / f"{base}.txt"
        script = "\n".join(plan.script_lines) + "\n"
        resource.write_text(script, encoding="utf-8")
        resource.chmod(0o600)
        stdout, stderr, return_code, error = "", "", None, None
        try:
            completed = subprocess.run(
                [executable, "-q", "-r", str(resource)],
                input="", text=True, capture_output=True,
                shell=False, timeout=plan.timeout_seconds,
            )
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            return_code = completed.returncode
        except subprocess.TimeoutExpired as exc:
            def decode(value: str | bytes | None) -> str:
                if isinstance(value, bytes):
                    return value.decode("utf-8", errors="replace")
                return value or ""
            stdout, stderr = decode(exc.stdout), decode(exc.stderr)
            error = f"Metasploit timed out after {plan.timeout_seconds}s."
        except OSError as exc:
            error = f"Could not launch Metasploit: {exc}"

        stdout = self.redactor._redact_text(stdout)[:self.max_output_chars]
        stderr = self.redactor._redact_text(stderr)[:self.max_output_chars]
        # Do not treat a completed scanner as a proven vulnerability.
        success = (return_code == 0 and error is None and
                   "Failed to load module" not in stdout and
                   "Unknown command" not in stdout and
                   "Auxiliary module execution completed" in stdout)
        if return_code not in (None, 0) and error is None:
            error = f"msfconsole exited with code {return_code}"
        if not success and error is None:
            error = "Metasploit did not confirm successful module completion. Review output."
        output_path.write_text(
            f"Module: {plan.module}\nTarget: {target}:{plan.port}\n"
            f"Application path: {plan.path}\nRisk: {plan.risk}\n"
            f"Return code: {return_code}\nError: {error or '-'}\n"
            f"\n--- REDACTED STDOUT ---\n{stdout}\n"
            f"\n--- REDACTED STDERR ---\n{stderr}\n",
            encoding="utf-8",
        )
        output_path.chmod(0o600)
        return {
            "status": "completed" if success else "failed",
            "module": plan.module, "action_id": plan.action_id,
            "label": plan.label, "target": target, "port": plan.port,
            "application_path": plan.path, "risk": plan.risk,
            "mode": "auxiliary_run", "command": f"msfconsole -q -r {resource}",
            "resource_file": str(resource), "evidence_file": str(output_path),
            "return_code": return_code, "stdout_excerpt": stdout[:4000],
            "stderr_excerpt": stderr[:2000], "error": error,
            "finding_confirmed": False,
            "interpretation": "Auxiliary scan result only; completion is not proof of exploitation.",
        }

    @staticmethod
    def _failed(plan: MsfPlan, error: str) -> dict[str, Any]:
        return {"status": "failed", "module": plan.module, "action_id": plan.action_id,
                "target": plan.target, "port": plan.port, "risk": plan.risk,
                "mode": "auxiliary_run", "error": error, "finding_confirmed": False}

    def interactive(
        self, parsed_output: dict[str, Any], session_path: Path,
        web_base_url: str | None = None,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ) -> list[dict[str, Any]]:
        options = self.candidates(parsed_output, web_base_url)
        output_fn("\n[Metasploit] Controlled auxiliary module selection")
        if not options:
            output_fn("[+] No approved Metasploit modules match the discovered open services.")
            return []
        if not shutil.which("msfconsole"):
            output_fn("[!] msfconsole not found (sudo apt install metasploit-framework).")
            return []
        if input_fn("Confirm you own/are authorized to test this private lab host [yes/no]: ").strip().lower() != "yes":
            return [{"status": "denied", "reason": "scope_not_confirmed"}]
        results: list[dict[str, Any]] = []
        already_run: set[tuple[str, str, int]] = set()
        while len(results) < self.max_actions:
            remaining = [p for p in options if (p.action_id, p.target, p.port) not in already_run]
            if not remaining:
                output_fn("[+] All available Metasploit paths have been considered.")
                break
            output_fn("Available Metasploit paths (0 = finish):")
            for i, plan in enumerate(remaining, 1):
                output_fn(f"  [{i}] {plan.label} | {plan.module} | {plan.target}:{plan.port} "
                          f"| path={plan.path} | {plan.risk}")
            raw = input_fn("Select paths [e.g. 1,2 or 0=finish]: ").strip()
            if raw in ("", "0"):
                break
            try:
                ids = [int(v.strip()) for v in raw.split(",")]
                if not ids or 0 in ids or len(set(ids)) != len(ids) or any(v < 1 or v > len(remaining) for v in ids):
                    raise ValueError
            except ValueError:
                output_fn("[!] Use comma-separated menu numbers, or 0 to finish.")
                continue
            for selected in ids:
                if len(results) >= self.max_actions:
                    break
                plan = remaining[selected - 1]
                already_run.add((plan.action_id, plan.target, plan.port))
                output_fn("\nProposed Metasploit resource commands:\n  " + "\n  ".join(plan.script_lines))
                output_fn("Impact: connects to the selected lab port and may produce server logs. "
                          "No payloads, exploit sessions, or post-exploitation commands are allowed.")
                # Require consent for every module; medium risk needs an additional explicit approval.
                if input_fn("Execute this module? [yes/no]: ").strip().lower() != "yes":
                    results.append({"status": "denied", "module": plan.module,
                                    "action_id": plan.action_id, "target": plan.target, "port": plan.port,
                                    "reason": "user_denied"})
                    continue
                if plan.risk == "MEDIUM" and input_fn("Medium-risk review: type APPROVE to proceed: ").strip() != "APPROVE":
                    results.append({"status": "denied", "module": plan.module,
                                    "action_id": plan.action_id, "target": plan.target, "port": plan.port,
                                    "reason": "enhanced_approval_denied"})
                    continue
                result = self.execute(plan, session_path, len(results) + 1)
                results.append(result)
                output_fn(f"[+] Metasploit {plan.action_id}: {result['status']}; "
                          f"evidence={result.get('evidence_file', '-')}")
        return results
