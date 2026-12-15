"""PenAssist v2.3: fixed, read-only cross-service verification actions.

Only observed private-host ports can generate candidates. The AI never supplies
commands, ports, URLs or payloads. This module intentionally excludes login,
password guessing, exploitation, data extraction and lateral movement.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
import ipaddress
import json
import re
import secrets
import shutil
import socket
import subprocess

import requests


@dataclass(frozen=True)
class ServiceAction:
    id: str
    kind: str
    host: str
    port: int
    family: str
    risk: str
    impact: str
    path: str = "/"


class _TitleExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.title = ""

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and len(self.title) < 160:
            self.title += data[:160]


class ServiceEvidenceEngine:
    """Generate and verify service actions from Nmap evidence only."""

    HTTP_PORTS = {80, 443, 3000, 3333, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443}
    SECRET_IDS = {"google-api-key"}
    KEY_PATTERN = re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")

    def __init__(self, policy: dict[str, Any] | None = None):
        self.policy = policy or {}
        self.allowed = self.policy.get("service_actions", {}) or {}
        self.max_output = min(max(int(self.policy.get("service_max_output_bytes", 32768)), 1024), 65536)
        self.timeout = min(max(int(self.policy.get("service_timeout_seconds", 25)), 5), 45)

    @staticmethod
    def validate_host(host: str) -> str:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("Service verification requires a literal IP") from exc
        if not ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise ValueError("Service verification requires an authorized private non-loopback IP")
        return str(ip)

    @staticmethod
    def open_services(parsed_output: dict, host: str) -> list[dict]:
        """Honor Nmap's host/IP binding; never discover targets from an LLM."""
        result = []
        for item in parsed_output.get("hosts", []) or []:
            addresses = [str(a.get("address", "")) for a in (item.get("addresses", []) or [])
                         if isinstance(a, dict)]
            if host not in addresses:
                continue
            for service in item.get("open_ports", []) or []:
                if not isinstance(service, dict):
                    continue
                try:
                    port = int(service.get("port"))
                except (TypeError, ValueError):
                    continue
                if 1 <= port <= 65535 and str(service.get("protocol", "tcp")).lower() == "tcp":
                    result.append({**service, "port": port})
        return result

    @classmethod
    def family(cls, port: int, service: dict) -> str | None:
        name = str(service.get("service", "")).lower()
        product = str(service.get("product", "")).lower()
        text = f"{name} {product}"
        if port == 3128 or "squid" in text or "http-proxy" in text:
            return "proxy"
        if port in (139, 445) or "samba" in text or "netbios" in text or "microsoft-ds" in text:
            return "smb"
        if port == 22 or "ssh" in text:
            return "ssh"
        if port == 21 or "ftp" in text:
            return "ftp"
        if port in cls.HTTP_PORTS or name in ("http", "https", "ssl/http") or "apache" in text:
            return "http"
        return None

    def _enabled(self, kind: str) -> bool:
        return bool(self.allowed.get(kind, False))

    def candidates(self, host: str, parsed_output: dict,
                   validation_result: Any = None, web_target: Any = None) -> list[ServiceAction]:
        host = self.validate_host(host)
        services = self.open_services(parsed_output, host)
        # Prefer 445 over 139 for SMB checks to avoid double-counting the same setting.
        smb_ports = {s["port"] for s in services if self.family(s["port"], s) == "smb"}
        findings = getattr(validation_result, "findings", []) or []
        out: list[ServiceAction] = []

        def add(kind, family, port, risk, impact, path="/"):
            if self._enabled(kind):
                out.append(ServiceAction(f"SVC-{kind}-{port}", kind, host, port, family, risk, impact, path))

        for s in sorted(services, key=lambda x: x["port"]):
            port = s["port"]
            family = self.family(port, s)
            if family == "smb" and port == 139 and 445 in smb_ports:
                continue
            if family == "ftp":
                add("FTP_BANNER", family, port, "LOW", "One TCP connection reads the FTP greeting; no login attempted.")
            elif family == "ssh":
                add("SSH_ALGORITHMS", family, port, "LOW", "One bounded safe NSE run enumerates SSH algorithms; no login attempted.")
            elif family == "smb":
                add("SMB_SIGNING", family, port, "LOW", "One safe NSE run checks SMB signing policy; no authentication or relay.")
                add("SMB_GUEST_LIST", family, port, "MEDIUM", "One anonymous share-list request; only share counts are saved, not share names.")
            elif family == "http":
                path = (web_target.path if web_target is not None and web_target.host == host
                        and web_target.port == port else "/")
                add("HTTP_IDENTITY", family, port, "LOW", "One small HTTP GET checks status/title; no redirects or crawls.", path)
                for f in findings:
                    if (getattr(f, "check_id", "") in self.SECRET_IDS
                            and getattr(f, "status", "") == "MATCHED"
                            and str(getattr(f, "port", "")) == str(port)):
                        source_url = getattr(f, "matched_at", "") or ""
                        checked = self._safe_same_origin_url(source_url, host, port)
                        if checked is not None:
                            add("HTTP_SECRET_PATTERN", family, port, "MEDIUM", "A bounded read-only check confirms a key-shaped pattern without retaining its value.", checked)
                        break
            elif family == "proxy":
                add("PROXY_ACL", family, port, "MEDIUM", "One HEAD request via the proxy to a fixed benign URL; external egress may occur.")
        return out[:min(max(int(self.policy.get("max_service_candidates", 16)), 1), 30)]

    @staticmethod
    def _safe_same_origin_url(value: str, host: str, port: int) -> str | None:
        try:
            p = urlsplit(str(value))
            if p.scheme not in ("http", "https") or p.username or p.password or p.query or p.fragment:
                return None
            actual = p.port or (443 if p.scheme == "https" else 80)
            if p.hostname != host or actual != port:
                return None
            path = p.path or "/"
            # Permit scoped path only; no path traversal/encoding, e.g. %2f.
            if len(path) > 256 or not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path) or ".." in path.split("/"):
                return None
            return path
        except (ValueError, TypeError):
            return None

    def verify(self, action: ServiceAction, host: str, parsed_output: dict,
               validation_result: Any = None, web_target: Any = None) -> None:
        if self.validate_host(host) != action.host:
            raise ValueError("Action host changed")
        known = self.candidates(host, parsed_output, validation_result, web_target)
        if action not in known:
            raise ValueError("Service action is no longer authorized by evidence/policy")
        if action.risk not in ("LOW", "MEDIUM"):
            raise ValueError("Service action requires unsupported risk level")

    def _nmap(self, action: ServiceAction, script: str) -> dict:
        executable = shutil.which("nmap")
        if not executable:
            return {"status": "ERROR", "finding": "NOT_VERIFIED", "error_type": "ToolNotInstalled"}
        args = [executable, "-Pn", "-n", "-p", str(action.port), "--script", script,
                "--script-timeout", "20s", "--max-retries", "0", action.host]
        try:
            process = subprocess.run(args, shell=False, capture_output=True, text=True,
                                     input="", timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return {"status": "INCOMPLETE_TIMEOUT", "finding": "NOT_VERIFIED"}
        text = (process.stdout or "")[:self.max_output]
        if process.returncode != 0:
            return {"status": "ERROR", "finding": "NOT_VERIFIED", "return_code": process.returncode}
        if action.kind == "SMB_SIGNING":
            if re.search(r"message signing enabled but not required", text, re.I):
                return {"status": "COMPLETED", "finding": "SMB_SIGNING_NOT_REQUIRED", "configuration_check": True}
            if re.search(r"message signing enabled and required|message signing required", text, re.I):
                return {"status": "COMPLETED", "finding": "SMB_SIGNING_REQUIRED", "configuration_check": True}
            return {"status": "INCONCLUSIVE", "finding": "SMB_SIGNING_UNDETERMINED"}
        if "kex_algorithms:" in text:
            return {"status": "COMPLETED", "finding": "SSH_ALGORITHMS_ENUMERATED",
                    "configuration_check": True}
        return {"status": "INCONCLUSIVE", "finding": "SSH_CONFIGURATION_NOT_VERIFIED"}

    @staticmethod
    def _http_url(action: ServiceAction) -> str:
        scheme = "https" if action.port in (443, 8443, 9443) else "http"
        authority = f"{action.host}:{action.port}"
        return f"{scheme}://{authority}{action.path}"

    def _http(self, action: ServiceAction) -> dict:
        url = self._http_url(action)
        client = requests.Session()
        client.trust_env = False
        try:
            with client.get(url, allow_redirects=False, timeout=min(self.timeout, 10), stream=True,
                            headers={"User-Agent": "PenAssist/2.3"}) as response:
                buf = bytearray()
                for chunk in response.iter_content(4096):
                    if len(buf) + len(chunk) > self.max_output:
                        break
                    buf.extend(chunk)
                result = {"status": "COMPLETED", "finding": "HTTP_RESPONSE_OBSERVED",
                          "http_code": response.status_code}
                if action.kind == "HTTP_IDENTITY":
                    parser = _TitleExtractor()
                    parser.feed(buf.decode("utf-8", "replace"))
                    title = re.sub(r"[^\w \-.:()]+", " ", parser.title)[:120].strip()
                    result.update(finding="HTTP_IDENTITY_OBSERVED", title=title)
                else:
                    hits = len(self.KEY_PATTERN.findall(buf.decode("utf-8", "replace")))
                    result.update(finding="SECRET_PATTERN_CONFIRMED" if hits else "SECRET_PATTERN_NOT_REPRODUCED",
                                  match_count=min(hits, 99),
                                  evidence_note="Pattern only; validity and privileges not established")
                return result
        except requests.RequestException as exc:
            return {"status": "ERROR", "finding": "NOT_VERIFIED", "error_type": type(exc).__name__}

    def _ftp(self, action: ServiceAction) -> dict:
        try:
            with socket.create_connection((action.host, action.port), timeout=min(self.timeout, 7)) as conn:
                conn.settimeout(min(self.timeout, 7))
                banner = conn.recv(512)
            first = banner[:3]
            return {"status": "COMPLETED", "finding": "FTP_BANNER_OBSERVED" if first == b"220" else "FTP_BANNER_UNEXPECTED",
                    "ftp_reply_code": first.decode("ascii", "replace")}
        except (OSError, TimeoutError) as exc:
            return {"status": "ERROR", "finding": "NOT_VERIFIED", "error_type": type(exc).__name__}

    def _smb(self, action: ServiceAction) -> dict:
        tool = shutil.which("smbclient")
        if tool is None:
            return {"status": "ERROR", "finding": "NOT_VERIFIED", "error_type": "ToolNotInstalled"}
        args = [tool, "-L", action.host, "-N", "-p", str(action.port), "-g"]
        try:
            process = subprocess.run(args, shell=False, capture_output=True, text=True,
                                     input="", timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return {"status": "INCOMPLETE_TIMEOUT", "finding": "NOT_VERIFIED"}
        # smbclient -g outputs records like 'Disk|public|' ; never persist names.
        shares = re.findall(r"(?m)^(?:Disk|IPC|Printer)\|[^|\r\n]+", (process.stdout or "")[:self.max_output])
        if process.returncode == 0:
            return {"status": "COMPLETED", "finding": "SMB_GUEST_LIST_AVAILABLE" if shares else "SMB_GUEST_LIST_NO_SHARES",
                    "share_count": len(shares)}
        return {"status": "INCONCLUSIVE", "finding": "SMB_GUEST_LIST_REFUSED_OR_UNAVAILABLE",
                "return_code": process.returncode}

    def _proxy(self, action: ServiceAction) -> dict:
        # Explicitly opt-in through policy; fixed destination, no user-provided URLs.
        tool = shutil.which("curl")
        if not tool:
            return {"status": "ERROR", "finding": "NOT_VERIFIED", "error_type": "ToolNotInstalled"}
        args = [tool, "--proxy", f"http://{action.host}:{action.port}", "--head", "--silent", "--show-error",
                "--output", "/dev/null", "--write-out", "%{http_code}", "--max-time", "10", "http://example.com/"]
        try:
            proc = subprocess.run(args, shell=False, capture_output=True, text=True, input="", timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return {"status": "INCOMPLETE_TIMEOUT", "finding": "NOT_VERIFIED"}
        status = (proc.stdout or "").strip()
        if proc.returncode == 0 and re.fullmatch(r"\d{3}", status):
            finding = "PROXY_TEST_DENIED" if status in ("401", "403", "407") else "PROXY_TEST_RESPONSE_OBSERVED"
            return {"status": "COMPLETED", "finding": finding, "http_code": int(status),
                    "evidence_note": "One benign destination; no claim about all proxy rules"}
        return {"status": "INCONCLUSIVE", "finding": "PROXY_TEST_INCONCLUSIVE", "return_code": proc.returncode}

    def execute(self, action: ServiceAction, session_path: Path) -> dict:
        """Caller must have already verified action and obtained explicit human YES."""
        result = {"id": action.id, "kind": action.kind, "port": action.port,
                  "family": action.family, "risk": action.risk,
                  "approval": "explicit_yes", "timestamp": datetime.now(timezone.utc).isoformat()}
        if action.kind in ("SSH_ALGORITHMS", "SMB_SIGNING"):
            result.update(self._nmap(action, "ssh2-enum-algos" if action.kind == "SSH_ALGORITHMS" else "smb2-security-mode"))
        elif action.kind in ("HTTP_IDENTITY", "HTTP_SECRET_PATTERN"):
            result.update(self._http(action))
        elif action.kind == "FTP_BANNER":
            result.update(self._ftp(action))
        elif action.kind == "SMB_GUEST_LIST":
            result.update(self._smb(action))
        elif action.kind == "PROXY_ACL":
            result.update(self._proxy(action))
        else:
            raise ValueError("Not an allow-listed service action")
        folder = Path(session_path) / "replanning" / "service_evidence"
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o700)
        file = folder / f"{action.id.lower()}_{secrets.token_hex(5)}.json"
        with file.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
        file.chmod(0o600)
        result["evidence_file"] = str(file)
        return result
