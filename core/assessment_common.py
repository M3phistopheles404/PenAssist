"""Shared, deliberately small safety and evidence helpers for PenAssist v2.3.

No model-provided command, payload, or target is ever executed here.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from hashlib import sha256
from typing import Any
import re


def authorized_yes(answer: str) -> bool:
    """Human authorization: exactly YES (case/outer whitespace insensitive)."""
    return isinstance(answer, str) and answer.strip().upper() == "YES"


def compact_text(value: Any, limit: int = 160) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))).strip()[:limit]


@dataclass(frozen=True)
class EvidenceSignal:
    id: str
    source: str
    check: str
    port: int
    status: str
    signal_type: str
    # Never carry raw tool output, session cookies, matched secrets or URLs into AI prompts.
    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _signal_id(source: str, check: str, port: int, status: str) -> str:
    payload = f"{source}|{check}|{port}|{status}".encode()
    return "EV-" + sha256(payload).hexdigest()[:12]


def normalize_signals(parsed_output: dict | None, validation_result: Any,
                      host: str | None = None) -> list[EvidenceSignal]:
    """Unify network and validation evidence; de-duplicate duplicate source records.

    Identifiers omit target host and matched values. A matched template is only a
    scanner signal, not proof of exploitability.
    """
    signals: dict[str, EvidenceSignal] = {}
    for item in (parsed_output or {}).get("hosts", []) or []:
        addresses = [a.get("address") for a in item.get("addresses", []) if isinstance(a, dict)]
        if host is not None and host not in addresses:
            continue
        for svc in item.get("open_ports", []) or []:
            try:
                port = int(svc.get("port", 0))
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535 or str(svc.get("protocol", "tcp")).lower() != "tcp":
                continue
            ident = _signal_id("nmap", "open-tcp", port, "OBSERVED")
            signals[ident] = EvidenceSignal(ident, "nmap", "open-tcp", port, "OBSERVED", "SERVICE")
    for finding in getattr(validation_result, "findings", []) or []:
        source = compact_text(getattr(finding, "source", "scanner"), 30)
        check = compact_text(getattr(finding, "check_id", "unknown"), 90)
        status = compact_text(getattr(finding, "status", "UNKNOWN"), 30).upper()
        try:
            port = int(getattr(finding, "port", 0))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        ident = _signal_id(source, check, port, status)
        signal_type = "SCANNER_MATCH" if status == "MATCHED" else "OBSERVATION" if status == "OBSERVED" else "TEST_OUTCOME"
        signals[ident] = EvidenceSignal(ident, source, check, port, status, signal_type)
    return sorted(signals.values(), key=lambda s: (
        0 if s.signal_type == "SCANNER_MATCH" else 1 if s.signal_type == "OBSERVATION" else 2,
        s.port, s.check))


def signals_for_action(kind: str, port: int, signals: list[EvidenceSignal]) -> list[str]:
    """Link an approved verification to relevant previously observed evidence."""
    matchers = {
        "SSH_ALGORITHMS": ("ssh2-enum-algos", "ssh-hostkey"),
        "SMB_SIGNING": ("smb2-security-mode",),
        "SMB_GUEST_LIST": ("smb2-security-mode", "smb-protocols"),
        "FTP_BANNER": ("ftp-syst", "ftp-anon"),
        "HTTP_IDENTITY": ("apache-detect", "tech-detect", "http-title", "php-detect"),
        "HTTP_SECRET_PATTERN": ("google-api-key",),
        "APACHE_STATUS_VERIFY": ("apache-server-status",),
        "PROXY_ACL": ("proxy-access-control",),
    }
    terms = matchers.get(kind, ())
    ids = [s.id for s in signals if s.port == port and s.check in terms]
    if not ids:
        ids = [s.id for s in signals if s.port == port and s.signal_type == "SERVICE"]
    return ids[:5]
