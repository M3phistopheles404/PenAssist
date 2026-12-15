"""Canonical, explicitly authorized private-lab web application target."""
from __future__ import annotations
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

_PATH = re.compile(r"^/[A-Za-z0-9._~/-]*$")

@dataclass(frozen=True)
class WebTarget:
    host: str
    url: str
    port: int
    path: str
    scheme: str

    @classmethod
    def from_url(cls, host: str, url: str) -> "WebTarget":
        ip = ipaddress.ip_address(host)
        if not ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
            raise ValueError("Web assessment requires a private, non-loopback lab host IP.")
        parts = urlsplit(url.strip())
        if parts.scheme not in ("http", "https") or parts.username or parts.password:
            raise ValueError("Application URL must be HTTP(S) and contain no credentials.")
        if not parts.hostname or parts.query or parts.fragment:
            raise ValueError("Application URL needs an IP host without query or fragment.")
        if ipaddress.ip_address(parts.hostname) != ip:
            raise ValueError("Web URL host must equal the authorized scan host.")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError("Invalid web port.")
        path = parts.path or "/"
        if not _PATH.fullmatch(path) or any(part in (".", "..") for part in path.split("/")):
            raise ValueError("Unsafe URL path; use simple application paths like /DVWA/.")
        if not path.endswith("/"):
            path += "/"
        host_literal = f"[{ip}]" if ip.version == 6 else str(ip)
        authority = host_literal if port == (443 if parts.scheme == "https" else 80) else f"{host_literal}:{port}"
        normalized = urlunsplit((parts.scheme, authority, path, "", ""))
        return cls(str(ip), normalized, port, path, parts.scheme)

    def contains(self, url: str) -> bool:
        """Enforce host, port, scheme and application path; reject query in discovery targets."""
        try:
            p = urlsplit(url)
            actual_port = p.port or (443 if p.scheme == "https" else 80)
            return (p.scheme == self.scheme and not p.username and not p.password
                    and p.hostname == self.host and actual_port == self.port
                    and _PATH.fullmatch(p.path) is not None
                    and all(x not in (".", "..") for x in p.path.split("/"))
                    and (p.path == self.path.rstrip("/") or p.path.startswith(self.path)))
        except (ValueError, TypeError):
            return False
