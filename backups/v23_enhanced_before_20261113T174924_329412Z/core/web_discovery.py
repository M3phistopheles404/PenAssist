"""Bounded same-application crawler. HTML-only; no JavaScript execution or POST submission."""
from __future__ import annotations
from collections import deque
from urllib.parse import urljoin, urldefrag, urlsplit
import requests
from bs4 import BeautifulSoup
from models.attack_surface import AttackSurface, WebForm
from core.web_target import WebTarget

class WebDiscovery:
    def __init__(self, max_pages: int = 60, max_depth: int = 3, timeout: int = 8):
        self.max_pages = min(max(int(max_pages), 1), 100)
        self.max_depth = min(max(int(max_depth), 0), 5)
        self.timeout = min(max(int(timeout), 2), 15)

    @staticmethod
    def _candidate_tests(path: str, params: dict[str, str]) -> list[str]:
        # Heuristics suggest tests; they are NOT vulnerability findings.
        p = path.lower()
        names = {name.lower() for name in params}
        tests = []
        if ("sqli" in p or names.intersection({"id", "item", "product_id", "user_id"})):
            tests.append("SQLI")
        if ("xss" in p or names.intersection({"name", "q", "search", "query"})):
            tests.append("HTML_REFLECTION")
        return tests

    def discover(self, target: WebTarget) -> AttackSurface:
        result = AttackSurface(base_url=target.url)
        session = requests.Session()
        session.trust_env = False
        session.headers.update({"User-Agent": "PenAssist-lab/2.1", "Accept": "text/html"})
        pending = deque([(target.url, 0)])
        seen: set[str] = set()
        form_seen: set[tuple] = set()
        while pending and len(seen) < self.max_pages:
            url, depth = pending.popleft()
            url = urldefrag(url)[0].split("?", 1)[0]
            if url in seen or not target.contains(url):
                continue
            path = urlsplit(url).path.lower()
            if any(path.endswith(s) for s in ("logout.php", "setup.php", "security.php")):
                continue
            seen.add(url)
            try:
                response = session.get(url, timeout=self.timeout, allow_redirects=False, stream=True)
                if response.status_code in (301, 302, 303, 307, 308):
                    location = urljoin(url, response.headers.get("Location", ""))
                    if target.contains(location):
                        pending.append((location, depth))
                    result.errors.append(f"Redirect at {url}: HTTP {response.status_code}; authentication may be needed")
                    response.close()
                    continue
                if response.status_code != 200:
                    result.errors.append(f"HTTP {response.status_code} at {url}")
                    response.close()
                    continue
                if "html" not in response.headers.get("Content-Type", "").lower():
                    response.close()
                    continue
                size = 0
                parts = []
                for chunk in response.iter_content(16384):
                    size += len(chunk)
                    if size > 524288:
                        break
                    parts.append(chunk)
                response.close()
                body = b"".join(parts).decode(response.encoding or "utf-8", errors="replace")
                result.pages.append(url)
                soup = BeautifulSoup(body, "html.parser")
                for form in soup.find_all("form"):
                    method = str(form.get("method", "GET")).upper()
                    if method not in ("GET", "POST"):
                        continue
                    action = form.get("action") or ""
                    form_url = urldefrag(urljoin(url, action))[0].split("?", 1)[0]
                    if not target.contains(form_url):
                        continue
                    params: dict[str, str] = {}
                    for field in form.find_all(["input", "textarea", "select"]):
                        name = field.get("name")
                        if not name or len(name) > 80:
                            continue
                        kind = (field.get("type") or "text").lower()
                        if kind in ("button", "file", "reset", "password"):
                            continue
                        value = str(field.get("value", ""))[:100]
                        params[name] = value
                    if not params:
                        continue
                    key = (form_url, method, tuple(sorted(params)))
                    if key not in form_seen:
                        form_seen.add(key)
                        result.forms.append(WebForm(form_url, method, params,
                            self._candidate_tests(urlsplit(form_url).path, params)))
                if depth < self.max_depth:
                    for link in soup.find_all("a", href=True):
                        candidate = urldefrag(urljoin(url, link["href"]))[0].split("?", 1)[0]
                        if target.contains(candidate) and candidate not in seen:
                            pending.append((candidate, depth + 1))
            except requests.RequestException as exc:
                result.errors.append(f"Request failed for {url}: {type(exc).__name__}")
        return result
