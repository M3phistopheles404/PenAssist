"""Bounded same-application HTML discovery with explicit coverage accounting.

No JavaScript, POST submission, brute-force directory enumeration or cross-origin
requests are performed. Optional supplemental paths must be configured locally.
"""
from __future__ import annotations
from collections import deque
from urllib.parse import urljoin, urldefrag, urlsplit
import requests
import re
from bs4 import BeautifulSoup
from models.attack_surface import AttackSurface, WebForm
from core.web_target import WebTarget


class WebDiscovery:
    def __init__(self, max_pages: int = 60, max_depth: int = 3, timeout: int = 8,
                 supplemental_paths: list[str] | None = None,
                 cookies: dict[str,str] | None = None):
        self.max_pages = min(max(int(max_pages), 1), 100)
        self.max_depth = min(max(int(max_depth), 0), 5)
        self.timeout = min(max(int(timeout), 2), 15)
        self.supplemental_paths = (supplemental_paths or [])[:8]
        # Applied only to the chosen same-origin application. Never logged.
        self.cookies = dict(cookies or {})

    @staticmethod
    def _candidate_tests(path: str, params: dict[str, str], method: str = "GET") -> list[str]:
        # Conservative hints, NOT findings. Server-side reflection testing cannot
        # verify DOM XSS, and the current executor does not submit POST forms.
        if method != "GET":
            return []
        p = path.lower()
        names = {name.lower() for name in params}
        tests = []
        if "sqli" in p or names.intersection({"id", "item", "product_id", "user_id"}):
            tests.append("SQLI")
        if ("xss_d" not in p and "xss_s" not in p and
            ("xss_r" in p or names.intersection({"name", "q", "search", "query"}))):
            tests.append("HTML_REFLECTION")
        return tests

    def discover(self, target: WebTarget, *, seed_paths_only: bool = False) -> AttackSurface:
        result = AttackSurface(base_url=target.url)
        session = requests.Session()
        session.trust_env = False
        session.headers.update({"User-Agent": "PenAssist-lab/2.3", "Accept": "text/html"})
        if self.cookies:
            session.cookies.update(self.cookies)
        pending = deque()
        if seed_paths_only:
            # Inspect only explicitly supplied, validated in-scope paths. Do not
            # repeat the application-root crawl on each iteration.
            for entry in self.supplemental_paths:
                if (not isinstance(entry, str) or not re.fullmatch(r'/[A-Za-z0-9._~/-]{0,119}',entry)
                        or entry.startswith('//') or any(x in ('.','..') for x in entry.split('/'))):
                    continue
                proposed = urljoin(target.url, entry.lstrip('/'))
                if target.contains(proposed):
                    pending.append((proposed, 0))
        else:
            pending.append((target.url, 0))
        seen: set[str] = set()
        form_seen: set[tuple] = set()
        stats = {"attempted": 0, "links_observed": 0, "redirects": 0,
                 "out_of_scope_links": 0, "non_html": 0, "http_errors": 0,
                 "request_errors": 0, "oversized_pages": 0,
                 "supplemental_requests": 0}
        supplement_added = bool(seed_paths_only)
        # Cap requests independently of successfully fetched pages; broken links
        # must not turn an authorized crawl into unlimited network activity.
        while len(seen) < self.max_pages:
            if not pending:
                if supplement_added or result.forms:
                    break
                supplement_added = True
                for entry in self.supplemental_paths:
                    if not isinstance(entry, str) or not entry.startswith("/"):
                        continue
                    # Explicit path inputs are resolved under the chosen application
                    # root, not at the server's root.
                    suffix = entry.lstrip("/")
                    proposed = urljoin(target.url, suffix)
                    if target.contains(proposed) and proposed not in seen:
                        pending.append((proposed, 0))
                        stats["supplemental_requests"] += 1
                if not pending:
                    break
            url, depth = pending.popleft()
            url = urldefrag(url)[0].split("?", 1)[0]
            if url in seen or not target.contains(url):
                continue
            path = urlsplit(url).path.lower()
            if any(path.endswith(s) for s in ("logout.php", "setup.php", "security.php")):
                continue
            seen.add(url)
            stats["attempted"] += 1
            try:
                response = session.get(url, timeout=self.timeout, allow_redirects=False, stream=True)
                if response.status_code in (301, 302, 303, 307, 308):
                    stats["redirects"] += 1
                    location = urljoin(url, response.headers.get("Location", ""))
                    if target.contains(location):
                        pending.append((location, depth))
                    else:
                        stats["out_of_scope_links"] += 1
                    result.errors.append(f"Redirect at {url}: HTTP {response.status_code}; authentication may be required")
                    response.close()
                    continue
                if response.status_code != 200:
                    stats["http_errors"] += 1
                    result.errors.append(f"HTTP {response.status_code} at {url}")
                    response.close()
                    continue
                if "html" not in response.headers.get("Content-Type", "").lower():
                    stats["non_html"] += 1
                    response.close()
                    continue
                size = 0
                parts = []
                for chunk in response.iter_content(16384):
                    size += len(chunk)
                    if size > 524288:
                        stats["oversized_pages"] += 1
                        break
                    parts.append(chunk)
                response.close()
                if size > 524288:
                    continue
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
                        stats["out_of_scope_links"] += 1
                        continue
                    params: dict[str, str] = {}
                    for field in form.find_all(["input", "textarea", "select"]):
                        name = field.get("name")
                        if not name or len(name) > 80:
                            continue
                        kind = (field.get("type") or "text").lower()
                        if kind in ("button", "reset", "password"):
                            continue
                        params[name] = "" if kind == "file" else str(field.get("value", ""))[:100]
                    if not params:
                        continue
                    key = (form_url, method, tuple(sorted(params)))
                    if key not in form_seen:
                        form_seen.add(key)
                        result.forms.append(WebForm(form_url, method, params,
                            self._candidate_tests(urlsplit(form_url).path, params, method)))
                if depth < self.max_depth:
                    for link in soup.find_all("a", href=True):
                        stats["links_observed"] += 1
                        candidate = urldefrag(urljoin(url, link["href"]))[0].split("?", 1)[0]
                        if target.contains(candidate) and candidate not in seen:
                            pending.append((candidate, depth + 1))
                        elif not target.contains(candidate):
                            stats["out_of_scope_links"] += 1
            except requests.RequestException as exc:
                stats["request_errors"] += 1
                result.errors.append(f"Request failed for {url}: {type(exc).__name__}")
        warnings = []
        if len(seen) >= self.max_pages and pending:
            warnings.append("REQUEST_CAP_REACHED")
        if not result.forms:
            warnings.append("NO_FORMS_FOUND_NOT_PROOF_OF_NO_INPUTS")
        if len(result.pages) < 3:
            warnings.append("LOW_PAGE_COVERAGE")
        if stats["redirects"]:
            warnings.append("REDIRECTS_MAY_REQUIRE_AUTHENTICATION")
        if any(stats[k] for k in ("request_errors", "http_errors", "oversized_pages")):
            warnings.append("PARTIAL_CONTENT_COVERAGE")
        warnings.append("JAVASCRIPT_ROUTES_NOT_RENDERED")
        result.coverage = {
            "pages_fetched": len(result.pages), "forms_found": len(result.forms),
            "request_budget": self.max_pages, "depth_limit": self.max_depth,
            "queued_unvisited": len(pending), "stats": stats,
            "warnings": warnings, "complete": False,
            "note": "HTML crawl only; no guarantee of exhaustive application coverage"}
        return result


def merge_discovery(previous: AttackSurface, additional: AttackSurface) -> AttackSurface:
    """Combine operator-supplied path coverage without dropping prior evidence.

    The max-page budget is enforced by the caller; this method merges only
    results from the identical authorized origin/application root.
    """
    if previous.base_url != additional.base_url:
        raise ValueError("Cannot merge discovery from different application scopes")
    seen_pages = set(previous.pages)
    previous.pages.extend(p for p in additional.pages if p not in seen_pages and not seen_pages.add(p))
    seen_forms = {(f.url, f.method, tuple(sorted(f.parameters))) for f in previous.forms}
    for form in additional.forms:
        key = (form.url, form.method, tuple(sorted(form.parameters)))
        if key not in seen_forms:
            previous.forms.append(form)
            seen_forms.add(key)
    previous.errors.extend(additional.errors)
    old = previous.coverage or {}
    new = additional.coverage or {}
    old_stats = old.get('stats') or {}
    new_stats = new.get('stats') or {}
    old['stats'] = {k: int(old_stats.get(k,0))+int(new_stats.get(k,0))
                    for k in set(old_stats)|set(new_stats)}
    old['pages_fetched'] = len(previous.pages)
    old['forms_found'] = len(previous.forms)
    old['request_budget'] = int(old.get('request_budget',0))
    old['warnings'] = list(dict.fromkeys([*(old.get('warnings') or []), *(new.get('warnings') or [])]))
    if previous.forms:
        old['warnings'] = [x for x in old['warnings'] if x != 'NO_FORMS_FOUND_NOT_PROOF_OF_NO_INPUTS']
    old['operator_supplied_paths_inspected'] = int(old.get('operator_supplied_paths_inspected',0))+1
    old['complete'] = False
    previous.coverage = old
    return previous
