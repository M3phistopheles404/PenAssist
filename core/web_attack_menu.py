"""User-controlled multi-path application testing; no automatic attack selection."""
from __future__ import annotations
from pathlib import Path
import shutil
from core.web_attack_engine import WebAttackEngine
from core.assessment_common import authorized_yes
from core.layman_explanations import action_explanation
from core.web_target import WebTarget
from models.attack_surface import AttackSurface


def interactive_web_attacks(target: WebTarget, surface: AttackSurface, session_path: Path,
                            policy: dict | None = None, input_func=input, print_func=print) -> list[dict]:
    cfg = policy or {}
    engine = WebAttackEngine(cfg)
    plans = engine.plans(target, surface.forms)
    if not plans:
        print_func("[i] No candidate SQLi or reflected-HTML GET forms found. No web tests executed.")
        return []
    selected: set[str] = set()
    results: list[dict] = []
    limit = min(max(int(cfg.get("max_actions_per_host", 4)),1),10)
    while len(selected) < min(limit, len(plans)):
        remaining = [p for p in plans if p.id not in selected]
        print_func("\nApplication test paths (suggestions, NOT confirmed findings):")
        for idx, p in enumerate(remaining, 1):
            availability = "installed" if p.kind != "SQLI" or shutil.which("sqlmap") else "sqlmap NOT installed"
            print_func(f" [{idx}] {p.kind} | {p.url} | {p.method} {p.parameter} | {p.risk} | {availability}")
        print_func(" [0] Finish application tests")
        raw = input_func("Choose one or several numbers (e.g. 1,2; 0=finish): ").strip()
        if raw in ("", "0"):
            break
        try:
            indices = [int(n.strip()) for n in raw.split(",")]
            if 0 in indices or len(indices) != len(set(indices)) or not all(1 <= n <= len(remaining) for n in indices):
                raise ValueError()
        except ValueError:
            print_func("[!] Invalid menu selection. No action executed.")
            continue
        for idx in indices:
            if len(results) >= limit:
                break
            p = remaining[idx-1]
            selected.add(p.id)
            print_func(f"\n{p.kind} on {p.url}, parameter={p.parameter}")
            print_func(f"Risk: {p.risk}. Consequences: {p.impact}")
            guide = action_explanation(p.kind)
            print_func(f"[meaning] {guide['meaning']}")
            print_func(f"[caution] {guide['caution']}")
            if p.kind == "SQLI" and not shutil.which("sqlmap"):
                results.append({"id":p.id,"kind":p.kind,"url":p.url,"status":"UNAVAILABLE","finding":"NOT_TESTED"})
                continue
            authorized = authorized_yes(input_func("Authorize this single bounded test? Type YES: "))
            if not authorized:
                print_func("[-] Test denied; saving decision.")
            try:
                result = engine.execute(target,p,session_path,authorized=authorized)
            except Exception as exc:
                result = {"id":p.id,"kind":p.kind,"url":p.url,"status":"BLOCKED","finding":"NOT_TESTED","error":str(exc)}
            results.append(result)
            print_func(f"[+] {result['status']} — {result['finding']}")
            followup = action_explanation(p.kind, result.get('finding'), result.get('status'))
            if followup.get('outcome'):
                print_func(f"[meaning] {followup['outcome']}")
            if result.get("evidence_file"):
                print_func(f"    Evidence: {result['evidence_file']}")
    return results
