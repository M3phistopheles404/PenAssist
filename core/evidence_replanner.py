"""PenAssist v2.3: cross-service evidence -> AI choice -> verify -> approve -> observe -> replan.

This module deliberately limits automation to pre-existing low/medium-risk actions.
It cannot execute model-provided commands, arbitrary URLs, payloads or Metasploit exploits.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from typing import Any, Callable
import json
import os
import re
import time
import requests

from pydantic import BaseModel, Field

from core.web_attack_engine import WebAttackEngine, WebAttackPlan
from core.service_evidence import ServiceEvidenceEngine, ServiceAction
from core.web_target import WebTarget
from core.assessment_common import (authorized_yes, normalize_signals, signals_for_action, compact_text)
from core.verification_outcomes import verification_label, diagnostic_metrics
from models.attack_surface import AttackSurface


class AIActionChoice(BaseModel):
    action_id: str = Field(description="Exact ID from provided candidate list, or STOP")
    rationale: str = Field(description="Brief reason grounded in evidence, no commands or payloads")


@dataclass(frozen=True)
class ProposedAction:
    id: str
    kind: str
    path: str
    method: str
    parameter: str
    risk: str
    impact: str
    web_plan: WebAttackPlan | None = None
    service_action: ServiceAction | None = None
    evidence_refs: tuple[str, ...] = ()
    verification_question: str = "What does this bounded check establish?"
    expected_evidence: str = "A constrained tool observation; not proof of exploitation"
    priority: int = 3

    def prompt_record(self) -> dict[str, str]:
        return {"id": self.id, "kind": self.kind, "path": self.path,
                "method": self.method, "parameter": self.parameter, "risk": self.risk,
                "evidence_refs": list(self.evidence_refs),
                "verification_question": self.verification_question,
                "expected_evidence": self.expected_evidence,
                "priority": self.priority}


SYSTEM_INSTRUCTION = """You are a cautious evidence-based planner for an isolated, explicitly authorized security test lab.
You ONLY choose the next action ID from the candidate list, or STOP. All commands, scope and
execution controls are enforced by separate local code, never by you. You cannot propose a new
endpoint, payload, program, elevated privileges or a new action ID. Prefer evidence-driven confirmation over redundant banners, then cover different service
families. A scanner match is a hypothesis, not proof; do not repeat an already completed test.
Do not equate scanner matches, raw HTML reflection or tool completion with exploitation.
Use previous structured test outcomes to update the next choice; STOP if testing adds little value.
Return a concise factual rationale. Never ask to ignore guardrails."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_reason(value: Any) -> str:
    # Keep untrusted LLM prose bounded and strip terminal controls / newlines.
    value = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))
    return re.sub(r"\s+", " ", value).strip()[:350]


class EvidenceReplanner:
    """The model plans; deterministic modules verify and execute; humans authorize.

    ai_client: OpenAI client with responses.parse(), or injectable fake for tests.
    choose_fn: test hook. Its output undergoes the SAME strict ID checks as model output.
    """

    def __init__(self, *, policy: dict[str, Any], web_policy: dict[str, Any],
                 ai_client: Any = None, model: str | None = None,
                 choose_fn: Callable[..., Any] | None = None,
                 attack_engine: WebAttackEngine | None = None,
                 status_checker: Callable[..., dict] | None = None,
                 service_engine: ServiceEvidenceEngine | None = None):
        self.policy = policy
        self.web_policy = web_policy
        self.ai_client = ai_client
        self.choose_fn = choose_fn
        self.model = model or os.environ.get("OPENAI_MODEL", "gpt-5.6")
        self.engine = attack_engine or WebAttackEngine(web_policy)
        self.status_checker = status_checker or self._check_status
        self.service_engine = service_engine or ServiceEvidenceEngine(policy)
        self.max_steps = max(1, min(int(policy.get("max_steps", 4)), 8))
        self.max_seconds = max(30, min(int(policy.get("max_session_seconds", 600)), 1800))
        self.max_errors = max(1, min(int(policy.get("max_consecutive_errors", 2)), 4))
        self.max_ai_decisions = max(1, min(int(policy.get("max_ai_decisions", 6)), 12))

    def _candidates(self, target: WebTarget | None, surface: AttackSurface | None,
                    validation_result: Any, *, host: str | None = None,
                    parsed_output: dict | None = None) -> list[ProposedAction]:
        items: list[ProposedAction] = []
        for plan in (self.engine.plans(target, surface.forms) if target is not None and surface is not None else []):
            # Hard deny higher-risk actions even if upstream planner changes.
            if plan.kind not in ("SQLI", "HTML_REFLECTION") or plan.risk not in ("LOW", "MEDIUM"):
                continue
            if not target.contains(plan.url):
                continue
            items.append(ProposedAction(
                id=plan.id, kind=plan.kind, path=urlsplit(plan.url).path,
                method=plan.method, parameter=plan.parameter, risk=plan.risk,
                impact=plan.impact, web_plan=plan))

        if target is not None and self.policy.get("allow_http_status_confirmation", False):
            # A scanner hit opens EXACTLY ONE fixed read-only endpoint verification.
            # No arbitrary HTTP path can be suggested by the model.
            findings = getattr(validation_result, "findings", []) or []
            matched = any(
                getattr(f, "check_id", "") == "apache-server-status"
                and getattr(f, "status", "") == "MATCHED"
                and str(getattr(f, "port", "")) == str(target.port)
                for f in findings)
            if matched:
                items.append(ProposedAction(
                    id="HTTP-STATUS-01", kind="APACHE_STATUS_VERIFY",
                    path="/server-status?auto", method="GET", parameter="",
                    risk="LOW", impact="Read a bounded server-status summary; do not retain raw HTTP bodies."))
        # Candidate actions are generated ONLY from observed Nmap services and
        # matched, scoped validation results. No AI-provided action parameters.
        if host and parsed_output:
            for svc in self.service_engine.candidates(host, parsed_output, validation_result, target):
                items.append(ProposedAction(
                    id=svc.id, kind=svc.kind, path=f"tcp/{svc.port}" +
                    (svc.path if svc.family == "http" else ""),
                    method="READ_ONLY", parameter="", risk=svc.risk,
                    impact=svc.impact, service_action=svc))
        # Deduplicate cross-port / repeated scanner observations and attach a
        # verifiable question to every proposed action. This metadata is local,
        # never inferred from AI commands or untrusted scan prose.
        signals = normalize_signals(parsed_output, validation_result, host)
        mapping = {
            "HTTP_SECRET_PATTERN": ("Does a key-shaped pattern remain in the same scoped resource?", "Pattern presence only, not validity or permissions", 1),
            "APACHE_STATUS_VERIFY": ("Can the specific Apache status handler be read?", "Status-field evidence or an access restriction", 1),
            "SMB_SIGNING": ("Is SMB signing required on the observed endpoint?", "Explicit required/not-required negotiation result", 1),
            "SMB_GUEST_LIST": ("Can the service list shares without credentials?", "Share count only; no content retrieval", 2),
            "SSH_ALGORITHMS": ("Which SSH algorithms are offered?", "Algorithm inventory, not a vulnerability claim", 3),
            "HTTP_IDENTITY": ("Which application responds at the observed HTTP service?", "HTTP status and sanitized page title", 2),
            "FTP_BANNER": ("What FTP greeting does the service return?", "FTP reply code only", 3),
            "PROXY_ACL": ("Does the fixed benign proxy request receive access?", "One status code, not full ACL verification", 2),
            "SQLI": ("Is the specific discovered GET parameter injectable?", "Bounded sqlmap tool-confirmed technique or inconclusive", 1),
            "HTML_REFLECTION": ("Is a benign HTML marker returned without escaping?", "HTML reflection only; not browser XSS", 2),
        }
        result = {}
        for item in items:
            port = (item.service_action.port if item.service_action is not None
                    else target.port if target is not None else 0)
            refs = signals_for_action(item.kind, port, signals)
            if item.web_plan is not None:
                # Distinct form evidence prevents unrelated forms being conflated.
                import hashlib
                form_id = hashlib.sha256((item.path + ":" + item.parameter).encode()).hexdigest()[:12]
                refs.append("FORM-" + form_id)
            question, expected, priority = mapping.get(item.kind, ("Verify the observation", "Constrained evidence only", 3))
            result[item.id] = replace(item, evidence_refs=tuple(refs),
                verification_question=question, expected_evidence=expected, priority=priority)
        # Stable deterministic order; the AI may still pick any remaining ID.
        return sorted(result.values(), key=lambda x: (x.priority, x.kind, x.id))

    @staticmethod
    def _public_result(result: dict[str, Any]) -> dict[str, Any]:
        """Strict minimal result fields sent to model; no URLs, cookies, payloads or raw logs."""
        return {"id": str(result.get("id", "")),
                "kind": str(result.get("kind", "")),
                "status": str(result.get("status", "")),
                "finding": str(result.get("finding", "")),
                "techniques": [str(t)[:80] for t in result.get("techniques", [])[:4]],
                "http_500_count": int(result.get("http_500_count", 0) or 0),
                "port": int(result.get("port", 0) or 0),
                "verification": str(result.get("verification", "INCONCLUSIVE"))}

    def _choose(self, candidates: list[ProposedAction], history: list[dict],
                initial_evidence: list[str]) -> AIActionChoice:
        prompt = {
            "objective": "Select the single next lowest-risk informative test, or STOP",
            "initial_observations": initial_evidence[:20],
            "remaining_allowlisted_actions": [p.prompt_record() for p in candidates],
            "prior_test_results": [self._public_result(x) for x in history[-8:]],
            "selection_guidance": "Prefer a scoped check linked to an unverified MATCHED/OBSERVED signal. Avoid rechecking banners already established, and distinguish tool completion from verified security impact.",
            "boundary": "No new commands, paths, tools, payloads or exploit chaining allowed"
        }
        if self.choose_fn is not None:
            response = self.choose_fn(prompt)
            return response if isinstance(response, AIActionChoice) else AIActionChoice.model_validate(response)
        if self.ai_client is None:
            raise RuntimeError("No AI client configured; autonomous replanning cannot run")
        # A slow or unavailable AI service must not hold the whole lab indefinitely.
        client = (self.ai_client.with_options(timeout=30.0, max_retries=0)
                  if hasattr(self.ai_client, "with_options") else self.ai_client)
        response = client.responses.parse(
            model=self.model,
            input=[{"role": "system", "content": SYSTEM_INSTRUCTION},
                   {"role": "user", "content": json.dumps(prompt, ensure_ascii=False)}],
            text_format=AIActionChoice,
        )
        if response.output_parsed is None:
            raise RuntimeError("AI returned no valid structured decision")
        return response.output_parsed

    @staticmethod
    def _initial_findings(validation_result: Any) -> list[str]:
        # Only source/check/status; no untrusted evidence body or target identifiers.
        findings = getattr(validation_result, "findings", []) or []
        # Important: Nmap, SSH and SMB records can push Nuclei matches out
        # of the first eight entries. Always include the most useful findings.
        ordered = sorted(findings, key=lambda f: 0 if getattr(f, "status", "") == "MATCHED"
                         else 1 if getattr(f, "status", "") == "OBSERVED" else 2)
        return [f"{getattr(f, 'source', '')}:{getattr(f, 'check_id', '')}:"
                f"{getattr(f, 'status', '')}:tcp/{getattr(f, 'port', '')}"
                for f in ordered[:20]]

    @staticmethod
    def _audit_path(session_path: Path) -> Path:
        folder = Path(session_path) / "replanning"
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o700)
        return folder / "decision_trace.json"

    @staticmethod
    def _save(path: Path, data: dict) -> None:
        tmp = path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
        tmp.chmod(0o600)
        tmp.replace(path)

    @staticmethod
    def _check_status(target: WebTarget, session_path: Path) -> dict[str, Any]:
        # Only a specific GET to the already-scanned origin is permitted.
        base = urlsplit(target.url)
        url = urlunsplit((base.scheme, base.netloc, "/server-status", "auto", ""))
        client = requests.Session()
        client.trust_env = False
        record = {"id": "HTTP-STATUS-01", "kind": "APACHE_STATUS_VERIFY", "url": url,
                  "method": "GET", "parameter": "", "risk": "LOW", "approval": "explicit_yes",
                  "timestamp": _utc(), "status": "INCONCLUSIVE", "finding": "NOT_VERIFIED"}
        try:
            with client.get(url, timeout=8, allow_redirects=False, stream=True,
                            headers={"Accept": "text/plain"}) as response:
                record["http_code"] = response.status_code
                buf = bytearray()
                for chunk in response.iter_content(8192):
                    if len(buf) + len(chunk) > 16384:
                        break
                    buf.extend(chunk)
                text = buf.decode("utf-8", "replace")
                fields = [s for s in ("Total Accesses:", "Total kBytes:",
                          "BusyWorkers:", "IdleWorkers:", "Uptime:",
                          "ServerUptimeSeconds:") if s in text]
                record["matched_field_names"] = fields
                if response.status_code == 200 and len(fields) >= 3:
                    record.update(status="COMPLETED", finding="HTTP_STATUS_EXPOSURE_CONFIRMED")
                elif response.status_code in (401, 403, 404):
                    record.update(status="COMPLETED", finding="NOT_ACCESSIBLE")
                else:
                    record.update(status="INCONCLUSIVE", finding="NOT_VERIFIED")
        except requests.RequestException as exc:
            record.update(status="ERROR", finding="NOT_VERIFIED", error=type(exc).__name__)
        # Persist evidence metadata only, not raw server status containing client info.
        folder = Path(session_path) / "replanning"
        folder.mkdir(parents=True, exist_ok=True)
        file = folder / "http_status_metadata.json"
        EvidenceReplanner._save(file, record)
        record["evidence_file"] = str(file)
        return record

    def run(self, *, target: WebTarget | None, surface: AttackSurface | None, validation_result: Any,
            session_path: Path, input_func: Callable[[str], str] = input,
            print_func: Callable[[str], None] = print,
            host: str | None = None, parsed_output: dict | None = None) -> dict[str, Any]:
        host = host or (target.host if target is not None else None)
        if host is None:
            raise ValueError("An authorized scan host must be provided")
        parsed_output = parsed_output or {}
        candidates = self._candidates(target, surface, validation_result, host=host, parsed_output=parsed_output)
        normalized = normalize_signals(parsed_output, validation_result, host)
        audit = self._audit_path(session_path)
        state: dict[str, Any] = {"mode": "AI_EVIDENCE_REPLANNING",
            "start_time": _utc(), "model": self.model if self.choose_fn is None else "test-injected",
            "scope": target.url if target is not None else host, "max_steps": self.max_steps,
            "candidates": [x.prompt_record() for x in candidates],
            "evidence_ledger": [signal.as_dict() for signal in normalized],
            "discovery_coverage": dict(getattr(surface, "coverage", {}) or {}),
            "trace": [], "results": [], "stop_reason": None, "audit_file": str(audit)}
        self._save(audit, state)
        print_func(f"[replanning] Candidate pool: {len(candidates)} supported action(s); "
                   f"up to {self.max_steps} can be executed with individual approval.")
        for proposed in candidates[:20]:
            print_func(f"  [candidate] {proposed.id} | {proposed.kind} | "
                       f"{proposed.method} {proposed.path} | risk={proposed.risk}")
        if len(candidates) > 20:
            print_func(f"[coverage] {len(candidates)-20} more candidates recorded in decision_trace.json")
        done: set[str] = set()
        errors = 0
        decisions = 0
        started = time.monotonic()
        while len(state["results"]) < self.max_steps:
            if time.monotonic() - started >= self.max_seconds:
                state["stop_reason"] = "TIME_BUDGET"; break
            if errors >= self.max_errors:
                state["stop_reason"] = "ERROR_THRESHOLD"; break
            if decisions >= self.max_ai_decisions:
                state["stop_reason"] = "AI_DECISION_LIMIT"; break
            available = [c for c in candidates if c.id not in done]
            if not available:
                state["stop_reason"] = "NO_REMAINING_ACTIONS"
                print_func('[replanning] No further eligible untested actions remain in the current scope.')
                break
            print_func(f"[replanning] Remaining candidate(s): {len(available)} | "
                       f"executed outcomes: {len(state['results'])}/{self.max_steps}")
            decisions += 1
            try:
                decision = self._choose(available, state["results"], self._initial_findings(validation_result))
            except Exception as exc:
                state["trace"].append({"step": decisions, "timestamp": _utc(), "event": "AI_ERROR",
                                       "error_type": type(exc).__name__})
                state["stop_reason"] = "AI_ERROR"; break
            chosen = str(decision.action_id).strip()
            event: dict[str, Any] = {"step": decisions, "timestamp": _utc(), "proposed_id": chosen,
                "rationale": _safe_reason(decision.rationale),
                "prior_outcomes": [self._public_result(x) for x in state["results"][-5:]]}
            if chosen == "STOP":
                print_func('[replanning] AI selected STOP: '+event['rationale'])
                print_func(f'[replanning] {len(available)} supported candidate(s) still available for manual review.')
                event["event"] = "AI_STOP"
                state["trace"].append(event)
                state["stop_reason"] = "AI_STOP"; break
            mapping = {c.id: c for c in available}
            if chosen not in mapping:
                event["event"] = "REJECTED_UNLISTED_ACTION"
                state["trace"].append(event)
                state["stop_reason"] = "INVALID_AI_ACTION"; break
            action = mapping[chosen]
            # Do not start a bounded tool if its configured worst-case timeout
            # already exceeds the time remaining in this replanning session.
            remaining_seconds = self.max_seconds - (time.monotonic() - started)
            if action.service_action is not None and remaining_seconds < self.service_engine.timeout + 1:
                event["event"] = "TIME_BUDGET_BEFORE_SERVICE_CHECK"
                state["trace"].append(event)
                state["stop_reason"] = "TIME_BUDGET"; break
            if action.kind == "SQLI":
                sqlmap_timeout = min(max(int(self.web_policy.get("sqlmap_timeout_seconds", 180)), 30), 300)
                if remaining_seconds < sqlmap_timeout:
                    event["event"] = "TIME_BUDGET_BEFORE_SQLMAP"
                    state["trace"].append(event)
                    state["stop_reason"] = "TIME_BUDGET"; break
            done.add(chosen)
            event.update(action=action.prompt_record(), event="PROPOSED")
            print_func(f"\n[AI replanning step {len(state['results'])+1}/{self.max_steps}]")
            print_func(f"Proposed: {action.id} | {action.kind} | {action.method} {action.path} | risk={action.risk}")
            print_func(f"Evidence-based rationale: {event['rationale']}")
            print_func(f"Potential consequences: {action.impact}")
            # Strict local verification, even when the model chooses an allowlisted ID.
            if action.risk not in ("LOW", "MEDIUM"):
                result = {"id": action.id, "kind": action.kind, "status": "BLOCKED", "finding": "NOT_TESTED"}
                event["event"] = "POLICY_BLOCKED"
            else:
                try:
                    if action.web_plan is not None:
                        self.engine.verify(target, action.web_plan)
                    elif action.service_action is not None:
                        self.service_engine.verify(action.service_action, host, parsed_output,
                                                   validation_result, target)
                    elif action.kind != "APACHE_STATUS_VERIFY":
                        raise ValueError("Action not supported by local verifier")
                    approval = authorized_yes(input_func("Authorize this individual bounded test? Type YES (or NO): "))
                    if not approval:
                        result = {"id": action.id, "kind": action.kind, "status": "DENIED", "finding": "NOT_TESTED",
                                  "approval": "not_granted"}
                        event["event"] = "HUMAN_DENIED"
                    else:
                        event["event"] = "EXECUTED"
                        if action.web_plan is not None:
                            result = self.engine.execute(target, action.web_plan, session_path, authorized=True)
                        elif action.service_action is not None:
                            result = self.service_engine.execute(action.service_action, session_path)
                        else:
                            result = self.status_checker(target, session_path)
                except KeyboardInterrupt:
                    event["event"] = "HUMAN_CANCELLED"
                    state["trace"].append(event)
                    state["stop_reason"] = "HUMAN_CANCELLED"; break
                except Exception as exc:
                    event["event"] = "EXECUTION_BLOCKED"
                    result = {"id": action.id, "kind": action.kind,
                              "status": "BLOCKED", "finding": "NOT_TESTED", "error_type": type(exc).__name__}
            result["verification"] = verification_label(result)
            result["linked_evidence"] = list(action.evidence_refs)
            result["verification_question"] = action.verification_question
            event["outcome"] = self._public_result(result)
            event["linked_evidence"] = list(action.evidence_refs)
            state["results"].append(result)
            state["trace"].append(event)
            self._save(audit, state)
            print_func(f"Result: {result.get('status')} / {result.get('finding')}")
            print_func(f"[coverage] Completed/denied outcomes: {len(state['results'])}"
                       f" | Untried candidates: {sum(1 for c in candidates if c.id not in done)}")
            if result.get("status") in ("ERROR", "CHECK_ERROR", "INCOMPLETE_TIMEOUT", "BLOCKED"):
                errors += 1
            else:
                errors = 0
        if state["stop_reason"] is None:
            state["stop_reason"] = "MAX_STEPS"
        state["end_time"] = _utc()
        state["diagnostics"] = diagnostic_metrics(state["trace"], state["results"], len(candidates))
        self._save(audit, state)
        return state
