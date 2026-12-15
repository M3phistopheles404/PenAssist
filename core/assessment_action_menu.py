"""Reusable interactive assessment action dispatcher.

Works with any target that has a registered, authorized adapter. The menu
never creates commands or exploits; callbacks must already enforce their
own scope, consent and execution policies. Returned results are retained by
callers and a minimal metadata-only decision history is recorded per session.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
import json
import os
import tempfile


@dataclass(frozen=True)
class AssessmentAction:
    key: str
    title: str
    category: str
    run: Callable[[], Any]
    detail: str = ""
    repeatable: bool = False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _result_summary(result: Any) -> dict[str, Any]:
    """Record statuses but not raw payloads, passwords or captured output."""
    records = result if isinstance(result, list) else [result]
    status_counts: dict[str, int] = {}
    for record in records:
        if isinstance(record, dict):
            status = str(record.get("status") or record.get("execution_status") or "RECORDED")[:50]
        elif record is None or record == "":
            status = "NO_SELECTION"
        else:
            status = "REVIEWED"
        status_counts[status] = status_counts.get(status, 0) + 1
    return {"outcomes": status_counts, "record_count": len(records)}


def _save_history(path: Path, events: list[dict[str, Any]]) -> None:
    dest = Path(path) / "exploitation"
    dest.mkdir(parents=True, exist_ok=True)
    dest.chmod(0o700)
    name = dest / "assessment_action_history.json"
    content = {"schema_version": 1, "note": "Action selection and outcome summary; no raw payloads or secrets.",
               "events": events}
    if name.is_symlink():
        raise ValueError("Unsafe action history destination")
    fd, temp_path = tempfile.mkstemp(prefix='.pa_action_history_', suffix='.tmp', dir=dest)
    temporary = Path(temp_path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(content, out, indent=2)
        os.replace(temporary, name)
        name.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)


def run_assessment_action_menu(
    actions_factory: Callable[[set[str]], list[AssessmentAction]],
    session_path: Path,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
    max_selections: int = 40,
    after_action: Callable[[AssessmentAction, dict[str, Any], Any, list[AssessmentAction]], Any] | None = None,
) -> list[dict[str, Any]]:
    """Allow successive supported actions until explicit finish.

    Each non-repeatable family is removed after selection. Repeatable review
    workflows (web inputs / module review) remain available for subsequent
    distinct candidates. All execution authorization is inside the handlers;
    selecting a menu entry alone never grants it.
    """
    if not 1 <= max_selections <= 200:
        raise ValueError("Invalid selection limit")
    done: set[str] = set()
    history: list[dict[str, Any]] = []
    suggested_key: str | None = None
    output_fn("\n[ASSESSMENT] Interactive testing menu — choose as many supported actions as needed")
    output_fn("[i] 0 = finish assessment and generate report. Each active test has its own authorization.")
    for _ in range(max_selections):
        actions = [a for a in actions_factory(set(done))
                   if a.repeatable or a.key not in done]
        unique = {a.key for a in actions}
        if len(unique) != len(actions):
            raise ValueError("Duplicate assessment action keys")
        if not actions:
            output_fn("[assessment] No further supported actions are available. Generating report.")
            break
        output_fn("\n[AVAILABLE ACTIONS]")
        last_category = None
        for number, action in enumerate(actions, 1):
            if action.category != last_category:
                output_fn("  " + action.category.upper())
                last_category = action.category
            highlight = ' [RECOMMENDED NEXT]' if action.key == suggested_key else ''
            output_fn(f"    [{number}] {action.title}{highlight}")
            if action.detail:
                output_fn("        " + action.detail)
        selected = input_fn("Choose next action (0=finish/report): ").strip()
        if selected == "0" or selected == "":
            output_fn("[assessment] Assessment actions finished by operator.")
            break
        if not selected.isascii() or not selected.isdecimal() or not 1 <= int(selected) <= len(actions):
            output_fn("[i] Enter a displayed action number or 0 to finish.")
            continue
        action = actions[int(selected)-1]
        output_fn("[selected] " + action.title)
        event: dict[str, Any] = {"action_key": action.key, "category": action.category,
                                 "selected_at": _now()}
        result = None
        try:
            result = action.run()
            event.update(_result_summary(result))
        except Exception as error:  # One failing adapter must not discard other assessment options.
            event.update({"outcomes": {"ERROR": 1}, "record_count": 0, "error_type": type(error).__name__})
            output_fn("[!] Action stopped safely: " + type(error).__name__ + ": " + str(error))
        if not action.repeatable:
            done.add(action.key)
        event["finished_at"] = _now()
        history.append(event)
        _save_history(session_path, history)
        if after_action is not None:
            try:
                remaining = [candidate for candidate in actions_factory(set(done))
                             if candidate.repeatable or candidate.key not in done]
                advice = after_action(action, dict(event), result, remaining)
                if isinstance(advice, dict):
                    candidate_key = advice.get('action_id')
                    suggested_key = candidate_key if any(x.key == candidate_key for x in remaining) else None
            except Exception as error:
                output_fn('[!] Closed-loop evidence update unavailable: ' + type(error).__name__)
        output_fn("[assessment] Action finished. You may choose another action or generate the report.")
    else:
        output_fn("[assessment] Interaction limit reached. Generating report.")
    return history
