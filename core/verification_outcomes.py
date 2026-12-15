"""One place to classify execution outcomes, separate from vulnerability claims."""
from __future__ import annotations


def verification_label(result: dict) -> str:
    status = str(result.get("status", "")).upper()
    finding = str(result.get("finding", "")).upper()
    if status == "DENIED":
        return "NOT_EXECUTED_DENIED"
    if status in ("BLOCKED", "UNAVAILABLE"):
        return "NOT_EXECUTED_BLOCKED"
    if status in ("ERROR", "CHECK_ERROR", "INCOMPLETE_TIMEOUT"):
        return "EXECUTION_INCOMPLETE"
    if status == "INCONCLUSIVE" or finding in ("NOT_VERIFIED", "SMB_SIGNING_UNDETERMINED"):
        return "INCONCLUSIVE"
    # The meaning is intentionally narrow: a pattern match is NOT a usable key,
    # HTML reflection is NOT browser JavaScript execution, and banners are not exploits.
    labels = {
        "SQLI_CONFIRMED_BY_TOOL": "TOOL_CONFIRMED_SQLI",
        "HTML_REFLECTION_CONFIRMED": "HTML_REFLECTION_ONLY",
        "SECRET_PATTERN_CONFIRMED": "SECRET_PATTERN_ONLY",
        "HTTP_STATUS_EXPOSURE_CONFIRMED": "CONFIRMED_INFORMATION_EXPOSURE",
        "SMB_SIGNING_NOT_REQUIRED": "CONFIGURATION_OBSERVED",
        "SMB_SIGNING_REQUIRED": "WEAKNESS_NOT_OBSERVED",
        "NOT_ACCESSIBLE": "EXPOSURE_NOT_OBSERVED",
        "NO_FINDING": "NO_FINDING",
    }
    return labels.get(finding, "OBSERVATION_ONLY") if status == "COMPLETED" else "INCONCLUSIVE"


def diagnostic_metrics(trace: list[dict], results: list[dict], candidate_count: int) -> dict:
    """Operational metrics; not claims of attack success or accuracy."""
    verified = [r for r in results if r.get("status") == "COMPLETED"]
    distinct = {(r.get("kind"), r.get("port", 0)) for r in verified}
    chosen = [e for e in trace if e.get("event") in ("EXECUTED", "HUMAN_DENIED", "EXECUTION_BLOCKED")]
    ids = [e.get("proposed_id") for e in chosen]
    # Duplicate scanner banners should not be counted as repeated progress.
    signatures = [(r.get("kind"), r.get("port", 0), r.get("finding")) for r in verified]
    unique_signatures = set(signatures)
    return {
        "candidate_count": candidate_count,
        "completed_actions": len(verified),
        "denied_actions": sum(r.get("status") == "DENIED" for r in results),
        "inconclusive_or_failed": sum(r.get("status") in ("INCONCLUSIVE", "ERROR", "CHECK_ERROR", "INCOMPLETE_TIMEOUT", "BLOCKED") for r in results),
        "verified_families_or_ports": len(distinct),
        "distinct_observed_outcomes": len(unique_signatures),
        "duplicate_observed_outcomes": len(signatures) - len(unique_signatures),
        "unique_action_ratio": round(len(set(ids)) / len(ids), 3) if ids else None,
        "second_decision_used_feedback": bool(len(trace) >= 2 and any(e.get("prior_outcomes") for e in trace[1:])),
        "warning": "Operational indicators only; precision/recall require independent ground truth",
    }
