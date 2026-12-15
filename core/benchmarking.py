"""Offline evaluation of PenAssist reports against separately declared ground truth.

This never scans or contacts targets. Precision/recall have no meaning until the
operator supplies independently verified, labeled conditions.
"""
from __future__ import annotations
from urllib.parse import urlsplit
from typing import Any


def _results(report: dict) -> list[dict]:
    out: list[dict] = []
    for scan in report.get("scans", []) or []:
        out += list(scan.get("web_attack_results") or [])
        out += list((scan.get("replanning") or {}).get("results") or [])
    # A replanning web action appears in both collections. Do not count twice.
    dedup = {}
    for item in out:
        key = (item.get("id"), item.get("kind"), item.get("url"), item.get("port"),
               item.get("parameter"), item.get("timestamp"))
        dedup[key] = item
    return list(dedup.values())


def _matches(case: dict, result: dict) -> bool:
    if case.get("kind") != result.get("kind"):
        return False
    if "parameter" in case and case["parameter"] != result.get("parameter"):
        return False
    if "url_path" in case:
        if urlsplit(result.get("url", "")).path != case["url_path"]:
            return False
    if "port" in case:
        port = result.get("port")
        if port is None and result.get("url"):
            parsed = urlsplit(result["url"])
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if str(case["port"]) != str(port):
            return False
    return True


def evaluate_report(report: dict, ground_truth: dict) -> dict:
    """Evaluate bounded tool findings, never infer truth from scanner matches.

    Ground truth case schema:
      {id, kind, expected_positive:boolean, positive_findings:[...],
       optional port, url_path, parameter}
    A case without an executed test is UNTESTED (not a true negative).
    """
    cases = ground_truth.get("cases", [])
    if not cases or not isinstance(cases, list):
        raise ValueError("An independently labeled non-empty ground-truth cases list is required")
    seen_ids = set()
    actual = _results(report)
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0, "UNTESTED": 0, "INCONCLUSIVE": 0}
    details = []
    for case in cases:
        cid = case.get("id")
        if not cid or cid in seen_ids or not isinstance(case.get("expected_positive"), bool):
            raise ValueError("Each case needs a unique id and boolean expected_positive")
        seen_ids.add(cid)
        options = [r for r in actual if _matches(case, r)]
        tested = [r for r in options if r.get("status") == "COMPLETED"]
        positive_labels = set(case.get("positive_findings") or [])
        # Require an explicit allowed finding definition. Prevent accidental
        # optimistic matching to a generic COMPLETED result.
        if not positive_labels:
            raise ValueError("Each case must list its positive_findings")
        detected = any(str(r.get("finding")) in positive_labels for r in tested)
        if detected:
            classification = "TP" if case["expected_positive"] else "FP"
        elif tested:
            classification = "FN" if case["expected_positive"] else "TN"
        elif options:
            classification = "INCONCLUSIVE"
        else:
            classification = "UNTESTED"
        counts[classification] += 1
        details.append({"id": cid, "kind": case["kind"], "classification": classification,
                        "executed": bool(tested), "ground_truth_positive": case["expected_positive"]})
    denominators = {
        "precision": counts["TP"] + counts["FP"],
        "recall": counts["TP"] + counts["FN"],
        "tested_case_coverage": len(cases),
    }
    return {
        "label_set": ground_truth.get("name", "operator-supplied"),
        "counts": counts,
        "precision_on_labeled_executed_cases": round(counts["TP"] / denominators["precision"], 4) if denominators["precision"] else None,
        "recall_on_labeled_executed_cases": round(counts["TP"] / denominators["recall"], 4) if denominators["recall"] else None,
        "tested_case_coverage": round((counts["TP"]+counts["FP"]+counts["FN"]+counts["TN"])/len(cases),4),
        "cases": details,
        "limitations": ["Metrics depend on independently accurate labels", "UNTESTED is never counted as true negative", "A detected HTML reflection is not confirmation of JavaScript execution", "These metrics do not measure successful penetration or security impact"],
    }
