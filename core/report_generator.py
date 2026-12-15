import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from core.layman_explanations import finding_explanation, action_explanation
from core.report_theme import render_report_shell


class ReportGenerator:
    """
    Combined HTML/JSON report for the validation-first PenAssist pipeline.

    Report sections:
      - host discovery
      - Nmap reconnaissance
      - Nuclei matched findings
      - safe NSE observations
      - OpenAI assessment
      - possible attack/test paths
      - optional AI Nmap follow-up
    """

    def generate(
        self,
        session: Any,
        requested_target: str,
        discovery_record: dict[str, Any] | None,
        scan_records: list[dict[str, Any]],
    ) -> dict[str, Path]:
        report_directory = (
            Path(session.session_path)
            / "reports"
        )

        report_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        data = self._build_data(
            session=session,
            requested_target=requested_target,
            discovery_record=discovery_record,
            scan_records=scan_records,
        )

        json_path = (
            report_directory
            / "report.json"
        )

        html_path = (
            report_directory
            / "report.html"
        )

        json_path.write_text(
            json.dumps(
                data,
                indent=2,
                ensure_ascii=False,
                default=str,
            ),
            encoding="utf-8",
        )

        html_path.write_text(
            self._render_html(
                data
            ),
            encoding="utf-8",
        )

        return {
            "json": json_path,
            "html": html_path,
        }

    def _build_data(
        self,
        session: Any,
        requested_target: str,
        discovery_record: dict[str, Any] | None,
        scan_records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        discovery = (
            self._serialize_discovery(
                discovery_record
            )
            if discovery_record
            else None
        )

        scans = [
            self._serialize_scan(
                record
            )
            for record
            in scan_records
        ]

        total_open_ports = sum(
            scan["summary"]["open_ports"]
            for scan in scans
        )

        validation_records = sum(
            scan["validation"]["finding_count"]
            for scan in scans
        )

        matched_findings = sum(
            scan["validation"]["matched_count"]
            for scan in scans
        )

        observations = sum(
            scan["validation"]["observed_count"]
            for scan in scans
        )

        no_findings = sum(
            scan["validation"]["no_finding_count"]
            for scan in scans
        )

        validation_errors = sum(
            scan["validation"]["error_count"]
            for scan in scans
        )

        nuclei_matches = sum(
            scan["validation"]["nuclei_matched_count"]
            for scan in scans
        )

        proxy_checks = sum(
            scan["validation"]["proxy_checks"]
            for scan in scans
        )

        ai_assessments = sum(
            1
            for scan in scans
            if scan.get(
                "ai_reasoning"
            )
        )

        controlled_followups = sum(
            1 for scan in scans
            for item in scan.get("controlled_followups", [])
            if item and item.get("status") == "completed"
        )
        metasploit_checks = sum(
            1 for scan in scans
            for item in scan.get("metasploit_results", [])
            if item and item.get("status") == "completed"
        )

        web_tests = [entry for scan in scans for entry in scan.get("web_attack_results", [])]
        demo_proofs = [entry for scan in scans for entry in scan.get("demo_exploitation_results", [])]
        return {
            "report_information": {
                "title": (
                    "PenAssist Security Assessment Report"
                ),
                "framework": "PenAssist",
                "version": "2.3-enhanced-dvwa-demo",
                "pipeline": (
                    "Nmap -> Validation -> AI Replanning -> Exploit Candidates (Metasploit + DVWA) -> Human-Supervised Results"
                ),
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
            },

            "session": {
                "session_id": str(
                    getattr(
                        session,
                        "session_id",
                        "unknown",
                    )
                ),
                "requested_target": requested_target,
                "session_path": str(
                    getattr(
                        session,
                        "session_path",
                        "",
                    )
                ),
                "status": str(
                    getattr(
                        session,
                        "status",
                        "unknown",
                    )
                ),
                "started_at": self._value(
                    getattr(
                        session,
                        "started_at",
                        None,
                    )
                ),
            },

            "summary": {
                "live_hosts": (
                    len(
                        discovery.get(
                            "live_hosts",
                            [],
                        )
                    )
                    if discovery
                    else len(scans)
                ),
                "hosts_scanned": len(scans),
                "open_ports": total_open_ports,
                "validation_records": validation_records,
                "matched_findings": matched_findings,
                "observations": observations,
                "no_findings": no_findings,
                "validation_errors": validation_errors,
                "nuclei_matches": nuclei_matches,
                "proxy_checks": proxy_checks,
                "ai_assessments_completed": ai_assessments,
                "controlled_followups_completed": controlled_followups,
                "metasploit_checks_completed": metasploit_checks,
                "web_checks_completed": sum(x.get("status") == "COMPLETED" for x in web_tests),
                "cross_service_checks_completed": sum(r.get("status") == "COMPLETED"
                    for scan in scans for r in (scan.get("replanning") or {}).get("results", [])
                    if r.get("kind") not in ("SQLI", "HTML_REFLECTION", "APACHE_STATUS_VERIFY")),
                "ai_replanning_decisions": sum(len(scan.get("replanning", {}).get("trace", [])) for scan in scans if scan.get("replanning")),
                "confirmed_sqli": sum(x.get("finding") == "SQLI_CONFIRMED_BY_TOOL" for x in web_tests),
                "confirmed_html_reflection": sum(x.get("finding") == "HTML_REFLECTION_CONFIRMED" for x in web_tests),
                "demo_exploitation_checks": len(demo_proofs),
                "demo_command_execution_confirmed": sum(x.get("finding") == "COMMAND_EXECUTION_DEMONSTRATED" for x in demo_proofs),
            },

            "discovery": discovery,
            "scans": scans,
        }

    def _serialize_discovery(
        self,
        record: dict[str, Any],
    ) -> dict[str, Any]:
        command = record["command"]

        return {
            "target": str(
                getattr(
                    command,
                    "target",
                    "",
                )
            ),
            "command": " ".join(
                str(value)
                for value
                in record.get(
                    "command_preview",
                    [],
                )
            ),
            "verification": self._serialize_verification(
                record.get(
                    "verification_result"
                )
            ),
            "risk_analysis": self._serialize_risk(
                record.get(
                    "risk_result"
                )
            ),
            "execution": self._serialize_execution(
                record.get(
                    "execution_result"
                )
            ),
            "live_hosts": list(
                record.get(
                    "live_hosts",
                    [],
                )
            ),
        }

    def _serialize_scan(
        self,
        record: dict[str, Any],
    ) -> dict[str, Any]:
        command = record["command"]
        execution = record["execution_result"]

        parsed_output = (
            getattr(
                execution,
                "parsed_output",
                {},
            )
            or {}
        )

        services = self._extract_services(
            parsed_output
        )

        return {
            "target": record.get(
                "target",
                getattr(
                    command,
                    "target",
                    "",
                ),
            ),

            "command": {
                "tool": getattr(
                    command,
                    "tool_name",
                    "",
                ),
                "phase": getattr(
                    command,
                    "phase",
                    "",
                ),
                "purpose": getattr(
                    command,
                    "purpose",
                    "",
                ),
                "generated_by": getattr(
                    command,
                    "generated_by",
                    "",
                ),
                "arguments": list(
                    getattr(
                        command,
                        "arguments",
                        [],
                    )
                    or []
                ),
                "full_command": " ".join(
                    str(value)
                    for value
                    in record.get(
                        "command_preview",
                        [],
                    )
                ),
            },

            "verification": self._serialize_verification(
                record.get(
                    "verification_result"
                )
            ),

            "risk_analysis": self._serialize_risk(
                record.get(
                    "risk_result"
                )
            ),

            "execution": self._serialize_execution(
                execution
            ),

            "summary": {
                "open_ports": len(
                    services
                ),
                "services": services,
            },

            "scan_results": parsed_output,

            "validation": self._serialize_validation(
                record.get(
                    "validation_result"
                )
            ),

            "ai_reasoning": self._serialize_ai(
                record.get(
                    "ai_result"
                )
            ),

            "ai_error": record.get(
                "ai_error"
            ),

            "ai_followup": self._serialize_ai_followup(
                record.get(
                    "ai_followup"
                )
            ),

            "controlled_followup": self._serialize_controlled_followup(
                record.get("controlled_followup")
            ),
            "controlled_followups": [
                self._serialize_controlled_followup(item)
                for item in (record.get("controlled_followups") or [])
            ],
            "metasploit_results": [
                dict(item) for item in (record.get("metasploit_results") or [])
            ],
            "metasploit_exploit_review": record.get("metasploit_exploit_review"),
            "web_target": record.get("web_target"),
            "attack_surface": record.get("attack_surface"),
            "web_attack_results": list(record.get("web_attack_results") or []),
            "replanning": record.get("replanning"),
            "demo_exploitation_results": [dict(r) for r in (record.get("demo_exploitation_results") or [])],
            "assessment_action_history": [dict(r) for r in (record.get("assessment_action_history") or [])],
            "closed_loop_assessment": record.get("closed_loop_assessment"),
            "dvwa_exploit_catalog": [dict(r) for r in (record.get("dvwa_exploit_catalog") or [])],
            "exploitation_catalog": [dict(r) for r in (record.get("exploitation_catalog") or [])],
        }

    def _serialize_validation(
        self,
        result: Any,
    ) -> dict[str, Any]:
        if result is None:
            return {
                "checks_run": 0,
                "nuclei_targets": 0,
                "nse_checks": 0,
                "proxy_checks": 0,
                "finding_count": 0,
                "matched_count": 0,
                "observed_count": 0,
                "no_finding_count": 0,
                "error_count": 0,
                "nuclei_matched_count": 0,
                "nse_observed_count": 0,
                "proxy_record_count": 0,
                "errors": [
                    "No validation result."
                ],
                "raw_files": [],
                "findings": [],
            }

        findings = []

        for finding in (
            getattr(
                result,
                "findings",
                [],
            )
            or []
        ):
            findings.append(
                {
                    "source": str(
                        getattr(
                            finding,
                            "source",
                            "",
                        )
                    ),
                    "host": str(
                        getattr(
                            finding,
                            "host",
                            "",
                        )
                    ),
                    "port": self._value(
                        getattr(
                            finding,
                            "port",
                            None,
                        )
                    ),
                    "protocol": str(
                        getattr(
                            finding,
                            "protocol",
                            "",
                        )
                    ),
                    "service": str(
                        getattr(
                            finding,
                            "service",
                            "",
                        )
                    ),
                    "check_id": str(
                        getattr(
                            finding,
                            "check_id",
                            "",
                        )
                    ),
                    "name": str(
                        getattr(
                            finding,
                            "name",
                            "",
                        )
                    ),
                    "severity": str(
                        getattr(
                            finding,
                            "severity",
                            "unknown",
                        )
                    ),
                    "status": str(
                        getattr(
                            finding,
                            "status",
                            "",
                        )
                    ),
                    "confidence": str(
                        getattr(
                            finding,
                            "confidence",
                            "",
                        )
                    ),
                    "evidence": list(
                        getattr(
                            finding,
                            "evidence",
                            [],
                        )
                        or []
                    ),
                    "cve_ids": list(
                        getattr(
                            finding,
                            "cve_ids",
                            [],
                        )
                        or []
                    ),
                    "tags": list(
                        getattr(
                            finding,
                            "tags",
                            [],
                        )
                        or []
                    ),
                    "matched_at": self._value(
                        getattr(
                            finding,
                            "matched_at",
                            None,
                        )
                    ),
                    "matcher_name": self._value(
                        getattr(
                            finding,
                            "matcher_name",
                            None,
                        )
                    ),
                    "reference": list(
                        getattr(
                            finding,
                            "reference",
                            [],
                        )
                        or []
                    ),
                }
            )

        return {
            "checks_run": int(
                getattr(
                    result,
                    "checks_run",
                    0,
                )
            ),
            "nuclei_targets": int(
                getattr(
                    result,
                    "nuclei_targets",
                    0,
                )
            ),
            "nse_checks": int(
                getattr(
                    result,
                    "nse_checks",
                    0,
                )
            ),
            "proxy_checks": int(
                getattr(
                    result,
                    "proxy_checks",
                    0,
                )
            ),
            "finding_count": len(
                findings
            ),
            "matched_count": sum(
                1
                for finding in findings
                if finding["status"] == "MATCHED"
            ),
            "observed_count": sum(
                1
                for finding in findings
                if finding["status"] == "OBSERVED"
            ),
            "no_finding_count": sum(
                1
                for finding in findings
                if finding["status"] == "NO_FINDING"
            ),
            "error_count": sum(
                1
                for finding in findings
                if finding["status"] == "ERROR"
            ),
            "nuclei_matched_count": sum(
                1
                for finding in findings
                if (
                    finding["source"] == "nuclei"
                    and finding["status"] == "MATCHED"
                )
            ),
            "nse_observed_count": sum(
                1
                for finding in findings
                if (
                    finding["source"] == "nse"
                    and finding["status"] == "OBSERVED"
                )
            ),
            "proxy_record_count": sum(
                1
                for finding in findings
                if finding["source"] == "proxy"
            ),
            "errors": [
                str(error)
                for error
                in (
                    getattr(
                        result,
                        "errors",
                        [],
                    )
                    or []
                )
            ],
            "raw_files": [
                str(value)
                for value
                in (
                    getattr(
                        result,
                        "raw_files",
                        [],
                    )
                    or []
                )
            ],
            "findings": findings,
        }

    def _serialize_ai(
        self,
        result: Any,
    ) -> dict[str, Any] | None:
        if result is None:
            return None

        action = result.recommended_action

        return {
            "assessment_summary": (
                result.assessment_summary
            ),
            "prioritized_findings": list(
                result.prioritized_findings
            ),
            "attack_hypotheses": [
                {
                    "title": item.title,
                    "port": item.port,
                    "service": item.service,
                    "category": item.category,
                    "description": item.description,
                    "evidence": list(
                        item.evidence
                    ),
                    "suggested_tools": list(
                        item.suggested_tools
                    ),
                    "validation_goal": item.validation_goal,
                    "confidence": item.confidence,
                    "risk": item.risk,
                }
                for item
                in result.attack_hypotheses
            ],
            "recommended_action": {
                "action": action.action,
                "tool": action.tool,
                "arguments": list(
                    action.arguments
                ),
                "purpose": action.purpose,
                "rationale": action.rationale,
                "confidence": action.confidence,
            },
            "limitations": list(
                result.limitations
            ),
        }

    def _serialize_controlled_followup(
        self,
        followup: Any,
    ) -> dict[str, Any] | None:
        if not followup:
            return None

        data: dict[str, Any] = {
            "status": followup.get(
                "status"
            ),
            "reason": followup.get(
                "reason"
            ),
            "hypothesis_index": followup.get(
                "hypothesis_index"
            ),
            "hypothesis_title": followup.get(
                "hypothesis_title"
            ),
            "action_id": followup.get(
                "action_id"
            ),
            "tool": followup.get(
                "tool"
            ),
            "command": " ".join(
                str(value)
                for value in followup.get(
                    "command_preview",
                    [],
                )
            ),
        }

        action = followup.get(
            "action"
        )

        if action is not None:
            data.update(
                {
                    "action_id": getattr(
                        action,
                        "action_id",
                        data.get(
                            "action_id"
                        ),
                    ),
                    "action_label": getattr(
                        action,
                        "label",
                        None,
                    ),
                    "tool": getattr(
                        action,
                        "tool_name",
                        data.get(
                            "tool"
                        ),
                    ),
                    "target": getattr(
                        action,
                        "target",
                        None,
                    ),
                    "port": getattr(
                        action,
                        "port",
                        None,
                    ),
                    "service": getattr(
                        action,
                        "service",
                        None,
                    ),
                    "purpose": getattr(
                        action,
                        "purpose",
                        None,
                    ),
                }
            )

        verification = followup.get(
            "verification_result"
        )

        if verification is not None:
            data["verification"] = {
                "approved": bool(
                    getattr(
                        verification,
                        "approved",
                        False,
                    )
                ),
                "issues": [
                    {
                        "rule_id": str(
                            getattr(
                                issue,
                                "rule_id",
                                "",
                            )
                        ),
                        "severity": str(
                            getattr(
                                issue,
                                "severity",
                                "",
                            )
                        ),
                        "message": str(
                            getattr(
                                issue,
                                "message",
                                "",
                            )
                        ),
                    }
                    for issue in (
                        getattr(
                            verification,
                            "issues",
                            [],
                        )
                        or []
                    )
                ],
            }

        risk = followup.get(
            "risk_result"
        )

        if risk is not None:
            data["risk_analysis"] = {
                "score": getattr(
                    risk,
                    "score",
                    None,
                ),
                "level": str(
                    getattr(
                        risk,
                        "level",
                        "UNKNOWN",
                    )
                ),
                "decision": str(
                    getattr(
                        risk,
                        "decision",
                        "unknown",
                    )
                ),
                "factors": [
                    {
                        "factor_id": str(
                            getattr(
                                factor,
                                "factor_id",
                                "",
                            )
                        ),
                        "category": str(
                            getattr(
                                factor,
                                "category",
                                "",
                            )
                        ),
                        "description": str(
                            getattr(
                                factor,
                                "description",
                                "",
                            )
                        ),
                        "score": getattr(
                            factor,
                            "score",
                            0,
                        ),
                    }
                    for factor in (
                        getattr(
                            risk,
                            "factors",
                            [],
                        )
                        or []
                    )
                ],
            }

        execution = followup.get(
            "execution_result"
        )

        if execution is not None:
            data["execution"] = {
                "success": bool(
                    getattr(
                        execution,
                        "success",
                        False,
                    )
                ),
                "return_code": getattr(
                    execution,
                    "return_code",
                    None,
                ),
                "output_file": self._value(
                    getattr(
                        execution,
                        "output_file",
                        None,
                    )
                ),
                "stdout_excerpt": str(
                    getattr(
                        execution,
                        "stdout_excerpt",
                        "",
                    )
                    or ""
                ),
                "stderr_excerpt": str(
                    getattr(
                        execution,
                        "stderr_excerpt",
                        "",
                    )
                    or ""
                ),
                "error": self._value(
                    getattr(
                        execution,
                        "error",
                        None,
                    )
                ),
            }

        return data

    def _serialize_ai_followup(
        self,
        followup: Any,
    ) -> dict[str, Any] | None:
        if not followup:
            return None

        data = {
            "status": followup.get(
                "status"
            ),
            "reason": followup.get(
                "reason"
            ),
            "command": " ".join(
                str(value)
                for value
                in followup.get(
                    "command_preview",
                    [],
                )
            ),
        }

        if followup.get(
            "verification_result"
        ):
            data["verification"] = (
                self._serialize_verification(
                    followup[
                        "verification_result"
                    ]
                )
            )

        if followup.get(
            "risk_result"
        ):
            data["risk_analysis"] = (
                self._serialize_risk(
                    followup[
                        "risk_result"
                    ]
                )
            )

        if followup.get(
            "execution_result"
        ):
            data["execution"] = (
                self._serialize_execution(
                    followup[
                        "execution_result"
                    ]
                )
            )

        return data

    def _serialize_verification(
        self,
        verification: Any,
    ) -> dict[str, Any]:
        if verification is None:
            return {
                "approved": False,
                "issues": [],
            }

        return {
            "approved": bool(
                getattr(
                    verification,
                    "approved",
                    False,
                )
            ),
            "issues": [
                {
                    "rule_id": str(
                        getattr(
                            issue,
                            "rule_id",
                            "",
                        )
                    ),
                    "severity": str(
                        getattr(
                            issue,
                            "severity",
                            "",
                        )
                    ),
                    "stage": str(
                        getattr(
                            issue,
                            "stage",
                            "",
                        )
                    ),
                    "message": str(
                        getattr(
                            issue,
                            "message",
                            "",
                        )
                    ),
                }
                for issue
                in (
                    getattr(
                        verification,
                        "issues",
                        [],
                    )
                    or []
                )
            ],
        }

    def _serialize_risk(
        self,
        risk: Any,
    ) -> dict[str, Any]:
        if risk is None:
            return {
                "score": None,
                "level": "UNKNOWN",
                "decision": "unknown",
                "factors": [],
            }

        return {
            "score": self._value(
                getattr(
                    risk,
                    "score",
                    None,
                )
            ),
            "level": str(
                getattr(
                    risk,
                    "level",
                    "UNKNOWN",
                )
            ),
            "decision": str(
                getattr(
                    risk,
                    "decision",
                    "unknown",
                )
            ),
            "factors": [
                {
                    "factor_id": str(
                        getattr(
                            factor,
                            "factor_id",
                            "",
                        )
                    ),
                    "category": str(
                        getattr(
                            factor,
                            "category",
                            "",
                        )
                    ),
                    "description": str(
                        getattr(
                            factor,
                            "description",
                            "",
                        )
                    ),
                    "score": self._value(
                        getattr(
                            factor,
                            "score",
                            0,
                        )
                    ),
                }
                for factor
                in (
                    getattr(
                        risk,
                        "factors",
                        [],
                    )
                    or []
                )
            ],
        }

    def _serialize_execution(
        self,
        execution: Any,
    ) -> dict[str, Any]:
        if execution is None:
            return {
                "success": False,
                "error": "No execution result",
            }

        return {
            "success": bool(
                getattr(
                    execution,
                    "success",
                    False,
                )
            ),
            "error": self._value(
                getattr(
                    execution,
                    "error",
                    None,
                )
            ),
            "return_code": self._value(
                getattr(
                    execution,
                    "return_code",
                    None,
                )
            ),
            "raw_output_file": self._value(
                getattr(
                    execution,
                    "raw_output_file",
                    None,
                )
            ),
            "parsed_output_file": self._value(
                getattr(
                    execution,
                    "parsed_output_file",
                    None,
                )
            ),
        }

    def _extract_services(
        self,
        parsed_output: dict[str, Any],
    ) -> list[dict[str, Any]]:
        services = []

        for host in (
            parsed_output.get(
                "hosts",
                [],
            )
            or []
        ):
            for port in (
                host.get(
                    "open_ports",
                    [],
                )
                or []
            ):
                services.append(
                    {
                        "port": port.get(
                            "port"
                        ),
                        "protocol": port.get(
                            "protocol",
                            "tcp",
                        ),
                        "state": port.get(
                            "state",
                            "open",
                        ),
                        "service": port.get(
                            "service"
                        ),
                        "product": port.get(
                            "product"
                        ),
                        "version": port.get(
                            "version"
                        ),
                    }
                )

        return services

    def _render_html(
        self,
        data: dict[str, Any],
    ) -> str:
        scans_html = "".join(self._render_scan(scan) for scan in data["scans"])
        discovery_html = (self._render_discovery(data["discovery"])
                          if data["discovery"] else
                          "<div class='card'><h2>Host Discovery</h2><p>Not required for a single-IP target.</p></div>")
        return render_report_shell(data, discovery_html, scans_html)

    def _render_discovery(
        self,
        discovery: dict[str, Any],
    ) -> str:
        rows = "".join(
            (
                "<tr>"
                f"<td>{index}</td>"
                f"<td>{self._escape(host)}</td>"
                "<td>UP</td>"
                "</tr>"
            )
            for index, host
            in enumerate(
                discovery.get(
                    "live_hosts",
                    [],
                ),
                start=1,
            )
        )

        if not rows:
            rows = (
                "<tr><td colspan='3'>"
                "No live hosts discovered."
                "</td></tr>"
            )

        return f"""
<div class="card">
<h2>Host Discovery</h2>
<p><strong>Command:</strong>
<code>{self._escape(discovery.get("command"))}</code></p>
<div class="table-wrap">
<table>
<thead><tr><th>#</th><th>Host</th><th>Status</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</div>
</div>
"""

    def _render_scan(
        self,
        scan: dict[str, Any],
    ) -> str:
        services = "".join(
            f"""
<tr>
<td>{self._escape(item.get("port"))}/{self._escape(item.get("protocol"))}</td>
<td>{self._escape(item.get("service"))}</td>
<td>{self._escape(item.get("product"))}</td>
<td>{self._escape(item.get("version"))}</td>
</tr>
"""
            for item in (
                scan["summary"].get(
                    "services",
                    [],
                )
            )
        )

        if not services:
            services = (
                "<tr><td colspan='4'>"
                "No open services recorded."
                "</td></tr>"
            )

        validation = scan["validation"]

        finding_rows = "".join(
            f"""
<tr>
<td>{self._escape(item.get("source"))}</td>
<td>{self._escape(item.get("port"))}</td>
<td>{self._escape(item.get("service"))}</td>
<td>{self._escape(item.get("check_id"))}</td>
<td>{self._escape(item.get("name"))}</td>
<td>{self._render_evidence(item.get("evidence") or [])}</td>
<td>{self._escape(item.get("severity"))}</td>
<td>{self._escape(", ".join(item.get("cve_ids") or []))}</td>
<td>{self._escape(item.get("status"))}</td>
<td>{self._escape(item.get("confidence"))}</td>
</tr>
"""
            for item in validation.get(
                "findings",
                [],
            )
        )

        if not finding_rows:
            finding_rows = (
                "<tr><td colspan='10'>"
                "No Nuclei matches or NSE observations were returned."
                "</td></tr>"
            )

        error_html = "".join(
            f"<p class='warning'>Warning: {self._escape(error)}</p>"
            for error in validation.get(
                "errors",
                [],
            )
        )

        return f"""
<div class="card">
<h2>Host: {self._escape(scan["target"])}</h2>

<h3>Nmap Reconnaissance</h3>
<p><strong>Command:</strong>
<code>{self._escape(scan["command"]["full_command"])}</code></p>

<div class="table-wrap">
<table>
<thead>
<tr>
<th>Port</th>
<th>Service</th>
<th>Product</th>
<th>Version</th>
</tr>
</thead>
<tbody>{services}</tbody>
</table>
</div>

<h3>Validation Engine</h3>
<p>
Checks run: {validation["checks_run"]} |
Nuclei targets: {validation["nuclei_targets"]} |
Safe NSE checks: {validation["nse_checks"]} |
Proxy checks: {validation["proxy_checks"]} |
Records: {validation["finding_count"]} |
MATCHED: {validation["matched_count"]} |
OBSERVED: {validation["observed_count"]} |
NO_FINDING: {validation["no_finding_count"]} |
ERROR: {validation["error_count"]}
</p>

{error_html}

<div class="table-wrap">
<table>
<thead>
<tr>
<th>Source</th>
<th>Port</th>
<th>Service</th>
<th>Check ID</th>
<th>Finding / Observation</th>
<th>Evidence</th>
<th>Severity</th>
<th>CVE</th>
<th>Status</th>
<th>Confidence</th>
</tr>
</thead>
<tbody>{finding_rows}</tbody>
</table>
</div>

{self._render_final_technical_summary(scan)}
{self._render_ai(scan)}
{self._render_friendly_findings(scan)}
{self._render_controlled_followups(scan.get("controlled_followups") or ([scan.get("controlled_followup")] if scan.get("controlled_followup") else []))}
{self._render_metasploit(scan.get("metasploit_results") or [])}
{self._render_msf_exploit_review(scan.get("metasploit_exploit_review"))}
{self._render_web_attacks(scan)}
{self._render_replanning(scan.get("replanning"))}
{self._render_general_exploitation_catalog(scan.get("exploitation_catalog") or [])}
{self._render_assessment_action_history(scan.get("assessment_action_history") or [])}
{self._render_closed_loop_assessment(scan.get("closed_loop_assessment"))}
{self._render_dvwa_exploit_catalog(scan.get("dvwa_exploit_catalog") or []) if any(x.get("eligible") for x in (scan.get("dvwa_exploit_catalog") or [])) else []}
{self._render_dvwa_demo(scan.get("demo_exploitation_results") or [])}

</div>
"""

    def _render_final_technical_summary(self, scan: dict[str, Any]) -> str:
        """Deterministic post-test synthesis, not a second unverified AI opinion."""
        web = scan.get("web_attack_results") or []
        demo = scan.get("demo_exploitation_results") or []
        verified_sqli = [r for r in web if r.get("finding") == "SQLI_CONFIRMED_BY_TOOL" and r.get("status") == "COMPLETED"]
        html = [r for r in web if r.get("finding") == "HTML_REFLECTION_CONFIRMED" and r.get("status") == "COMPLETED"]
        command = [r for r in demo if r.get("finding") == "COMMAND_EXECUTION_DEMONSTRATED" and r.get("status") == "COMPLETED"]
        notes = [f"Tool-confirmed SQL injection on {len(verified_sqli)} input(s)." if verified_sqli else "No tool-confirmed SQL injection in this session.",
                 f"Unescaped HTML reflection on {len(html)} input(s); browser JavaScript execution not tested." if html else "No confirmed HTML reflection in this session.",
                 f"A fixed, harmless command-execution marker was returned on {len(command)} DVWA lab endpoint(s)." if command else "No demonstrated command execution in this session."]
        lab_database = [r for r in demo if r.get("finding") in {"DVWA_DUMMY_HASHES_EXTRACTED", "DVWA_DATABASE_ROWS_EXTRACTED"} and r.get("status") == "COMPLETED"]
        lab_php = [r for r in demo if r.get("finding") == "PHP_UPLOAD_EXECUTION_DEMONSTRATED" and r.get("status") == "COMPLETED"]
        xss_attested = [r for r in demo if r.get("browser_confirmation") == "USER_ATTESTED_EXECUTION"]
        if lab_database:
            notes.append(f"Active DVWA SQL injection returned database rows in {len(lab_database)} lab exploit(s).")
        if lab_php:
            notes.append(f"Uploaded PHP executed and returned proof output in {len(lab_php)} lab exploit(s).")
        msf_proofs = [r for r in demo if r.get("finding") == "METASPLOIT_COMMAND_EXECUTION_DEMONSTRATED" and r.get("status") == "COMPLETED"]
        if msf_proofs:
            notes.append(f"Metasploit exploit module confirmed bounded DVWA server-side command execution in {len(msf_proofs)} lab action(s).")
        recovery_total = sum(int((r.get("password_recovery") or {}).get("recovered_count", 0)) for r in demo)
        if recovery_total:
            notes.append(f"Offline dictionary matching recovered {recovery_total} password(s) from DVWA training-user MD5 hashes.")
        if xss_attested:
            notes.append(f"Browser script execution was reported by the human operator for {len(xss_attested)} lab action(s); these are user-observed, not automatically instrumented measurements.")
        if any(x.get("status") in ("ERROR", "INCONCLUSIVE") for x in demo):
            notes.append("At least one exploitation demonstration was inconclusive or failed; inspect its evidence record.")
        return "<h3>Final Verified Overview (after testing)</h3><p>This section is based on actual execution records, not only the preliminary AI assessment.</p><ul>" + "".join("<li>" + self._escape(x) + "</li>" for x in notes) + "</ul>"

    def _render_friendly_findings(self, scan: dict[str, Any]) -> str:
        records = scan.get("validation", {}).get("findings") or []
        rows = []
        seen = set()
        for r in records:
            key = (r.get("check_id"), r.get("status"))
            if key in seen:
                continue
            seen.add(key)
            plain = finding_explanation(r.get("check_id", ""), r.get("status", ""), r.get("name", ""))
            rows.append("<tr><td>" + self._escape(r.get("check_id")) + "</td><td>" +
                        self._escape(r.get("status")) + "</td><td>" +
                        self._escape(plain["meaning"]) + "</td><td>" +
                        self._escape(plain["caution"]) + "</td></tr>")
        if not rows:
            return ""
        return "<h3>What these findings mean (plain English)</h3><p>This explanation is supplemental; the detailed scanner evidence above is retained.</p><div class='table-wrap'><table><tr><th>Check</th><th>Status</th><th>Meaning</th><th>Limits</th></tr>" + "".join(rows) + "</table></div>"

    def _render_assessment_action_history(self, entries: list[dict]) -> str:
        """Show the multi-action sequence, without saved payloads or secrets."""
        if not entries:
            return ""
        rows = []
        for i, entry in enumerate(entries, 1):
            outcomes = entry.get('outcomes') or {}
            outcome = ', '.join(f'{k}: {v}' for k, v in outcomes.items())
            rows.append('<tr><td>' + str(i) + '</td><td>'
                + self._escape(entry.get('action_key')) + '</td><td>'
                + self._escape(entry.get('category')) + '</td><td>'
                + self._escape(outcome) + '</td><td>'
                + self._escape(entry.get('finished_at')) + '</td></tr>')
        return ("<h3>Interactive Assessment — Action History</h3>"
            "<p>Each row records one operator-selected testing family or review. "
            "A selected action does not by itself establish a vulnerability; "
            "verify individual evidence records before claiming exploitation.</p>"
            "<div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>Action</th><th>Category</th><th>Outcomes</th><th>Finished (UTC)</th>"
            "</tr></thead><tbody>" + ''.join(rows) + "</tbody></table></div>")

    def _render_closed_loop_assessment(self, record: dict[str, Any] | None) -> str:
        """Expose post-exploitation evidence feedback separately from initial AI plan."""
        if not record or not record.get('events'):
            return ''
        rows = []
        for event in record.get('events', [])[:200]:
            summary = ', '.join(
                f"{x.get('profile', 'UNSPECIFIED')}: {x.get('state', '')} / {x.get('finding', '')}"
                for x in (event.get('results') or [])[:12]
            )
            decision = event.get('suggestion') or {}
            rows.append('<tr><td>' + self._escape(event.get('step')) + '</td><td>'
                + self._escape(event.get('action_id')) + '</td><td>'
                + self._escape(summary) + '</td><td>'
                + self._escape(decision.get('action_id')) + '</td><td>'
                + self._escape(decision.get('mode')) + '</td><td>'
                + self._escape(decision.get('rationale')) + '</td></tr>')
        return ("<h3>Post-Execution Evidence Feedback and Adaptive Replanning</h3>"
                "<p>Candidate actions originate in the existing locally validated registries. "
                "AI recommendations are advisory only: no new commands, modules or actions are "
                "generated or automatically executed. Confirmed, observed, unverified, denied "
                "and unsupported outcomes remain distinct.</p>"
                "<div class='table-wrap'><table><thead><tr>"
                "<th>#</th><th>Selected action</th><th>Evidence classification</th>"
                "<th>Next suggested action</th><th>Decision mode</th><th>Reason</th>"
                "</tr></thead><tbody>" + ''.join(rows) + "</tbody></table></div>")

    def _render_general_exploitation_catalog(self, catalog: list[dict]) -> str:
        """Present general evidence-based opportunities without claiming arbitrary exploit support."""
        if not catalog:
            return ("<h3>Evidence-Based Exploitation Readiness</h3>"
                    "<p>No executable exploitation proof was established from this session's evidence. "
                    "This does not establish that the target is secure. Review scope and discovery coverage.</p>")
        rows=[]
        for x in catalog:
            rows.append("<tr><td>"+self._escape(x.get("title"))+"</td><td>"+
                        self._escape(x.get("target"))+"</td><td>"+
                        self._escape(x.get("evidence_state"))+"</td><td>"+
                        self._escape(x.get("capability"))+"</td><td>"+
                        self._escape(x.get("check_status", "NOT_RUN"))+"</td><td>"+
                        self._escape(x.get("execution_status", "NOT_EXECUTED"))+"</td><td>"+
                        self._escape(x.get("why"))+"</td><td>"+
                        self._escape(x.get("expected"))+"</td></tr>")
        return ("<h3>Evidence-Based Exploitation Readiness — All Applications</h3>"
                "<p>Entries are derived from observed services, discovered web inputs or local module metadata. "
                "A discovered form is not confirmed vulnerable; module review is not exploit execution. "
                "Already-verified checks are not repeated automatically.</p>"
                "<div class='table-wrap'><table><tr><th>Candidate</th><th>Observed target</th>"
                "<th>Evidence state</th><th>Capability</th><th>Module check</th>"
                "<th>Exploit attempt</th><th>Why</th><th>Expected</th></tr>"+
                "".join(rows)+"</table></div>")

    def _render_dvwa_exploit_catalog(self, catalog: list[dict]) -> str:
        """Show which exploits were offered and the real recon evidence behind each."""
        if not catalog:
            return ""
        rows = []
        for x in catalog:
            label = "AVAILABLE" if x.get("eligible") else "NOT ELIGIBLE"
            rows.append("<tr><td>" + self._escape(x.get("number")) + "</td><td>" +
                        self._escape(x.get("title")) + "</td><td>" + self._escape(label) +
                        "</td><td>" + self._escape(x.get("evidence_state")) +
                        "</td><td>" + self._escape(x.get("recon_evidence")) +
                        "</td><td>" + self._escape(x.get("meaning")) +
                        "</td><td>" + self._escape(x.get("expected_output")) + "</td></tr>")
        return ("<h3>Reconnaissance-Based DVWA Exploit Catalog</h3>"
                "<p>Supported test cases are displayed here with availability based on actual "
                "discovered forms; previous detector results may strengthen confidence. "
                "Available does not imply vulnerable. Only individually approved tests are executed.</p>"
                "<div class='table-wrap'><table><tr><th>#</th><th>Exploit</th><th>Availability</th>"
                "<th>Evidence state</th><th>Discovery evidence</th><th>What it does</th>"
                "<th>Expected result</th></tr>" + "".join(rows) + "</table></div>")

    def _render_dvwa_demo(self, results: list[dict]) -> str:
        """Render mixed DVWA lab proofs without promoting browser-pending payloads to verified execution."""
        if not results:
            return ""
        blocks = []
        for r in results:
            explanation = action_explanation(r.get("kind", ""), r.get("finding", ""), r.get("status", ""))
            status = self._escape(r.get("status"))
            finding = self._escape(r.get("finding"))
            kind = self._escape(r.get("kind"))
            displayed = self._escape(r.get("display_command") or r.get("catalog_title") or "Selected DVWA lab action")
            preview = self._escape(r.get("input_preview") or "Scoped lab input")
            level = self._escape(r.get('security_profile') or 'LOW (legacy)')
            profile_proof = self._escape('VERIFIED' if r.get('verified_security_profile') else 'NOT VERIFIED / LEGACY')
            stdout = self._escape(r.get("command_output") or "")
            output_html = ("<pre style='background:#111827;color:#bbf7d0;padding:12px;"
                           "border-radius:8px;white-space:pre-wrap;overflow-wrap:anywhere'>" +
                           stdout + "</pre>") if stdout else "<p>No verified output captured.</p>"
            url = str(r.get("browser_url") or "")
            # Browser evidence links use only HTTP(S) URLs generated by the scoped lab engine.
            browser_html = ("<p><strong>Browser demonstration URL:</strong> <a target='_blank' "
                            "rel='noopener noreferrer' href='" + self._escape(url) +
                            "'>Open the local DVWA proof page</a></p>"
                            "<p><strong>Verification limit:</strong> The HTTP response itself does "
                            "not prove that JavaScript executed. Observe the popup/form in Firefox.</p>") if url.startswith(("http://", "https://")) else ""
            expected = self._escape(r.get("expected_output") or "See verification method")
            reason = self._escape(r.get("recon_evidence") or "Exact DVWA form discovered")
            previous = self._escape(r.get("prior_verification") or "Not confirmed before exploit")
            browser_confirm = self._escape(r.get("browser_confirmation") or "BROWSER_EXECUTION_NOT_AUTOMATICALLY_VERIFIED")
            recovery = r.get("password_recovery") or {}
            recovery_html = ""
            if recovery:
                found = recovery.get("results") or []
                rows_html = []
                for recovered in found:
                    # Real recovered DVWA training passwords: this is a local lab report.
                    # Never submit this report to public repositories unredacted.
                    passwd = recovered.get("plaintext") if recovered.get("recovered") else "NOT RECOVERED"
                    rows_html.append("<tr><td>" + self._escape(recovered.get("username")) +
                                     "</td><td>" + self._escape(passwd) + "</td><td>" +
                                     self._escape("MD5 MATCH" if recovered.get("recovered") else "UNMATCHED") + "</td></tr>")
                recovery_html = ("<h5>Offline Dictionary Recovery (DVWA training accounts)</h5>"
                                 "<p>These are MD5 dictionary matches against hashes extracted from the local DVWA training database, "
                                 "not decrypted passwords. Do not publish this lab report with recovered credentials.</p>"
                                 "<table><tr><th>Account</th><th>Recovered password</th><th>Result</th></tr>" +
                                 "".join(rows_html) + "</table>"
                                 "<p>Candidate passwords tested: " + self._escape(recovery.get("tested_candidates")) + "</p>")
            cleanup = str(r.get("cleanup_status") or "")
            cleanup_html = ("<p><strong>Cleanup:</strong> " + self._escape(cleanup) + " — " +
                            self._escape(r.get("cleanup_path")) + "</p>") if cleanup else ""
            blocks.append(
                "<h4>" + kind + " — " + status + " / " + finding + "</h4>"
                "<p><strong>In simple words:</strong> " + self._escape(explanation["meaning"]) + " " +
                    self._escape(explanation.get("outcome") or explanation["caution"]) + "</p>"
                "<p><strong>Application security profile:</strong> " + level + " (" + profile_proof + ")</p>"
                "<p><strong>Selected exploit:</strong> " + displayed + "</p>"
                "<p><strong>Why this exploit was offered:</strong> " + reason + "</p>"
                "<p><strong>Pre-exploit detector evidence:</strong> " + previous + "</p>"
                "<p><strong>Expected result:</strong> " + expected + "</p>"
                "<p><strong>Browser observation:</strong> " + browser_confirm + "</p>"
                "<p><strong>Browser verifier:</strong> " + self._escape(r.get('browser_verification') or 'NOT_USED') + "</p>"
                "<p><strong>Browser evidence:</strong> " + self._escape(r.get('browser_evidence_note') or 'Not available') + "</p>"
                "<p><strong>Upload POST status:</strong> " + self._escape(r.get('post_http_code')) + "</p>"
                "<p><strong>Proof GET status:</strong> " + self._escape(r.get('probe_http_code')) + "</p>"
                "<p><strong>Application upload response:</strong> " + self._escape(r.get('upload_response_excerpt') or 'Not captured') + "</p>"
                "<p><strong>Submitted input concept:</strong> <code>" + preview + "</code></p>"
                "<p><strong>Actual server output returned / visible result:</strong></p>" + output_html + browser_html +
                "<p><strong>Verification method:</strong> " + self._escape(r.get("verification_method")) + "</p>"
                "<p><strong>Technical notes:</strong> " + self._escape(r.get("evidence_note")) + "</p>" + recovery_html + cleanup_html +
                "<p><strong>Evidence JSON:</strong> <code>" + self._escape(r.get("evidence_file")) + "</code></p>"
            )
        return ("<h3>Controlled DVWA Exploitation Demonstrations</h3>"
                "<p>Every case requires specific human approval and an exact allowlisted DVWA lab. "
                "SQLi reads actual database rows from DVWA's intentionally seeded training users table; "
                "these are not real-world user credentials. "
                "A script returned in HTML is not automatically browser-confirmed XSS. "
                "Execution proofs do not establish persistence, privilege escalation, or general compromise.</p>" +
                "".join(blocks))

    def _render_replanning(self, record: dict[str, Any] | None) -> str:
        if not record:
            return ""
        rows = []
        for event in record.get("trace", [])[:40]:
            outcome = event.get("outcome") or {}
            selected = event.get("action") or {}
            rows.append("<tr><td>" + self._escape(event.get("step")) +
                        "</td><td>" + self._escape(event.get("proposed_id")) +
                        "</td><td>" + self._escape(selected.get("kind")) +
                        "</td><td>" + self._escape(event.get("event")) +
                        "</td><td>" + self._escape(event.get("rationale")) +
                        "</td><td>" + self._escape(outcome.get("status")) +
                        "</td><td>" + self._escape(outcome.get("finding")) + "</td><td>" + self._escape(action_explanation(selected.get("kind"), outcome.get("finding"), outcome.get("status")).get("outcome") or action_explanation(selected.get("kind"))["meaning"]) + "</td></tr>")
        results = record.get("results") or []
        diag = record.get("diagnostics") or {}
        evidence_items = record.get("evidence_ledger") or []
        diagnostic_line = ("<p>Linked evidence signals: " + self._escape(len(evidence_items)) +
            " | Completed approved actions: " + self._escape(diag.get("completed_actions", 0)) +
            " | Denied: " + self._escape(diag.get("denied_actions", 0)) +
            " | Distinct completed check kinds/ports: " +
            self._escape(diag.get("verified_families_or_ports", 0)) +
            ". These are operational statistics, not precision/recall or exploit success.</p>")
        check_lines = "".join("<tr><td>"+self._escape(r.get("kind"))+"</td><td>"+
                        self._escape(r.get("port"))+"</td><td>"+
                        self._escape(r.get("status"))+"</td><td>"+
                        self._escape(r.get("finding"))+"</td><td>"+
                        self._escape(r.get("verification", "UNCLASSIFIED"))+"</td><td><code>"+
                        self._escape(r.get("evidence_file"))+"</code></td></tr>"
                        for r in results[:40])
        return ("<h3>Autonomous Evidence-Based Replanning (Human Supervised)</h3>"
                "<p>Planner: " + self._escape(record.get("model")) +
                " | Stop reason: " + self._escape(record.get("stop_reason")) +
                " | Decision log: <code>" + self._escape(record.get("audit_file")) +
                "</code></p>" + diagnostic_line + "<div class='table-wrap'><table><tr><th>Step</th>"
                "<th>Selected action</th><th>Type</th><th>Gate</th>"
                "<th>AI rationale</th><th>Status</th><th>Outcome</th><th>In simple words</th></tr>" +
                "".join(rows) + "</table></div><h4>Evidence-based verification results</h4>"
                "<p>These are read-only service observations or approved bounded web checks; "
                "a completed action is not proof of exploitation.</p>"
                "<div class='table-wrap'><table><tr><th>Check</th><th>TCP port</th>"
                "<th>Execution status</th><th>Observed finding</th><th>Verification class</th><th>Evidence file</th></tr>"+
                check_lines + "</table></div>")

    def _render_web_attacks(self, scan: dict[str, Any]) -> str:
        surface = scan.get("attack_surface") or {}
        results = scan.get("web_attack_results") or []
        if not surface and not results:
            return ""
        forms = surface.get("forms", [])
        coverage = surface.get("coverage") or {}
        coverage_html = ("<p>HTML discovery coverage: " + self._escape(coverage.get("pages_fetched", len(surface.get("pages", [])))) +
            " pages, " + self._escape(coverage.get("forms_found", len(forms))) +
            " forms. Limits: " + self._escape(coverage.get("request_budget", "unknown")) +
            " requests, depth " + self._escape(coverage.get("depth_limit", "unknown")) +
            ". Caveats: " + self._escape(", ".join(coverage.get("warnings", []))) +
            ". No claim of exhaustive coverage.</p>" if coverage else "")
        rows = "".join(
            "<tr><td>"+self._escape(f.get("method"))+"</td><td>"+self._escape(f.get("url"))+
            "</td><td>"+self._escape(", ".join(f.get("parameters", {})))+"</td><td>"+
            self._escape(", ".join(f.get("candidate_tests", [])))+"</td></tr>"
            for f in forms[:40]
        ) or "<tr><td colspan='4'>No forms discovered</td></tr>"
        result_html = "".join(
            "<div class='card'><h4>"+self._escape(r.get("kind"))+" — "+self._escape(r.get("finding"))+"</h4>"+
            "<p>URL: "+self._escape(r.get("url"))+" | Parameter: "+self._escape(r.get("parameter"))+
            " | Risk: "+self._escape(r.get("risk"))+" | Approval: "+self._escape(r.get("approval"))+
            " | Status: "+self._escape(r.get("status"))+"</p>"+
            "<p>Evidence file: <code>"+self._escape(r.get("evidence_file"))+"</code></p>"+
            "<p>Techniques: "+self._escape(", ".join(r.get("techniques", [])) or "Not available in captured tool output")+"</p>"+
            "<p>"+self._escape(r.get("evidence_note") or r.get("error"))+"</p></div>"
            for r in results
        ) or "<p>No application test executed.</p>"
        return ("<h3>Application-Aware Security Testing</h3>" + coverage_html + "<p>Scope: <code>"+
                self._escape(scan.get("web_target"))+"</code> | Pages: "+
                self._escape(len(surface.get("pages", [])))+" | Forms: "+self._escape(len(forms))+
                "</p><div class='table-wrap'><table><tr><th>Method</th><th>URL</th><th>Inputs</th>"+
                "<th>Candidate tests (not findings)</th></tr>"+rows+"</table></div>"+result_html)

    def _render_ai(
        self,
        scan: dict[str, Any],
    ) -> str:
        ai = scan.get(
            "ai_reasoning"
        )

        if ai is None:
            return f"""
<h3>AI Reasoning</h3>
<p class="error">
AI reasoning unavailable:
{self._escape(scan.get("ai_error") or "No AI result returned.")}
</p>
"""

        findings = "".join(
            f"<li>{self._escape(value)}</li>"
            for value in ai.get(
                "prioritized_findings",
                [],
            )
        )

        hypotheses = "".join(
            f"""
<tr>
<td>{self._escape(item.get("title"))}</td>
<td>{self._escape(item.get("port"))}</td>
<td>{self._escape(item.get("service"))}</td>
<td>{self._escape(item.get("category"))}</td>
<td>{self._escape(", ".join(item.get("suggested_tools") or []))}</td>
<td>{self._escape(item.get("confidence"))}</td>
<td>{self._escape(item.get("risk"))}</td>
<td>{self._escape(item.get("validation_goal"))}</td>
</tr>
"""
            for item in ai.get(
                "attack_hypotheses",
                [],
            )
        )

        if not hypotheses:
            hypotheses = (
                "<tr><td colspan='8'>"
                "No attack/test hypotheses generated."
                "</td></tr>"
            )

        limitations = "".join(
            f"<li>{self._escape(value)}</li>"
            for value in ai.get(
                "limitations",
                [],
            )
        )

        action = ai.get(
            "recommended_action",
            {},
        )

        return f"""
<h3>Preliminary AI Assessment (before verification and demo)</h3>
<p><em>This is a snapshot of the AI's initial interpretation. The Final Verified Overview above uses later test outcomes and takes precedence.</em></p>
<p>{self._escape(ai.get("assessment_summary"))}</p>

<h4>Prioritized Findings</h4>
<ol>{findings or "<li>None</li>"}</ol>

<h4>Possible Attack / Test Paths</h4>
<div class="table-wrap">
<table>
<thead>
<tr>
<th>Path</th>
<th>Port</th>
<th>Service</th>
<th>Category</th>
<th>Suggested Tools</th>
<th>Confidence</th>
<th>Validation Risk</th>
<th>Validation Goal</th>
</tr>
</thead>
<tbody>{hypotheses}</tbody>
</table>
</div>

<h4>Advisory Reconnaissance Recommendation</h4>
<table>
<tr><th>Action</th><td>{self._escape(action.get("action"))}</td></tr>
<tr><th>Tool</th><td>{self._escape(action.get("tool"))}</td></tr>
<tr><th>Arguments</th><td>{self._escape(" ".join(action.get("arguments") or []))}</td></tr>
<tr><th>Purpose</th><td>{self._escape(action.get("purpose"))}</td></tr>
<tr><th>Confidence</th><td>{self._escape(action.get("confidence"))}</td></tr>
<tr><th>Rationale</th><td>{self._escape(action.get("rationale"))}</td></tr>
</table>

<h4>Limitations</h4>
<ul>{limitations or "<li>None stated</li>"}</ul>

"""

    def _render_controlled_followups(self, followups: list[dict[str, Any]]) -> str:
        if not followups:
            return "<h4>Controlled Follow-Ups</h4><p>No actions selected.</p>"
        return "".join(self._render_controlled_followup(item) for item in followups)

    def _render_msf_exploit_review(self, record: dict[str, Any] | None) -> str:
        if not record:
            return "<h3>Metasploit Exploitation Planning</h3><p>Not enabled or no scan evidence.</p>"
        count=int(record.get("indexed_module_count",0))
        rows=[]
        for item in (record.get("candidates") or []):
            rows.append("<tr>"+
                "<td>"+self._escape(item.get("module",""))+"</td>"+
                "<td>"+self._escape(str(item.get("target",""))+":"+str(item.get("port","")))+"</td>"+
                "<td>"+self._escape("; ".join(item.get("match_basis") or []))+"</td>"+
                "<td>"+self._escape(item.get("layman_explanation",""))+"</td>"+
                "<td>NOT EXECUTED — requires expert compatibility review</td></tr>")
        if not rows:
            rows=["<tr><td colspan='5'>No module research matches were found.</td></tr>"]
        submitted=record.get('operator_evidence') or {}
        evidence_html=''
        if submitted:
            evidence_html=("<p>Operator-supplied result: "+self._escape(submitted.get('operator_outcome',''))+
                ". NOT independently verified by PenAssist. Evidence file: "+self._escape(submitted.get('file',''))+
                "; SHA-256: "+self._escape(submitted.get('sha256',''))+".</p>")
        return ("<h3>Metasploit Exploitation Planning</h3>"
            "<p>Plain English: PenAssist compared the discovered services and vulnerability references "
            "with locally installed Metasploit exploit modules. Matching names or CVEs are "
            "research leads, not confirmation the target is exploitable. No exploit or payload "
            "was executed by this planning stage.</p>"
            f"<p>Installed modules indexed: {count}. Candidate matches shown: "
            f"{len(record.get('candidates') or [])}. "
            "Validation and exploitation are separate stages.</p>"
            "<div class='table-wrap'><table><thead><tr><th>Candidate module</th>"
            "<th>Observed endpoint</th><th>Recon evidence</th><th>What it means</th>"
            "<th>Execution status</th></tr></thead><tbody>"+"".join(rows)+"</tbody></table></div>"+
            evidence_html)

    def _render_metasploit(self, results: list[dict[str, Any]]) -> str:
        if not results:
            return ""  # Legacy auxiliary stage disabled to avoid redundant sections.
        parts = ["<h4>Metasploit Auxiliary Validation</h4>"]
        for item in results:
            fields = {
                "Status": item.get("status"),
                "Module": item.get("module"),
                "Target": f"{item.get('target', '-')}:{item.get('port', '-')}",
                "Application Path": item.get("application_path", "/"),
                "Risk": item.get("risk"),
                "Execution Mode": item.get("mode"),
                "Command": item.get("command"),
                "Resource File": item.get("resource_file"),
                "Evidence File": item.get("evidence_file"),
                "Error": item.get("error"),
                "Interpretation": item.get("interpretation", "Scanner activity is not proof of exploitation."),
            }
            parts.append("<table>" + "".join(
                f"<tr><th>{self._escape(k)}</th><td>{self._escape(v)}</td></tr>"
                for k, v in fields.items()
            ) + "</table>")
            parts.append("<h5>Redacted Metasploit Output</h5><pre>" +
                         self._escape(item.get("stdout_excerpt") or "-") + "</pre>")
        return "".join(parts)

    def _render_controlled_followup(
        self,
        followup: dict[str, Any] | None,
    ) -> str:
        if not followup:
            return (
                "<h4>Controlled Follow-Up</h4>"
                "<p>No controlled follow-up was executed.</p>"
            )

        status = self._escape(
            followup.get(
                "status"
            )
        )

        hypothesis = self._escape(
            followup.get(
                "hypothesis_title"
            )
        )

        action_label = self._escape(
            followup.get(
                "action_label"
            )
            or followup.get(
                "action_id"
            )
        )

        tool = self._escape(
            followup.get(
                "tool"
            )
        )

        command = self._escape(
            followup.get(
                "command"
            )
            or "-"
        )

        risk = (
            followup.get(
                "risk_analysis"
            )
            or {}
        )

        execution = (
            followup.get(
                "execution"
            )
            or {}
        )

        stdout_excerpt = self._escape(
            execution.get(
                "stdout_excerpt"
            )
            or "-"
        )

        stderr_excerpt = self._escape(
            execution.get(
                "stderr_excerpt"
            )
            or "-"
        )

        output_file = self._escape(
            execution.get(
                "output_file"
            )
            or "-"
        )

        error = self._escape(
            execution.get(
                "error"
            )
            or "-"
        )

        return f"""
<h4>Controlled Follow-Up</h4>
<table>
<tr><th>Status</th><td>{status}</td></tr>
<tr><th>Selected Hypothesis</th><td>{hypothesis}</td></tr>
<tr><th>Action</th><td>{action_label}</td></tr>
<tr><th>Tool</th><td>{tool}</td></tr>
<tr><th>Risk</th><td>{self._escape(risk.get("level"))} ({self._escape(risk.get("score"))})</td></tr>
<tr><th>Decision</th><td>{self._escape(risk.get("decision"))}</td></tr>
<tr><th>Command</th><td><code>{command}</code></td></tr>
<tr><th>Evidence File</th><td>{output_file}</td></tr>
<tr><th>Error</th><td>{error}</td></tr>
</table>

<h5>Redacted STDOUT Excerpt</h5>
<pre>{stdout_excerpt}</pre>

<h5>Redacted STDERR Excerpt</h5>
<pre>{stderr_excerpt}</pre>
"""

    def _render_ai_followup(
        self,
        followup: dict[str, Any] | None,
    ) -> str:
        if not followup:
            return (
                "<h4>AI Follow-Up</h4>"
                "<p>No AI-proposed Nmap follow-up was executed.</p>"
            )

        return f"""
<h4>AI Follow-Up</h4>
<p>Status: {self._escape(followup.get("status"))}</p>
<p>Command:
<code>{self._escape(followup.get("command") or "-")}</code></p>
"""

    def _render_evidence(
        self,
        evidence: list[Any],
    ) -> str:
        if not evidence:
            return "-"

        rendered = [
            self._escape(value)
            for value in evidence[:12]
            if str(value).strip()
        ]

        if not rendered:
            return "-"

        return "<br>".join(
            rendered
        )

    def _escape(
        self,
        value: Any,
    ) -> str:
        if value is None:
            return "-"

        return html.escape(
            str(value)
        )

    def _value(
        self,
        value: Any,
    ) -> Any:
        if value is None:
            return None

        if isinstance(
            value,
            Path,
        ):
            return str(
                value
            )

        if isinstance(
            value,
            datetime,
        ):
            return value.isoformat()

        return value
