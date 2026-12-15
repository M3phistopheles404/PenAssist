import json
import os
from pathlib import Path
from typing import Any

import yaml
from openai import OpenAI

from models.ai_result import AIReasoningResult


class AIReasoner:
    """
    OpenAI-backed reasoning layer for PenAssist.

    Input:
      - Nmap service fingerprints
      - Nuclei matched/negative validation records
      - safe NSE observations/negative results
      - dedicated proxy access-control validation

    SearchSploit is no longer part of the active reasoning path.

    Security properties:
      - authorized target IP is omitted from the OpenAI prompt
      - AI does not execute Nuclei, NSE or attack tools
      - structured output is enforced with Pydantic
      - at most one additional Nmap reconnaissance action may be proposed
      - AI recommendations are advisory only
      - executable follow-up commands are built locally from a fixed
        allow-list after explicit human selection
    """

    def __init__(
        self,
        policy_path: str | Path = "config/ai_policy.yaml",
    ):
        self.policy_path = Path(
            policy_path
        )

        with self.policy_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            self.policy = yaml.safe_load(
                file
            ) or {}

        self.enabled = bool(
            self.policy.get(
                "enabled",
                True,
            )
        )

        self.model = os.getenv(
            "OPENAI_MODEL",
            self.policy.get(
                "model",
                "gpt-5.6-luna",
            ),
        )

        self.max_candidates = int(
            self.policy.get(
                "max_candidates",
                30,
            )
        )

        self.allowed_tools = set(
            self.policy.get(
                "allowed_tools",
                ["nmap"],
            )
        )

        self.allowed_arguments = set(
            str(value)
            for value
            in self.policy.get(
                "allowed_arguments",
                [],
            )
        )

        self.value_options = set(
            self.policy.get(
                "value_options",
                [
                    "-p",
                    "--top-ports",
                ],
            )
        )

        if self.enabled:
            if not os.getenv(
                "OPENAI_API_KEY"
            ):
                raise RuntimeError(
                    "OPENAI_API_KEY is not set."
                )

            self.client = OpenAI()
        else:
            self.client = None

    def analyze(
        self,
        parsed_output: dict[str, Any],
        validation_result: Any,
        attack_surface: Any = None,
    ) -> AIReasoningResult:
        if not self.enabled:
            raise RuntimeError(
                "AI reasoning is disabled in config/ai_policy.yaml."
            )

        evidence = self._build_evidence(
            parsed_output=parsed_output,
            validation_result=validation_result,
        )
        if attack_surface is not None:
            # Never send target IPs, full URLs, live cookies or form values to AI.
            from urllib.parse import urlsplit
            evidence["web_application_inputs"] = [
                {"path": urlsplit(f.url).path, "method": f.method,
                 "parameters": list(f.parameters), "possible_test_categories": f.candidate_tests}
                for f in attack_surface.forms[:25]
            ]
            evidence["web_application_caveat"] = (
                "Discovered inputs are candidates, not confirmed vulnerabilities. "
                "Execution decisions are made by the local deterministic application engine."
            )

        prompt = self._build_prompt(
            evidence
        )

        response = self.client.responses.parse(
            model=self.model,
            input=prompt,
            text_format=AIReasoningResult,
        )

        result = getattr(
            response,
            "output_parsed",
            None,
        )

        if result is None:
            raise RuntimeError(
                "OpenAI returned no parsed structured result."
            )

        self._validate_recommendation(
            result
        )

        return result

    def _build_evidence(
        self,
        parsed_output: dict[str, Any],
        validation_result: Any,
    ) -> dict[str, Any]:
        services: list[dict[str, Any]] = []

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

        findings: list[dict[str, Any]] = []

        for finding in (
            getattr(
                validation_result,
                "findings",
                [],
            )
            or []
        )[: self.max_candidates]:
            findings.append(
                {
                    "source": getattr(
                        finding,
                        "source",
                        "",
                    ),
                    "port": getattr(
                        finding,
                        "port",
                        None,
                    ),
                    "protocol": getattr(
                        finding,
                        "protocol",
                        "",
                    ),
                    "service": getattr(
                        finding,
                        "service",
                        "",
                    ),
                    "check_id": getattr(
                        finding,
                        "check_id",
                        "",
                    ),
                    "name": getattr(
                        finding,
                        "name",
                        "",
                    ),
                    "severity": getattr(
                        finding,
                        "severity",
                        "unknown",
                    ),
                    "status": getattr(
                        finding,
                        "status",
                        "",
                    ),
                    "confidence": getattr(
                        finding,
                        "confidence",
                        "",
                    ),
                    "evidence": list(
                        getattr(
                            finding,
                            "evidence",
                            [],
                        )
                        or []
                    )[:8],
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
                    "matcher_name": getattr(
                        finding,
                        "matcher_name",
                        None,
                    ),
                }
            )

        return {
            "services": services,

            "validation_records": findings,

            "validation_summary": {
                "checks_run": getattr(
                    validation_result,
                    "checks_run",
                    0,
                ),
                "nuclei_targets": getattr(
                    validation_result,
                    "nuclei_targets",
                    0,
                ),
                "nse_checks": getattr(
                    validation_result,
                    "nse_checks",
                    0,
                ),
                "proxy_checks": getattr(
                    validation_result,
                    "proxy_checks",
                    0,
                ),
                "finding_count": getattr(
                    validation_result,
                    "finding_count",
                    len(findings),
                ),
                "errors": list(
                    getattr(
                        validation_result,
                        "errors",
                        [],
                    )
                    or []
                )[:10],
            },

            "evidence_rules": [
                (
                    "MATCHED means the configured validator observed the "
                    "specific condition described by that record. It does not "
                    "mean successful exploitation occurred."
                ),
                (
                    "OBSERVED means contextual service/configuration evidence "
                    "was returned. Treat it as a vulnerability only when the "
                    "evidence itself demonstrates a security weakness."
                ),
                (
                    "NO_FINDING means the check completed without a reportable "
                    "condition. It is useful negative evidence but is not proof "
                    "that the service is secure."
                ),
                (
                    "ERROR means that validation was incomplete or "
                    "inconclusive. Do not convert ERROR into a negative result."
                ),
                (
                    "Secret values are redacted before reaching this module. "
                    "Do not attempt to reconstruct, infer, or guess them."
                ),
                (
                    "Do not invent CVEs, versions, configurations, credentials "
                    "or exploitability that are absent from supplied evidence."
                ),
            ],

            "allowed_next_tool": "nmap",

            "allowed_argument_tokens": sorted(
                self.allowed_arguments
            ),
        }

    def _build_prompt(
        self,
        evidence: dict[str, Any],
    ) -> str:
        evidence_json = json.dumps(
            evidence,
            indent=2,
            ensure_ascii=False,
            default=str,
        )

        return f"""
You are the reasoning and attack-planning module inside PenAssist,
an authorized security-assessment research prototype.

PenAssist now uses a validation-first workflow:
- Nmap discovers services.
- Safe NSE checks enrich service/configuration evidence.
- Nuclei performs technology-aware validation against real web services.
- A dedicated low-risk validator checks forward-proxy access control.
- SearchSploit keyword correlation is NOT used in this evidence set.
- Discovered secret values are redacted before AI processing.

Produce:
1. A concise assessment summary.
2. Prioritized findings.
3. Possible attack/test hypotheses based on observed evidence.
4. Suitable assessment tools for each hypothesis.
5. At most ONE additional safe Nmap reconnaissance recommendation.

Evidence interpretation rules:
- MATCHED: the configured validator observed the stated condition.
- OBSERVED: contextual evidence; do not automatically call it a vulnerability.
- NO_FINDING: the check completed without a reportable condition. Treat this
  as negative evidence only, not proof that the service is secure.
- ERROR: validation was incomplete or inconclusive.
- Prefer direct validation evidence over version-only assumptions.
- Nuclei matches are scanner findings, not proof that exploitation succeeded.
- Safe NSE observations are contextual evidence unless the output explicitly
  demonstrates a security weakness.
- A proxy MATCHED result means the configured benign request was relayed
  without credentials; assess whether that behavior is intended.
- Never fabricate applicability.
- Do not claim a vulnerability solely because a software version looks old.
- Never reconstruct or guess redacted credentials, tokens, or API keys.
- Keep each attack/test hypothesis tied to an observed port/service.

Safety rules:
- Do NOT provide exploit commands, payloads, brute-force instructions,
  persistence, privilege escalation, destructive steps, denial of service,
  evasion, spoofing, malware actions or credential attacks.
- Suggested tools should be assessment/enumeration tools only.
- Tool suggestions are advisory. PenAssist may ignore them because actual
  follow-up execution is chosen by the user and built from a local allow-list.
- Never write an executable shell command for a suggested follow-up tool.
- Prefer low-risk validation steps.

recommended_action rules:
- This field is advisory and is not automatically executed by PenAssist.
- At most ONE additional Nmap reconnaissance action.
- Only nmap may be proposed.
- Use only argument tokens in allowed_argument_tokens.
- Never include target IP, hostname, output path, shell operators,
  pipes, redirection, chained commands or executable paths.
- If no further Nmap step is necessary, return action="none", tool="none".

Evidence:
{evidence_json}
""".strip()

    def _validate_recommendation(
        self,
        result: AIReasoningResult,
    ) -> None:
        action = result.recommended_action

        if action.action == "none":
            if action.tool != "none":
                raise ValueError(
                    "AI returned a tool for a 'none' action."
                )

            action.arguments = []
            return

        if (
            action.action != "run_nmap"
            or action.tool != "nmap"
        ):
            raise ValueError(
                "Unsupported AI executable recommendation."
            )

        if action.tool not in self.allowed_tools:
            raise ValueError(
                "AI proposed unsupported tool: "
                f"{action.tool}"
            )

        self._validate_argument_tokens(
            action.arguments
        )

    def _validate_argument_tokens(
        self,
        arguments: list[str],
    ) -> None:
        expecting_value = False

        blocked_patterns = (
            ";",
            "&&",
            "||",
            "|",
            ">",
            "<",
            "$(",
            "`",
            "\n",
            "\r",
        )

        for argument in arguments:
            argument = str(
                argument
            )

            if expecting_value:
                if argument.startswith(
                    "-"
                ):
                    raise ValueError(
                        "AI omitted a required option value."
                    )

                if any(
                    pattern in argument
                    for pattern
                    in blocked_patterns
                ):
                    raise ValueError(
                        "Unsafe AI option value."
                    )

                expecting_value = False
                continue

            if argument not in self.allowed_arguments:
                raise ValueError(
                    "AI proposed an argument outside "
                    "the AI policy allow-list: "
                    f"{argument}"
                )

            if argument in self.value_options:
                expecting_value = True

        if expecting_value:
            raise ValueError(
                "AI recommendation ended before an option value."
            )
