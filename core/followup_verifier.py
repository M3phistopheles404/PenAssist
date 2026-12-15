import ipaddress
import shutil
from typing import Any

from models.followup_result import (
    FollowupAction,
    FollowupVerificationIssue,
    FollowupVerificationResult,
)


class FollowupVerifier:
    """
    Deterministic verifier for controlled follow-up actions.

    The verifier rejects arbitrary command construction. It rebuilds the
    expected argument list from the action ID and compares it exactly with
    the supplied action.
    """

    BLOCKED_PATTERNS = (
        ";",
        "&&",
        "||",
        "|",
        "$(",
        "`",
        ">",
        "<",
        "\n",
        "\r",
    )

    BLOCKED_ARGUMENT_TOKENS = {
        "--dheat",
        "--conn-rate-test",
        "--gex-test",
        "--user",
        "--password",
        "-U",
        "-A",
        "--authentication-file",
        "--pw-nt-hash",
        "-c",
        "--command",
    }

    def __init__(
        self,
        planner: Any,
    ):
        self.planner = planner

    def verify(
        self,
        action: FollowupAction,
        parsed_output: dict[str, Any],
    ) -> FollowupVerificationResult:
        issues: list[FollowupVerificationIssue] = []

        self._verify_target(
            action,
            issues,
        )

        self._verify_port_is_open(
            action,
            parsed_output,
            issues,
        )

        self._verify_tool(
            action,
            issues,
        )

        self._verify_arguments(
            action,
            parsed_output,
            issues,
        )

        self._verify_shell_safety(
            action,
            issues,
        )

        approved = not any(
            issue.severity == "ERROR"
            for issue in issues
        )

        return FollowupVerificationResult(
            approved=approved,
            issues=issues,
        )

    def _verify_target(
        self,
        action: FollowupAction,
        issues: list[FollowupVerificationIssue],
    ) -> None:
        try:
            ip = ipaddress.ip_address(
                action.target
            )

            if (
                not ip.is_private
                or ip.is_loopback
                or ip.is_multicast
                or ip.is_unspecified
            ):
                raise ValueError(
                    "Follow-up target must be a private lab IP."
                )

        except ValueError as error:
            issues.append(
                FollowupVerificationIssue(
                    rule_id="TARGET-001",
                    severity="ERROR",
                    message=str(
                        error
                    ),
                )
            )

    def _verify_port_is_open(
        self,
        action: FollowupAction,
        parsed_output: dict[str, Any],
        issues: list[FollowupVerificationIssue],
    ) -> None:
        open_ports: set[int] = set()

        for host_record in (
            parsed_output.get(
                "hosts",
                [],
            )
            or []
        ):
            for port in (
                host_record.get(
                    "open_ports",
                    [],
                )
                or []
            ):
                try:
                    open_ports.add(
                        int(
                            port.get(
                                "port"
                            )
                        )
                    )
                except (
                    TypeError,
                    ValueError,
                ):
                    continue

        if action.port not in open_ports:
            issues.append(
                FollowupVerificationIssue(
                    rule_id="PORT-001",
                    severity="ERROR",
                    message=(
                        "Follow-up port is not present in the "
                        "reconnaissance open-port set."
                    ),
                )
            )

    def _verify_tool(
        self,
        action: FollowupAction,
        issues: list[FollowupVerificationIssue],
    ) -> None:
        if shutil.which(
            action.tool_name
        ) is None:
            issues.append(
                FollowupVerificationIssue(
                    rule_id="TOOL-001",
                    severity="ERROR",
                    message=(
                        f"Executable not found in PATH: "
                        f"{action.tool_name}"
                    ),
                )
            )

    def _verify_arguments(
        self,
        action: FollowupAction,
        parsed_output: dict[str, Any],
        issues: list[FollowupVerificationIssue],
    ) -> None:
        service = None

        for host_record in (
            parsed_output.get(
                "hosts",
                [],
            )
            or []
        ):
            for port in (
                host_record.get(
                    "open_ports",
                    [],
                )
                or []
            ):
                try:
                    port_number = int(
                        port.get(
                            "port"
                        )
                    )
                except (
                    TypeError,
                    ValueError,
                ):
                    continue

                if port_number == action.port:
                    service = dict(
                        port
                    )
                    break

        if service is None:
            return

        try:
            expected = self.planner.expected_arguments(
                action_id=action.action_id,
                target=action.target,
                port=action.port,
                service=service,
            )
        except Exception as error:
            issues.append(
                FollowupVerificationIssue(
                    rule_id="ARGS-001",
                    severity="ERROR",
                    message=(
                        "Could not rebuild deterministic follow-up "
                        f"arguments: {error}"
                    ),
                )
            )
            return

        if list(
            action.arguments
        ) != list(
            expected
        ):
            issues.append(
                FollowupVerificationIssue(
                    rule_id="ARGS-002",
                    severity="ERROR",
                    message=(
                        "Follow-up arguments do not match the "
                        "deterministic local command template."
                    ),
                )
            )

        if action.action_id == "ssh_audit":
            for token in action.arguments:
                if token in {
                    "-g",
                    "--gex-test",
                    "--dheat",
                    "--conn-rate-test",
                }:
                    issues.append(
                        FollowupVerificationIssue(
                            rule_id="ARGS-003",
                            severity="ERROR",
                            message=(
                                f"Blocked ssh-audit argument token: {token}"
                            ),
                        )
                    )

        for token in action.arguments:
            if token in self.BLOCKED_ARGUMENT_TOKENS:
                issues.append(
                    FollowupVerificationIssue(
                        rule_id="ARGS-004",
                        severity="ERROR",
                        message=(
                            f"Blocked follow-up argument token: {token}"
                        ),
                    )
                )

    def _verify_shell_safety(
        self,
        action: FollowupAction,
        issues: list[FollowupVerificationIssue],
    ) -> None:
        values = [
            action.tool_name,
            action.target,
            *[
                str(
                    value
                )
                for value in action.arguments
            ],
        ]

        for value in values:
            for pattern in self.BLOCKED_PATTERNS:
                if pattern in value:
                    issues.append(
                        FollowupVerificationIssue(
                            rule_id="SHELL-001",
                            severity="ERROR",
                            message=(
                                "Blocked shell/meta pattern detected "
                                f"in follow-up action: {pattern!r}"
                            ),
                        )
                    )
                    return
