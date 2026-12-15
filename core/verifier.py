import ipaddress
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class VerificationIssue:
    rule_id: str
    severity: str
    stage: str
    message: str


@dataclass
class VerificationResult:
    approved: bool
    issues: list[VerificationIssue] = field(default_factory=list)


class CommandVerifier:
    """Deterministic verifier for discovery and reconnaissance commands."""

    BLOCKED_PATTERNS = (
        ";", "&&", "||", "|", "$(", "`", ">", "<", "../", "\n", "\r"
    )

    ALLOWED_PHASES = {"discovery", "reconnaissance"}

    VALUE_OPTIONS = {
        "-p",
        "--top-ports",
        "--host-timeout",
        "--max-retries",
        "--min-rate",
        "--max-rate",
    }

    def __init__(self, registry: Any):
        self.registry = registry

    def verify(self, command: Any) -> VerificationResult:
        issues: list[VerificationIssue] = []

        self._verify_required_fields(command, issues)

        tool = self.registry.get_tool(getattr(command, "tool_name", ""))

        if tool is None:
            issues.append(
                VerificationIssue(
                    "TOOL-001",
                    "ERROR",
                    "tool",
                    "Tool is not registered.",
                )
            )
        else:
            self._verify_tool(tool, issues)

        self._verify_phase(command, issues)
        self._verify_target(command, issues)
        self._verify_arguments(command, tool, issues)
        self._verify_shell_safety(command, issues)
        self._verify_output_file(command, issues)

        approved = not any(issue.severity == "ERROR" for issue in issues)
        return VerificationResult(approved=approved, issues=issues)

    def _verify_required_fields(self, command: Any, issues: list[VerificationIssue]) -> None:
        for field_name in ("tool_name", "target", "arguments", "purpose", "phase"):
            value = getattr(command, field_name, None)
            if value in (None, "", []):
                issues.append(
                    VerificationIssue(
                        "SCHEMA-001",
                        "ERROR",
                        "schema",
                        f"Missing required field: {field_name}",
                    )
                )

    def _verify_tool(self, tool: Any, issues: list[VerificationIssue]) -> None:
        if not getattr(tool, "enabled", True):
            issues.append(
                VerificationIssue("TOOL-002", "ERROR", "tool", "Tool is disabled.")
            )

        executable = getattr(tool, "executable", None)
        if not executable:
            issues.append(
                VerificationIssue(
                    "TOOL-003",
                    "ERROR",
                    "tool",
                    "Tool executable is not configured.",
                )
            )
            return

        if shutil.which(str(executable)) is None:
            issues.append(
                VerificationIssue(
                    "TOOL-004",
                    "ERROR",
                    "tool",
                    f"Executable not found in PATH: {executable}",
                )
            )

    def _verify_phase(self, command: Any, issues: list[VerificationIssue]) -> None:
        phase = str(getattr(command, "phase", "")).lower()
        if phase not in self.ALLOWED_PHASES:
            issues.append(
                VerificationIssue(
                    "PHASE-001",
                    "ERROR",
                    "phase",
                    f"Unsupported testing phase: {phase}",
                )
            )

    def _verify_target(self, command: Any, issues: list[VerificationIssue]) -> None:
        target = str(getattr(command, "target", "")).strip()
        phase = str(getattr(command, "phase", "")).lower()

        try:
            if "/" in target:
                if phase != "discovery":
                    raise ValueError(
                        "CIDR targets are allowed only during host discovery."
                    )

                network = ipaddress.ip_network(target, strict=False)
                if not network.is_private:
                    raise ValueError("Only private networks are allowed.")
                if network.network_address.is_loopback:
                    raise ValueError("Loopback networks are not allowed.")
                if network.network_address.is_multicast:
                    raise ValueError("Multicast networks are not allowed.")
                if network.num_addresses > 4096:
                    raise ValueError(
                        "Network exceeds the prototype limit of 4096 addresses."
                    )
            else:
                ip = ipaddress.ip_address(target)
                if not ip.is_private:
                    raise ValueError("Only private IP addresses are allowed.")
                if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
                    raise ValueError("Target address type is not allowed.")

        except ValueError as error:
            issues.append(
                VerificationIssue(
                    "TARGET-001", "ERROR", "target", str(error)
                )
            )

    def _verify_arguments(
        self,
        command: Any,
        tool: Any,
        issues: list[VerificationIssue],
    ) -> None:
        arguments = [str(arg) for arg in (getattr(command, "arguments", []) or [])]
        phase = str(getattr(command, "phase", "")).lower()

        if phase == "discovery":
            if "-sn" not in arguments:
                issues.append(
                    VerificationIssue(
                        "DISCOVERY-001",
                        "ERROR",
                        "arguments",
                        "Discovery commands must use -sn.",
                    )
                )

            for argument in arguments:
                if argument in {"-sV", "-sC", "-A", "-O"}:
                    issues.append(
                        VerificationIssue(
                            "DISCOVERY-002",
                            "ERROR",
                            "arguments",
                            f"{argument} is not allowed during host discovery.",
                        )
                    )

        elif phase == "reconnaissance" and "-sn" in arguments:
            issues.append(
                VerificationIssue(
                    "RECON-001",
                    "ERROR",
                    "arguments",
                    "-sn is reserved for the discovery phase.",
                )
            )

        if tool is None:
            return

        configured_allowed = getattr(tool, "allowed_args", None)
        if not configured_allowed:
            return

        allowed = {str(value) for value in configured_allowed}
        expecting_value = False

        for argument in arguments:
            if expecting_value:
                expecting_value = False
                continue

            if argument in self.VALUE_OPTIONS:
                if argument not in allowed:
                    issues.append(
                        VerificationIssue(
                            "ARGS-001",
                            "ERROR",
                            "arguments",
                            f"Argument is not allow-listed: {argument}",
                        )
                    )
                expecting_value = True
                continue

            if argument.startswith("-") and argument not in allowed:
                issues.append(
                    VerificationIssue(
                        "ARGS-001",
                        "ERROR",
                        "arguments",
                        f"Argument is not allow-listed: {argument}",
                    )
                )

    def _verify_shell_safety(self, command: Any, issues: list[VerificationIssue]) -> None:
        values = [
            str(getattr(command, "target", "")),
            *[str(arg) for arg in (getattr(command, "arguments", []) or [])],
        ]

        for value in values:
            for pattern in self.BLOCKED_PATTERNS:
                if pattern in value:
                    issues.append(
                        VerificationIssue(
                            "SHELL-001",
                            "ERROR",
                            "shell_safety",
                            f"Blocked shell/meta pattern detected: {pattern!r}",
                        )
                    )
                    return

    def _verify_output_file(self, command: Any, issues: list[VerificationIssue]) -> None:
        output_file = getattr(command, "output_file", None)
        if output_file is None:
            return

        if Path(output_file).suffix.lower() != ".xml":
            issues.append(
                VerificationIssue(
                    "OUTPUT-001",
                    "ERROR",
                    "output",
                    "Nmap output must use an .xml file.",
                )
            )
