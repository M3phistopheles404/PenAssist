import re
import uuid
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

from models.followup_result import (
    FollowupAction,
    FollowupExecutionResult,
)


class FollowupExecutor:
    """
    Executes only already-verified deterministic follow-up actions.

    Security properties:
      - shell=False
      - no stdin / interactive prompts
      - fixed action timeout
      - stdout/stderr captured
      - secrets redacted before persistent storage
      - stored output length capped
    """

    SECRET_PATTERNS = [
        (
            re.compile(
                r"\bAIza[0-9A-Za-z_-]{30,}\b"
            ),
            "[REDACTED:GOOGLE_API_KEY]",
        ),
        (
            re.compile(
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
            ),
            "[REDACTED:AWS_ACCESS_KEY]",
        ),
        (
            re.compile(
                r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"
            ),
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            re.compile(
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
            ),
            "[REDACTED:SLACK_TOKEN]",
        ),
        (
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\."
                r"[A-Za-z0-9_-]{10,}\."
                r"[A-Za-z0-9_-]{8,}\b"
            ),
            "[REDACTED:JWT]",
        ),
        (
            re.compile(
                r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"
            ),
            "Bearer [REDACTED:TOKEN]",
        ),
        (
            re.compile(
                r"(?im)^(Authorization\s*:\s*).+$"
            ),
            r"\1[REDACTED:AUTHORIZATION]",
        ),
        (
            re.compile(
                r"(?im)^(Set-Cookie\s*:\s*).+$"
            ),
            r"\1[REDACTED:COOKIE]",
        ),
        (
            re.compile(
                r"(?im)^(Cookie\s*:\s*).+$"
            ),
            r"\1[REDACTED:COOKIE]",
        ),
        (
            re.compile(
                r"(?is)-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----.*?"
                r"-----END(?: [A-Z]+)? PRIVATE KEY-----"
            ),
            "[REDACTED:PRIVATE_KEY]",
        ),
    ]

    CONTEXT_SECRET_PATTERN = re.compile(
        r"""(?ix)
        \b(
            api[_-]?key
            |access[_-]?key
            |secret
            |token
            |password
            |passwd
            |authorization
        )
        \s*[:=]\s*
        (["']?)
        ([A-Za-z0-9._~+/=-]{8,})
        \2
        """
    )

    def __init__(
        self,
        policy_path: str | Path = "config/followup_policy.yaml",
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

        self.max_output_chars = int(
            (
                self.policy.get(
                    "general",
                    {},
                )
                or {}
            ).get(
                "max_output_chars",
                200000,
            )
        )

    def execute(
        self,
        action: FollowupAction,
        session_path: Path,
    ) -> FollowupExecutionResult:
        executable = shutil.which(
            action.tool_name
        )

        if executable is None:
            return FollowupExecutionResult(
                success=False,
                return_code=None,
                output_file=None,
                stdout_excerpt="",
                stderr_excerpt="",
                error=(
                    f"Executable not found in PATH: "
                    f"{action.tool_name}"
                ),
            )

        command = [
            executable,
            *action.arguments,
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                input="",
                timeout=action.timeout_seconds,
                shell=False,
            )

            stdout = self._truncate(
                self._redact_text(
                    completed.stdout
                    or ""
                )
            )

            stderr = self._truncate(
                self._redact_text(
                    completed.stderr
                    or ""
                )
            )

            output_file = self._write_output(
                action=action,
                session_path=session_path,
                stdout=stdout,
                stderr=stderr,
                return_code=completed.returncode,
            )

            # Some auditing/enumeration tools use non-zero exit codes for
            # findings/warnings. Treat execution as successful when the
            # process completed and produced useful output.
            produced_output = bool(
                stdout.strip()
                or stderr.strip()
            )

            success = (
                completed.returncode == 0
                or produced_output
            )

            error = None

            if (
                not success
                and completed.returncode != 0
            ):
                error = (
                    f"{action.tool_name} returned "
                    f"exit code {completed.returncode}."
                )

            return FollowupExecutionResult(
                success=success,
                return_code=completed.returncode,
                output_file=output_file,
                stdout_excerpt=self._excerpt(
                    stdout
                ),
                stderr_excerpt=self._excerpt(
                    stderr
                ),
                error=error,
            )

        except subprocess.TimeoutExpired as error:
            stdout = self._truncate(
                self._redact_text(
                    self._decode_timeout_value(
                        getattr(
                            error,
                            "stdout",
                            None,
                        )
                    )
                )
            )

            stderr = self._truncate(
                self._redact_text(
                    self._decode_timeout_value(
                        getattr(
                            error,
                            "stderr",
                            None,
                        )
                    )
                )
            )

            output_file = self._write_output(
                action=action,
                session_path=session_path,
                stdout=stdout,
                stderr=stderr,
                return_code=None,
                note=(
                    f"Process timed out after "
                    f"{action.timeout_seconds} seconds."
                ),
            )

            return FollowupExecutionResult(
                success=False,
                return_code=None,
                output_file=output_file,
                stdout_excerpt=self._excerpt(
                    stdout
                ),
                stderr_excerpt=self._excerpt(
                    stderr
                ),
                error=(
                    f"Follow-up execution timed out after "
                    f"{action.timeout_seconds} seconds."
                ),
            )

        except Exception as error:
            return FollowupExecutionResult(
                success=False,
                return_code=None,
                output_file=None,
                stdout_excerpt="",
                stderr_excerpt="",
                error=self._redact_text(
                    f"{type(error).__name__}: {error}"
                ),
            )

    def _write_output(
        self,
        action: FollowupAction,
        session_path: Path,
        stdout: str,
        stderr: str,
        return_code: int | None,
        note: str | None = None,
    ) -> Path:
        directory = (
            Path(session_path)
            / "followup"
        )

        directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        safe_target = (
            action.target.replace(
                ":",
                "_",
            )
            .replace(
                "/",
                "_",
            )
        )

        output_file = (
            directory
            / (
                f"{action.action_id}_"
                f"{safe_target}_"
                f"{action.port}_"
                f"{uuid.uuid4().hex[:8]}.txt"
            )
        )

        lines = [
            "PenAssist Controlled Follow-Up Evidence",
            "=======================================",
            f"Action: {action.action_id}",
            f"Tool: {action.tool_name}",
            f"Target: {action.target}:{action.port}",
            f"Service: {action.service}",
            f"Hypothesis: {action.hypothesis_title}",
            f"Return code: {return_code}",
        ]

        if note:
            lines.append(
                f"Note: {note}"
            )

        lines.extend(
            [
                "",
                "--- STDOUT (redacted) ---",
                stdout or "(empty)",
                "",
                "--- STDERR (redacted) ---",
                stderr or "(empty)",
                "",
            ]
        )

        output_file.write_text(
            "\n".join(lines), encoding="utf-8"
        )
        output_file.chmod(0o600)

        return output_file

    def _redact_text(
        self,
        value: Any,
    ) -> str:
        text = str(
            value
            if value is not None
            else ""
        )

        for pattern, replacement in self.SECRET_PATTERNS:
            text = pattern.sub(
                replacement,
                text,
            )

        def replace_context_secret(
            match: re.Match,
        ) -> str:
            return (
                f"{match.group(1)}="
                "[REDACTED:SECRET]"
            )

        return self.CONTEXT_SECRET_PATTERN.sub(
            replace_context_secret,
            text,
        )

    def _truncate(
        self,
        text: str,
    ) -> str:
        if len(
            text
        ) <= self.max_output_chars:
            return text

        return (
            text[: self.max_output_chars]
            + "\n[OUTPUT TRUNCATED BY PENASSIST]\n"
        )

    def _excerpt(
        self,
        text: str,
        limit: int = 4000,
    ) -> str:
        if len(
            text
        ) <= limit:
            return text

        return (
            text[:limit]
            + "\n[EXCERPT TRUNCATED]\n"
        )

    def _decode_timeout_value(
        self,
        value: Any,
    ) -> str:
        if value is None:
            return ""

        if isinstance(
            value,
            bytes,
        ):
            return value.decode(
                "utf-8",
                errors="replace",
            )

        return str(
            value
        )
