from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class VerificationIssue:
    rule_id: str
    stage: str
    message: str
    severity: str = "ERROR"


@dataclass
class VerificationResult:
    approved: bool
    tool_name: Optional[str]
    target: Optional[str]
    phase: Optional[str]
    issues: List[VerificationIssue] = field(
        default_factory=list
    )

    @property
    def primary_reason(self) -> str:
        if not self.issues:
            return "Command passed all verification checks."

        return self.issues[0].message

    def add_issue(
        self,
        rule_id: str,
        stage: str,
        message: str,
        severity: str = "ERROR"
    ) -> None:
        self.issues.append(
            VerificationIssue(
                rule_id=rule_id,
                stage=stage,
                message=message,
                severity=severity
            )
        )

        if severity == "ERROR":
            self.approved = False
