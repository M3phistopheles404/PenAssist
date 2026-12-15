from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class FollowupOption:
    action_id: str
    label: str
    description: str
    tool_name: str
    risk_score: int
    available: bool
    availability_note: str = ""


@dataclass
class FollowupAction:
    action_id: str
    label: str
    tool_name: str
    target: str
    port: int
    service: str
    purpose: str
    arguments: list[str]
    timeout_seconds: int
    risk_score: int
    hypothesis_index: int
    hypothesis_title: str
    generated_by: str = "user_selection"
    phase: str = "followup_validation"

    @property
    def command_preview(self) -> list[str]:
        return [
            self.tool_name,
            *self.arguments,
        ]


@dataclass
class FollowupVerificationIssue:
    rule_id: str
    severity: str
    message: str


@dataclass
class FollowupVerificationResult:
    approved: bool
    issues: list[FollowupVerificationIssue] = field(
        default_factory=list
    )


@dataclass
class FollowupRiskFactor:
    factor_id: str
    category: str
    description: str
    score: int


@dataclass
class FollowupRiskResult:
    score: int
    level: str
    decision: str
    factors: list[FollowupRiskFactor] = field(
        default_factory=list
    )

    @property
    def should_block(self) -> bool:
        return self.decision == "block"

    @property
    def requires_approval(self) -> bool:
        return self.decision == "require_approval"

    @property
    def can_auto_execute(self) -> bool:
        return self.decision == "auto_execute"


@dataclass
class FollowupExecutionResult:
    success: bool
    return_code: int | None
    output_file: Path | None
    stdout_excerpt: str
    stderr_excerpt: str
    error: str | None = None
