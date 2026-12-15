from pathlib import Path

import yaml

from models.followup_result import (
    FollowupAction,
    FollowupRiskFactor,
    FollowupRiskResult,
)


class FollowupRiskAnalyzer:
    """Risk analyzer dedicated to controlled follow-up actions."""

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

    def analyze(
        self,
        action: FollowupAction,
    ) -> FollowupRiskResult:
        factors: list[FollowupRiskFactor] = []

        action_score = int(
            action.risk_score
        )

        factors.append(
            FollowupRiskFactor(
                factor_id="ACTION",
                category="action",
                description=(
                    f"Controlled follow-up action: "
                    f"{action.action_id}"
                ),
                score=action_score,
            )
        )

        # The action is human-selected from a local allow-list.
        source_score = 2

        factors.append(
            FollowupRiskFactor(
                factor_id="SOURCE",
                category="source",
                description="Human-selected deterministic follow-up",
                score=source_score,
            )
        )

        score = (
            action_score
            + source_score
        )

        thresholds = (
            self.policy.get(
                "thresholds",
                {},
            )
            or {}
        )

        low_max = int(
            thresholds.get(
                "low_max",
                20,
            )
        )

        medium_max = int(
            thresholds.get(
                "medium_max",
                50,
            )
        )

        if score <= low_max:
            level = "LOW"
            decision = "auto_execute"
        elif score <= medium_max:
            level = "MEDIUM"
            decision = "require_approval"
        else:
            level = "HIGH"
            decision = "block"

        return FollowupRiskResult(
            score=score,
            level=level,
            decision=decision,
            factors=factors,
        )
