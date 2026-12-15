from typing import Literal

from pydantic import BaseModel, Field


class AttackHypothesis(BaseModel):
    title: str
    port: int
    service: str
    category: str
    description: str

    evidence: list[str] = Field(
        default_factory=list,
        description=(
            "Evidence from Nmap, Nuclei and safe NSE checks "
            "supporting the hypothesis."
        ),
    )

    suggested_tools: list[str] = Field(
        default_factory=list,
        description=(
            "Security assessment/enumeration tools suitable for "
            "validating the hypothesis. Do not include exploit commands."
        ),
    )

    validation_goal: str

    confidence: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
    ]

    risk: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
    ]


class AIRecommendedAction(BaseModel):
    action: Literal[
        "none",
        "run_nmap",
    ]

    tool: Literal[
        "none",
        "nmap",
    ]

    arguments: list[str] = Field(
        default_factory=list,
        description=(
            "Only Nmap arguments. Never include a target, output path, "
            "shell operator, pipe, redirection or another executable."
        ),
    )

    purpose: str
    rationale: str

    confidence: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
    ]


class AIReasoningResult(BaseModel):
    assessment_summary: str

    prioritized_findings: list[str] = Field(
        default_factory=list
    )

    attack_hypotheses: list[AttackHypothesis] = Field(
        default_factory=list
    )

    recommended_action: AIRecommendedAction

    limitations: list[str] = Field(
        default_factory=list
    )
