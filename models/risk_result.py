from dataclasses import dataclass, field
from typing import List


@dataclass
class RiskFactor:
    factor_id: str
    category: str
    description: str
    score: int


@dataclass
class RiskResult:
    score: int
    level: str
    decision: str
    factors: List[RiskFactor] = field(default_factory=list)

    @property
    def requires_approval(self) -> bool:
        return self.decision == "require_approval"

    @property
    def should_block(self) -> bool:
        return self.decision == "block"

    @property
    def can_auto_execute(self) -> bool:
        return self.decision == "auto_execute"
