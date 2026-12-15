from dataclasses import dataclass, field
from typing import List


@dataclass
class Tool:
    name: str
    executable: str
    enabled: bool
    description: str
    allowed_phases: List[str]
    allowed_flags: List[str]
    flags_requiring_values: List[str]
    internally_managed_flags: List[str]
    blocked_flags: List[str]
    default_args: List[str]
    timeout: int
    risk: str
    parser: str
