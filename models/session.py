from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import List


@dataclass
class Session:
    session_id: str
    target: str
    session_path: Path
    started_at: str = field(
        default_factory=lambda: datetime.now().isoformat()
    )
    commands: List[List[str]] = field(default_factory=list)
    status: str = "created"
