from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


@dataclass
class Command:
    tool_name: str
    target: str
    arguments: List[str]
    purpose: str
    phase: str
    generated_by: str = "system"
    output_file: Optional[Path] = None
    session_path: Optional[Path] = None
