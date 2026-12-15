from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ScanResult:
    tool_name: str
    target: str
    command: List[str]
    raw_output: str
    parsed_output: Dict[str, Any]
    success: bool
    error: str = ""
    return_code: Optional[int] = None
    raw_output_file: Optional[Path] = None
    parsed_output_file: Optional[Path] = None
