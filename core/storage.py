import json
from pathlib import Path
from typing import Any, Dict


class Storage:
    @staticmethod
    def save_json(
        data: Dict[str, Any],
        output_file: Path
    ) -> Path:
        output_file = Path(output_file)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with output_file.open("w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)

        return output_file

    @staticmethod
    def save_text(text: str, output_file: Path) -> Path:
        output_file = Path(output_file)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with output_file.open("w", encoding="utf-8") as file:
            file.write(text)

        return output_file
