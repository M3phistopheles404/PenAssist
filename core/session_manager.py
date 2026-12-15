import json
from datetime import datetime
from pathlib import Path

from config.settings import SESSION_DIRECTORY
from models.session import Session


class SessionManager:
    def __init__(self, base_directory: Path = SESSION_DIRECTORY):
        self.base_directory = Path(base_directory)
        self.base_directory.mkdir(parents=True, exist_ok=True)

    def create_session(self, target: str) -> Session:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = target.replace(":", "_").replace("/", "_")

        session_id = f"{timestamp}_{safe_target}"
        session_path = self.base_directory / session_id

        raw_path = session_path / "raw"
        parsed_path = session_path / "parsed"
        logs_path = session_path / "logs"

        raw_path.mkdir(parents=True, exist_ok=False)
        parsed_path.mkdir(parents=True, exist_ok=True)
        logs_path.mkdir(parents=True, exist_ok=True)

        session = Session(
            session_id=session_id,
            target=target,
            session_path=session_path
        )

        self.save_metadata(session)

        return session

    def save_metadata(self, session: Session) -> None:
        metadata_path = session.session_path / "metadata.json"

        metadata = {
            "session_id": session.session_id,
            "target": session.target,
            "started_at": session.started_at,
            "status": session.status,
            "commands": session.commands
        }

        with metadata_path.open("w", encoding="utf-8") as file:
            json.dump(metadata, file, indent=4)

    def update_status(self, session: Session, status: str) -> None:
        session.status = status
        self.save_metadata(session)

    def add_command(self, session: Session, command: list[str]) -> None:
        session.commands.append(command)
        self.save_metadata(session)
