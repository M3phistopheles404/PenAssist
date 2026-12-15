from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

SESSION_DIRECTORY = BASE_DIR / "sessions"
OUTPUT_DIRECTORY = BASE_DIR / "outputs"
REPORT_DIRECTORY = BASE_DIR / "reports"

DEFAULT_TIMEOUT = 180
