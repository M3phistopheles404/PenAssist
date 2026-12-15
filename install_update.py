#!/usr/bin/env python3
"""Backup-and-install PenAssist v2.2 overlay on an existing v2.1 project.

No deletion, project recreation, virtualenv modification or network access.
"""
from __future__ import annotations
from datetime import datetime
from pathlib import Path
import shutil
import sys
import py_compile

FILES = [
    "app.py",
    "core/report_generator.py",
    "core/evidence_replanner.py",
    "config/replanning_policy.yaml",
    "tests/test_evidence_replanner_v22.py",
]
PREREQUISITES = [
    "app.py", "core/web_attack_engine.py", "core/web_discovery.py",
    "core/web_target.py", "core/ai_reasoner.py", "core/metasploit_integration.py",
    "core/report_generator.py", "config/web_attack_policy.yaml",
    "models/attack_surface.py",
]


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python3 install_update.py ~/Projects/penassist")
        return 2
    source = Path(__file__).resolve().parent
    destination = Path(sys.argv[1]).expanduser().resolve()
    if source == destination or not destination.is_dir():
        print("ERROR: Supply the path of your existing PenAssist v2.1 project.")
        return 2
    missing = [name for name in PREREQUISITES if not (destination / name).is_file()]
    if missing:
        print("ERROR: v2.1 prerequisite files missing:", ", ".join(missing))
        return 2
    absent = [name for name in FILES if not (source / name).is_file()]
    if absent:
        print("ERROR: Package is incomplete:", ", ".join(absent))
        return 2
    for name in FILES:
        if name.endswith(".py"):
            py_compile.compile(str(source / name), doraise=True)
    backup_dir = destination / ".penassist_backups" / ("pre_v2_2_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
    backup_dir.mkdir(parents=True, exist_ok=False)
    for name in FILES:
        original = destination / name
        if original.exists():
            archived = backup_dir / name
            archived.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(original, archived)
    for name in FILES:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".v22_new")
        shutil.copy2(source / name, tmp)
        tmp.replace(target)
        print("Updated:", name)
    print("\nBackup created:", backup_dir)
    print("Install complete. Run from project directory:")
    print("  source venv/bin/activate")
    print("  python -m pip install -U 'openai>=1.0' pydantic requests beautifulsoup4 pyyaml")
    print("  python -m compileall -q app.py core models")
    print("  python -m unittest discover -s tests -v")
    print("  python app.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
