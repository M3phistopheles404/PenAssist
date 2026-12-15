#!/usr/bin/env python3
"""Audit generated clutter and remove it only after explicit --apply.

Never deletes source files, configs, test files, unrecognized non-empty folders,
existing sessions, venv, .git, backups, reports or user data.
"""
from __future__ import annotations
from pathlib import Path
import argparse
import json
import os

PROTECTED = {".git", "venv", ".venv", "sessions", "backups", ".tox", "node_modules", "reports"}
PRESERVE_DIRS = {"core", "models", "config", "tests", "scripts", "benchmarks"}


def audit(root: Path, apply: bool = False) -> dict:
    root = root.resolve(strict=True)
    if not (root / "app.py").is_file() or not (root / "core").is_dir():
        raise ValueError("Not a PenAssist project root (requires app.py and core/)")
    caches, empty, legacy = [], [], []
    # os.walk(topdown) avoids traversing large venv/session trees at all.
    visited = []
    planned_deletions = set()
    for here, dirs, files in os.walk(root, topdown=True, followlinks=False):
        here_path = Path(here)
        dirs[:] = [d for d in dirs if d not in PROTECTED and not (here_path / d).is_symlink()]
        visited.append(here_path)
        for name in files:
            path = here_path / name
            if path.is_symlink():
                continue
            rel = str(path.relative_to(root))
            if path.suffix == ".pyc":
                caches.append(rel)
                planned_deletions.add(path)
            elif here_path == root and name in ('install_update.py', 'README_V2_1.md', 'README_V2_2.md'):
                legacy.append(rel)
    for directory in sorted(visited, key=lambda x: len(x.parts), reverse=True):
        if directory == root or directory.name in PRESERVE_DIRS:
            continue
        if all(child in planned_deletions for child in directory.iterdir()):
            empty.append(str(directory.relative_to(root)))
            planned_deletions.add(directory)
    if apply:
        for rel in caches:
            (root / rel).unlink()
        for rel in sorted(empty, key=lambda x: len(Path(x).parts), reverse=True):
            (root / rel).rmdir()
    return {"project_root": str(root), "mode": "apply" if apply else "dry-run",
            "generated_bytecode_files": sorted(caches), "empty_folders": sorted(empty),
            "manual_review_only_legacy_candidates": sorted(legacy),
            "note": "Code, policies, docs, user data, sessions, backups and non-empty directories are never removed."}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('project_path')
    ap.add_argument('--apply', action='store_true')
    args = ap.parse_args()
    result = audit(Path(args.project_path), args.apply)
    print(json.dumps(result, indent=2))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
