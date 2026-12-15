#!/usr/bin/env python3
"""Run: python scripts/evaluate_benchmark.py --report report.json --ground-truth labels.json --out benchmark.json"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.benchmarking import evaluate_report


def main():
    ap = argparse.ArgumentParser(description="Evaluate reported findings against independent ground-truth labels (offline)")
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--ground-truth", type=Path, required=True)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    data = evaluate_report(json.loads(args.report.read_text()),
                           json.loads(args.ground_truth.read_text()))
    rendered = json.dumps(data, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n")
        print("Benchmark saved:", args.out)
    else:
        print(rendered)


if __name__ == "__main__":
    main()
