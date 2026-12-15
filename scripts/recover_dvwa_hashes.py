#!/usr/bin/env python3
"""Recover matching plaintext guesses from an existing local DVWA evidence JSON."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import argparse
import json
from core.dvwa_password_recovery import recover_md5


def main():
    p=argparse.ArgumentParser(description='Offline MD5 dictionary matching on an existing DVWA lab JSON evidence file. No network requests.')
    p.add_argument('evidence',type=Path,help='Previous demo_exploitation/*.json containing database_rows')
    p.add_argument('--wordlist',type=Path,default=None,help='Optional plaintext or .gz local wordlist')
    p.add_argument('--max-guesses',type=int,default=100000)
    p.add_argument('--max-seconds',type=float,default=12.0)
    args=p.parse_args()
    with args.evidence.open(encoding='utf-8') as f:
        record=json.load(f)
    rows=record.get('database_rows') or []
    if not rows:
        p.error('File does not have database_rows from a DVWA SQLi exploit record')
    recovered=recover_md5(rows,wordlist=args.wordlist,
                          max_guesses=args.max_guesses,max_seconds=args.max_seconds)
    print('OFFLINE MD5 DICTIONARY MATCHING — DVWA LAB ONLY')
    print('No hash decryption, login attempt, or network request is performed.\n')
    for row in recovered['results']:
        print(f"{row['username']:<16} " + (row['plaintext'] if row['recovered'] else '<not recovered>'))
    print(f"\nMatched {recovered['recovered_count']}/{len(recovered['results'])} hashes after "
          f"{recovered['tested_candidates']} guesses. Reason: {recovered['stop_reason']}")

if __name__=='__main__':
    main()
