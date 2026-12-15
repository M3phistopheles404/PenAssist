"""Bounded OFFLINE dictionary guesses against MD5 hashes extracted from the user's DVWA lab.

MD5 is one-way; recover only when a candidate has the same digest. No login
attempts, network requests, remote cracking service, or hardcoded mappings from
hashes to passwords. Use training data only; plaintext never goes to an API.
"""
from __future__ import annotations
import gzip
import hashlib
from pathlib import Path
import re
import time

# Small, transparent default dictionary that includes DVWA's documented seed
# passwords. Every match is computed from the observed hashes at runtime.
DEFAULT_CANDIDATES = (
    '123456', 'password', 'admin', 'admin123', 'letmein', 'abc123',
    'charley', 'password123', 'qwerty', '12345678', 'welcome', 'test',
    'secret', 'monkey', 'dragon', 'football', 'sunshine', 'iloveyou',
    'trustno1', 'passw0rd', '1234', '12345', 'root', 'toor', 'guest',
    'pablo', 'gordonb', '1337', 'Password1', 'Passw0rd!', 'adminadmin',
)
MD5_PATTERN = re.compile(r'[0-9a-f]{32}\Z', re.ASCII)


def dictionary_candidates(wordlist=None):
    if wordlist is None or not str(wordlist).strip():
        yield from DEFAULT_CANDIDATES
        return
    file = Path(wordlist).expanduser()
    if not file.is_file():
        raise FileNotFoundError(f'Local dictionary does not exist: {file}')
    opener = gzip.open if file.suffix == '.gz' else open
    with opener(file, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            guess = line.rstrip('\r\n')
            if guess and len(guess) <= 128:
                yield guess


def recover_md5(rows, *, wordlist=None, max_guesses=100_000, max_seconds=12.0):
    """Return exact dictionary matches and unmatched hash counts, no online traffic.

    Each recovery is conditional on computing an MD5 digest equality. Result
    ordering follows the input list, not the wordlist or a hardcoded mapping.
    """
    if not 1 <= int(max_guesses) <= 250_000 or not 0.1 <= float(max_seconds) <= 60:
        raise ValueError('Recovery budgets out of allowed range')
    valid = []
    for row in rows or []:
        if not isinstance(row, dict): continue
        digest = str(row.get('password_md5','')).lower()
        if MD5_PATTERN.fullmatch(digest):
            valid.append({'username':str(row.get('username',''))[:40], 'password_md5':digest})
    unmatched = {item['password_md5'] for item in valid}
    matched = {}
    start = time.monotonic()
    checked = 0
    stop_reason = 'WORDLIST_EXHAUSTED'
    for password in dictionary_candidates(wordlist):
        if checked >= int(max_guesses):
            stop_reason = 'GUESS_LIMIT'; break
        if time.monotonic() - start > float(max_seconds):
            stop_reason = 'TIME_LIMIT'; break
        checked += 1
        digest = hashlib.md5(password.encode('utf-8')).hexdigest()
        if digest in unmatched:
            matched[digest] = password
            unmatched.remove(digest)
            if not unmatched:
                stop_reason = 'ALL_MATCHED'; break
    else:
        stop_reason = 'WORDLIST_EXHAUSTED'
    recovered = [
        {'username':r['username'], 'password_md5':r['password_md5'],
         'recovered':r['password_md5'] in matched,
         'plaintext':matched.get(r['password_md5'])}
        for r in valid
    ]
    return {'status':'OFFLINE_DICTIONARY_MATCH', 'algorithm':'MD5',
            'dictionary':str(wordlist) if wordlist else 'BUILT_IN_DVWA_TRAINING_WORDS',
            'tested_candidates':checked, 'stop_reason':stop_reason,
            'recovered_count':sum(x['recovered'] for x in recovered),
            'unmatched_count':sum(not x['recovered'] for x in recovered),
            'results':recovered,
            'explanation':'Each recovered password produced the identical MD5 digest. Hashes not matched by the dictionary remain unknown; MD5 was not decrypted.'}
