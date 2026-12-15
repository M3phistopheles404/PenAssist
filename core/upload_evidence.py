"""Target-neutral file-upload evidence classification.

A successful HTTP POST is not evidence of a successful stored file.
Classifications rely on returned evidence; filesystem/server-log diagnosis
must be supplied independently and is not inferred from HTTP status.
"""
from __future__ import annotations

import re
from bs4 import BeautifulSoup


def summarize_response(body: str, limit: int = 400) -> str:
    plain = BeautifulSoup(body or '', 'html.parser').get_text(' ', strip=True)
    plain = re.sub(r'\s+', ' ', plain)
    # Don't accidentally retain session identifiers or arbitrary file content.
    plain = re.sub(r'(?i)PHPSESSID\s*[=:]\s*[^\s;]+', 'PHPSESSID=[REDACTED]', plain)
    marker = re.search(r'(?i)(?:move_uploaded_file\([^)]*\)|permission denied|not uploaded|uploaded successfully|successfully uploaded|upload failed|invalid file|only jpeg|only jpg|only png)', plain)
    if marker:
        return plain[max(0, marker.start()-45): marker.start()+limit][:limit]
    return plain[:limit]


def classify_upload_response(*, post_code: int | None, response_html: str,
                             fetch_code: int | None, fetch_body: str,
                             execution_marker: str) -> dict:
    """Return a bounded diagnostic classification; no unproved execution claims."""
    text = BeautifulSoup(response_html or '', 'html.parser').get_text(' ', strip=True)
    low = text.lower()
    result = {
        'post_http_code': post_code,
        'probe_http_code': fetch_code,
        'upload_response_excerpt': summarize_response(response_html),
        'execution_http_code': fetch_code,
        'stored_file_verified': False,
        'execution_verified': False,
        'status': 'INCONCLUSIVE',
        'finding': 'UPLOAD_OUTCOME_UNDETERMINED',
    }
    if post_code is None or post_code >= 500:
        result.update(status='ERROR', finding='UPLOAD_SERVER_ERROR',
                      evidence_note='The upload request failed at the HTTP/server level.')
    elif post_code >= 400 or post_code in (301, 302, 303, 307, 308, 401, 403):
        result.update(finding='UPLOAD_REQUEST_REJECTED',
                      evidence_note='The upload endpoint rejected/redirected the request; authentication may be required.')
    elif ('permission denied' in low or 'failed to open stream' in low or
          'unable to move' in low or 'move_uploaded_file()' in low):
        result.update(finding='UPLOAD_STORAGE_FAILED',
                      evidence_note='The application response reports that the uploaded file could not be saved.')
    elif any(msg in low for msg in ('was not uploaded', 'your image was not uploaded',
                                      'invalid file', 'file too large', 'only jpg', 'only jpeg',
                                      'only png')):
        result.update(finding='UPLOAD_REJECTED_BY_APPLICATION',
                      evidence_note='The application reports that the file was rejected.')
    elif fetch_code == 200 and fetch_body.strip() == execution_marker:
        result.update(status='COMPLETED', finding='PHP_UPLOAD_EXECUTION_DEMONSTRATED',
                      stored_file_verified=True, execution_verified=True,
                      evidence_note='An unpredictable fresh marker was produced by the uploaded executable proof.')
    elif fetch_code == 404:
        accepted = any(msg in low for msg in ('successfully uploaded', 'succesfully uploaded', 'file uploaded'))
        result.update(finding='UPLOAD_PROOF_NOT_FOUND_AFTER_POST',
                      evidence_note=('The application reports upload acceptance but the expected proof URL returned 404; verify the server-side destination/path.'
                        if accepted else 'The expected proof URL returned 404; a POST HTTP 200 does not prove storage. Inspect the application response and server logs.'))
    elif fetch_code in (401, 403):
        result.update(finding='UPLOADED_PROOF_ACCESS_DENIED',
                      evidence_note='The proof URL was access-denied; server-side storage and execution remain unverified.')
    elif fetch_code == 200:
        result.update(finding='UPLOAD_CONTENT_RETURNED_NO_EXECUTION_PROOF',
                      evidence_note='The proof URL responded but did not produce the expected marker. Execution is not verified.')
    else:
        result.update(evidence_note='Neither storage nor server-side execution could be verified from the responses.')
    return result
