# Before publishing PenAssist

- [ ] Confirm ownership and permission to publish all source code and assets.
- [ ] Verify repository paths and README claims against the final local code.
- [ ] Check whether the project already has a Git repository and historical commits.
- [ ] Check source, environment files, notebooks, configuration and commit history for API keys, tokens, usernames, passwords, and session cookies.
- [ ] Remove or sanitize real session folders, raw scan results, saved proofs, uploaded files, database exports, browser profiles, logs and sensitive IP information.
- [ ] Review test fixtures and screenshots for usernames, cookies, tokens or personal data.
- [ ] Add a representative, sanitized execution-flow diagram and 2–3 demo screenshots if desired.
- [ ] Document external dependencies accurately (requirements.txt, tools, supported OS).
- [ ] Run available local tests and capture the exact pass/fail output.
- [ ] Verify `git status --short --ignored`, `git diff --cached --stat`, and `git diff --cached` before committing.
- [ ] Enable GitHub secret scanning / push protection where available.
- [ ] If secrets were ever committed, revoke/rotate the credential and clean history BEFORE publishing; .gitignore alone does not remove existing Git history.
- [ ] Confirm repository becomes public only after the above checks are complete.
- [ ] Pin repository to your GitHub profile and add the link to your resume and LinkedIn Featured section.
