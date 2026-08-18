# Contributing

1. Create a feature branch from the latest `main` (rebase before opening a PR).
2. Follow the shared folder structure.
3. Reuse shared models/contracts.
4. Add tests for new/changed code. Tests belong under a `tests/` directory so
   CI actually runs them.
5. Run the local verification suite before pushing — it mirrors CI:
   - `bash scripts/verify.sh` (macOS/Linux/Git Bash)
   - `scripts\verify.ps1` (Windows PowerShell)
   - or install it as a git pre-push hook: `bash scripts/install-hooks.sh`
     (`scripts\install-hooks.ps1` on Windows)
6. Open a PR against `main` (or `develop` if the team convention says so) and
   fill in the PR template — especially the **Scope checklist**.
7. Do not merge your own PR without team review.

## Scope rules

- A PR's diff must contain only files belonging to that feature. Reject
  foreign files (different projects, binaries, screenshots, root-level
  `config.py`/`requirements.txt`/`Dockerfile`, extra `.github/workflows`).
- Never commit empty files that look like command fragments (e.g. named
  `-p`, `-v`) — they break `git checkout` on Windows.
- No `.env`, API keys, tokens, or collected data in commits.