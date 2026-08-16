## Summary

## Changes

> List every file added/changed/deleted. Confirm the diff scope: only files
> related to this PR.

## Tests

Before opening this PR, run the local verification suite (it mirrors CI):
`bash scripts/verify.sh` (or `scripts\verify.ps1` on Windows).

- [ ] `ruff check backend processing collectors` passes
- [ ] `mypy -p app -p collectors -p processing` passes
- [ ] Unit tests pass (new/changed code has tests)
- [ ] Tests live under a `tests/` directory so CI actually runs them
- [ ] Integration tests
- [ ] Manual verification

## Scope checklist (review this before requesting review)

- [ ] Diff adds/changes only files belonging to this feature
- [ ] No foreign or unrelated files (different project, binaries, screenshots)
- [ ] No root-level files that belong to another app (`config.py`,
      `requirements.txt`, `Dockerfile`, `.streamlit/`, etc.)
- [ ] No changes under `.github/workflows/` unless the CI change is intentional
      and reviewed
- [ ] No accidental command-line junk files (e.g. files named `-p`, `-v`)
- [ ] Branched from the latest `main` (rebase if stale) so CI checks run
      against the current repo config

## Security

- [ ] No secrets committed (`.env`, API keys, tokens)
- [ ] No sensitive collected data committed
- [ ] No `eval`/`pickle`/unsafe deserialization; all SQL/Cypher parameterized

## Notes / Breaking Changes