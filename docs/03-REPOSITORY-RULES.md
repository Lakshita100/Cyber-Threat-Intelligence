# Repository Rules

## Branches

Use:

```text
main
develop
feature/<short-name>
fix/<short-name>
```

Never develop directly on `main`.

## Pull requests

Every feature must enter through a PR.

PR should contain:

- what changed
- why
- tests
- screenshots for UI changes
- breaking changes, if any

## Commits

Use short conventional messages:

```text
feat: add darknet paste adapter
fix: handle malformed paste HTML
docs: update collector contract
test: add IOC extraction cases
chore: update dependencies
```

## Ownership

Each person owns a module, but shared contracts are maintained centrally.

## Do not

- commit `.env`
- commit API keys
- commit cookies
- commit credentials
- commit raw sensitive collected material
- change shared schemas without notifying the team
- silently change dependency versions
- bypass tests to make CI green

## Source adapter rule

Every scraper must implement the same collector interface and emit the same normalized event shape.
