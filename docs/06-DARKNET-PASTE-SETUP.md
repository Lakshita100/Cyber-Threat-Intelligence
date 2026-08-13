# Darknet Paste Sites — Team Member Guide

The Darknet Paste collector is one of the six collectors.

## Pipeline

```text
seed
 -> frontier
 -> Tor SOCKS5
 -> fetch
 -> parse
 -> sanitize
 -> IOC extraction
 -> defang
 -> deduplicate
 -> normalized event
 -> Redis
```

## Security requirements

The supplied architecture specifies:

- isolated/untrusted environment for scraping nodes
- strict egress rules
- SOCKS5 hostname resolution
- non-executing HTML parsing
- removal of scripts/iframes/forms/external resources before persistence
- isolated raw storage if raw snapshots are retained

## Important implementation rule

The collector must fail closed.

```text
Tor unavailable
      |
      +--> no direct request
      |
      +--> record error
      |
      +--> retry according to policy
```

## Recommended first milestone

Use a harmless local HTML fixture before any live source.

```text
tests/fixtures/sample_paste.html
```

Prove:

1. parser works
2. scripts do not execute
3. sanitization works
4. indicators are extracted
5. indicators are defanged
6. event validates
7. event reaches Redis
