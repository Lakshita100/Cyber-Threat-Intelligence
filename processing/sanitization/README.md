# Sanitization

**Status:** architecture placeholder — the real implementation lives inside the
collectors.

## Purpose

Strip executable/embedded content from collected HTML **before it is stored or
parsed for indicators**, so no stored content can run script or exfiltrate
data (no stored XSS; safe rendering).

## How it works

Sanitization happens at collection time in each collector, not as a separate
pipeline stage:

- `collectors/darknet_paste/sanitizer.py` — strips `<script>`, `<iframe>`,
  `<form>` and event-handler attributes; rejects dangerous URL schemes
  (`javascript:`, `vbscript:`, `data:`); returns plain text content.
- `collectors/clearweb/sanitizer.py` — same policy for clear-web content; reused
  by the RSS collector.
- `collectors/darknet_sources/sanitization.py` — sanitization for the source
  registry crawler.

Parsing is also **non-executing**: collectors use `selectolax` (no JS, no
network fetches) and never render fetched pages.

## What the pipeline does

`processing/sanitization/` itself contains no code. Downstream,
`processing/extraction/` re-runs IOC extraction over the already-sanitized
content. Any new collector must apply the same sanitization policy before
publishing (see `collectors/README.md` and `docs/06-DARKNET-PASTE-SETUP.md`).