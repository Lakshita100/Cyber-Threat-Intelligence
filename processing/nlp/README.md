# NLP / Threat Intent

**Status:** reserved — no implementation yet (see `ml/README.md`).

## Purpose (planned)

Analyze collected content to derive **threat intent**: classify language
(e.g. "credential dump", "ransomware", "zero-day discussion"), extract actors,
and label intent so downstream scoring and correlation can use semantic signals
beyond raw indicators.

## Current reality

The pipeline (`processing/ingestion/pipeline.py::process_event`) does not run an
NLP stage today. Threat-intent-style intelligence is approximated by:

- Regex-based IOC extraction (`processing/extraction/service.py`) and defanging.
- Evidence-based enrichment (`processing/enrichment/`) — NVD CVE lookup,
  MITRE ATT&CK mapping (only on explicit content mentions or the documented
  CVE→technique table), and source reliability.
- Deterministic risk scoring (`processing/scoring/service.py`) driven by type
  weight + source reliability + CVSS.

When an NLP stage is added it should slot between extraction and scoring, must
not fail the pipeline (matching the enrichment provider contract), and must
never fabricate entities that collectors cannot evidence
(`docs/05-LEVEL3-CONTRACT.md` §8 reserves `ThreatActor`/`Malware`/`Campaign`).