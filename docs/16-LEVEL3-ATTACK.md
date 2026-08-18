# Level 3 ATT&CK Mapping

How the platform maps observed indicators to MITRE ATT&CK Enterprise
techniques — and, equally important, when it refuses to.

## 1. Principles

1. **Evidence-only.** A technique is attached to an indicator only when there
   is concrete evidence in the platform's own data.
2. **Never from an indicator alone.** An IP, domain, or hash by itself is not
   mapped to a technique. Mapping an indicator alone would be fabrication.
3. **Degrade gracefully.** A missing or unreadable catalog yields no mapping —
   never an error, never a guessed id.

These rules are enforced in code (`processing/enrichment/attack.py`) and the
graph writer only persists `MAPPED_TO -> AttackPattern` edges that carry a
`reason` and `evidence` (see `docs/05-LEVEL3-CONTRACT.md` §3).

## 2. Evidence sources

### 2.1 Content mention (`reason = content_mention`, confidence 0.6)

If the collected record text contains a technique id in canonical form
(`\bT\d{4}(\.\d{3})?\b`, e.g. `T1190` or `T1059.001`), and the id resolves in
the versioned catalog, the indicator produced from that event is mapped to the
technique.

Confidence 0.6 because a source mentioning a technique id may be describing
unrelated tooling rather than reporting an intrusion using that technique.

### 2.2 Documented CVE → technique table (`reason = cve_mapping_table`, confidence 0.8)

A small, curated table of publicly documented CVE → technique associations is
maintained in `attack.py` (`_CVE_TECHNIQUE_MAPPINGS`). An indicator of type
`cve` maps to a technique only when:

- the finding's NVD lookup was successful (`lookup == "ok"`), and
- the CVE appears in the documented table.

| CVE | Technique | Public attribution |
|---|---|---|
| `CVE-2024-3094` | `T1195.001` (Compromise Software Dependencies and Development Tools) | XZ Utils backdoor (xz-utils/liblzma) attributed to software supply-chain compromise — CISA/industry reporting, 2024. |
| `CVE-2021-44228` | `T1190` (Exploit Public-Facing Application) | Log4Shell widely documented as exploited against public-facing Java applications — CISA KEV/industry reporting. |

Each row's `evidence` string (a short attribution sentence) is stored on the
`MAPPED_TO` edge and surfaced in correlation reasons. The table is deliberately
small: only associations with strong, stable public attribution are accepted.

## 3. Catalog

- Source: MITRE ATT&CK **Enterprise** dataset (STIX export).
- Location: `processing/enrichment/attack_data/techniques.json`.
- Contents: 858 technique objects, keyed by normalized id, each with `name`
  and `tactics`; plus `dataset_version` recorded from the source export
  (`master (latest object modified: …)`).
- `AttackCatalog` resolves ids case-insensitively and returns `None` for
  unknown ids (never a partial guess).

## 4. Downstream use

- `EnrichmentService` runs `AttackMappingProvider` alongside the NVD and
  source-reliability providers; output lands under `enrichment.attack_mapping`.
- `GraphWriter` persists `Indicator -> MAPPED_TO -> AttackPattern` for every
  mapped technique, copying `reason`, `evidence`, `mapping_confidence`, and the
  catalog `dataset_version` onto the edge/node.
- `CorrelationEngine` uses the resulting edges for the `shared_technique`
  contribution (`docs/15-LEVEL3-CORRELATION.md` §2).
- `GET /correlations/attack-patterns/{technique_id}` exposes technique details
  and the indicators/events mapped to it.

## 5. Adding a CVE mapping

1. Confirm strong public attribution (CISA, vendor advisory, or industry
   reporting) and a stable, well-known technique association.
2. Add a row to `_CVE_TECHNIQUE_MAPPINGS` with an evidence sentence.
3. Add the attribution to the table in §2.2.
4. Re-run `processing/tests/test_attack.py`; add a case for the new CVE.