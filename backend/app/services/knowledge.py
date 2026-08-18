"""Knowledge base content: structured, maintainable cybersecurity articles.

Content is stored as plain data (not in React components) so it can be
edited, versioned, and extended independently of the UI. Each article is
markdown-rendered by the frontend; text is trusted maintainer content, not
user input.
"""

from __future__ import annotations

CATEGORIES: dict[str, str] = {
    "cyber-threat-basics": "Cyber Threat Basics",
    "ioc-types": "IOC Types & Formats",
    "threat-actors": "Threat Actor Profiles",
    "mitre-attack": "MITRE ATT&CK",
    "mitigations": "Mitigation Strategies",
    "best-practices": "Cybersecurity Best Practices",
}

ARTICLES: list[dict] = [
    {
        "id": "cb-01",
        "category": "cyber-threat-basics",
        "title": "What is a Cyber Threat Intelligence (CTI) platform?",
        "summary": "How CTI platforms collect, enrich, correlate and operationalize threat data.",
        "body": """
A Cyber Threat Intelligence platform aggregates threat data from multiple
open and closed sources, normalizes it into a common schema, enriches it
with context (vulnerabilities, ATT&CK techniques, reputation), correlates
related observations, and presents the result to analysts as actionable
intelligence.

This platform follows the pipeline: collect -> extract -> enrich -> correlate
-> analyze -> score -> visualize -> alert -> report. Indicators of Compromise
(IOCs) are defanged for safe display and stored with confidence, risk score,
severity and full source provenance.
""",
    },
    {
        "id": "cb-02",
        "category": "cyber-threat-basics",
        "title": "Indicators of Compromise (IOC)",
        "summary": "What IOCs are and how they are used in detection and investigation.",
        "body": """
An Indicator of Compromise is a forensic artifact observed on a host or in
network traffic that suggests malicious activity. Common IOCs include IP
addresses, domains, URLs, email addresses, file hashes (MD5/SHA1/SHA256) and
CVEs.

IOCs are used for detection (blocklists, detections) and for investigation
(pivoting from one IOC to related infrastructure). Their value decays over
time; confidence and first/last-seen timestamps help analysts judge how
trustworthy and current an indicator is.
""",
    },
    {
        "id": "cb-03",
        "category": "cyber-threat-basics",
        "title": "Risk scoring and severity",
        "summary": "How risk scores and severity buckets are derived from evidence.",
        "body": """
Risk scores in this platform are 0-1 values blended from enrichment
(authoritative NVD CVSS where available), source reliability and correlation
evidence. Severity buckets (critical/high/medium/low) are derived from the
score, with NVD severity promoted when a CVE is present.

Scores are explainable: the reasons behind a score (CVSS value, observed by
multiple sources, shared ATT&CK technique, temporal proximity, co-occurrence)
are shown alongside the number rather than presented as a black box.
""",
    },
    {
        "id": "ioc-01",
        "category": "ioc-types",
        "title": "IPv4 and IPv6 addresses",
        "summary": "Format, defanging, and how IP indicators are stored.",
        "body": """
IPv4 addresses are stored defanged with the dotted notation replaced, e.g.
``45[.]84[.]107[.]174`` so they are safe to display and copy without
accidentally navigating to the address. IPv6 uses ``[:]`` markers.

This platform supports ipv4, ipv6 and onion address types. Defanging is
applied at collection/extraction time and reversed only when the value is
converted for machine use (e.g. STIX patterns).
""",
    },
    {
        "id": "ioc-02",
        "category": "ioc-types",
        "title": "Domains and URLs",
        "summary": "Domain, URL and email indicator formats.",
        "body": """
Domains are defanged with ``[.]`` (e.g. ``evil[.]example[.]com``). URLs use
``hxxps://``/``hxxp://`` scheme obfuscation plus ``[.]`` for dots. Emails use
``[@]`` and ``[.]`` markers.

The extractor recognizes domains, URLs, emails, IPv4, IPv6, onion addresses
and file hashes (md5/sha1/sha256). Defanged storage keeps the platform safe
for rendering without risking accidental navigation to hostile hosts.
""",
    },
    {
        "id": "ioc-03",
        "category": "ioc-types",
        "title": "File hashes and CVEs",
        "summary": "Hash indicators and vulnerability identifiers.",
        "body": """
File hashes (MD5, SHA1, SHA256) uniquely fingerprint malicious samples.
CVEs (Common Vulnerabilities and Exposures) identify public vulnerabilities;
this platform enriches CVEs with NVD data (CVSS score, description,
references) when a live lookup succeeds.

CVE findings map to AttackPattern (ATT&CK technique) nodes only on evidence,
so the graph never fabricates a technique association.
""",
    },
    {
        "id": "ta-01",
        "category": "threat-actors",
        "title": "Threat actors in this platform",
        "summary": "How threat actor knowledge is represented (evidence-only).",
        "body": """
Threat actor, malware, campaign and tool entities are reserved in this
platform's Level 3 contract: they are never fabricated from an indicator
alone. They appear only where backend evidence supports them (for example a
documented CVE-to-technique mapping or a source record naming an actor).

The UI distinguishes direct evidence from derived/correlated relationships,
so an analyst always knows what is observed vs what is inferred.
""",
    },
    {
        "id": "ta-02",
        "category": "threat-actors",
        "title": "Analyzing actor infrastructure",
        "summary": "Pivoting from IOCs to related infrastructure and campaigns.",
        "body": """
Analysts pivot from a single IOC to related infrastructure: the IP that a
domain resolves to, the URL that a malware sample contacts, the CVE a
campaign exploits. This platform's correlation engine surfaces shared
indicators, co-occurring indicators, shared vulnerabilities, shared ATT&CK
techniques and temporal proximity as explainable reasons.

Start from IOC Search, open the investigation, then explore the relationship
graph to see evidence-backed neighbors.
""",
    },
    {
        "id": "mitre-01",
        "category": "mitre-attack",
        "title": "MITRE ATT&CK framework",
        "summary": "Tactics, techniques and procedures for describing attacker behavior.",
        "body": """
MITRE ATT&CK is a knowledge base of adversary tactics and techniques based on
real-world observations. Tactics are the "why" (initial access, execution,
persistence, exfiltration...); techniques are the "how" (T1190 - Exploit
Public-Facing Application, T1195.001 - Compromise Software Supply Chain...).

This platform ships an evidence-based ATT&CK mapping: indicators map to
techniques only when content mentions a technique ID or a documented
CVE-to-technique relationship exists. The mapping degrades gracefully when
the catalog is unavailable.
""",
    },
    {
        "id": "mitre-02",
        "category": "mitre-attack",
        "title": "Using ATT&CK in investigations",
        "summary": "Mapping IOCs to techniques and finding related events.",
        "body": """
Once an indicator is mapped to an ATT&CK technique, the platform can find
other events whose indicators map to the same technique - a powerful
correlation signal (shared_technique contribution). The technique catalog is
versioned and stored in ``processing/enrichment/attack_data/``.

In the UI, ATT&CK techniques appear in the IOC investigation (Techniques
section) and in correlation reasons for related findings.
""",
    },
    {
        "id": "mit-01",
        "category": "mitigations",
        "title": "Mitigation strategies for common attack types",
        "summary": "Practical mitigations for malware, phishing, ransomware and exploits.",
        "body": """
- **Malware**: keep signatures updated, use application allowlisting,
  monitor for outbound beaconing, maintain endpoint detection and response.
- **Phishing**: enforce MFA, conduct user awareness training, deploy URL
  filtering, validate sender domains with DMARC/DKIM/SPF.
- **Ransomware**: maintain offline backups with tested restore, restrict
  privilege, disable macro content by default, monitor for mass file
  encryption.
- **Exploits**: prioritize patching for CVE-scored vulnerabilities, use
  virtual patching, segment externally exposed services.

Mitigation recommendations in this platform's reports are derived from the
observed threat categories and severity of real findings.
""",
    },
    {
        "id": "mit-02",
        "category": "mitigations",
        "title": "Defending against credential abuse",
        "summary": "Reducing the impact of stolen credentials and email-based attacks.",
        "body": """
Enforce phishing-resistant MFA, rotate credentials after suspected
compromise, monitor for anomalous logins (impossible travel), and validate
email authentication (SPF/DKIM/DMARC). Indicators like suspicious email
addresses and malicious URLs in the threat feed can be operationalized into
blocklists and detection rules.
""",
    },
    {
        "id": "bp-01",
        "category": "best-practices",
        "title": "Analyst investigation workflow",
        "summary": "A repeatable workflow for investigating an IOC.",
        "body": """
1. **Classify** the IOC type (IP/domain/URL/hash/CVE).
2. **Check provenance** - which source, collector, when observed, confidence.
3. **Review enrichment** - CVE/CVSS, source reliability.
4. **Assess risk** - severity, risk score, explainable reasons.
5. **Pivot** - find related IOCs, shared indicators, techniques, CVE co-occurrence.
6. **Document** - save an investigation, open a case, add analyst notes.
7. **Act** - create alerts, generate a report, share via STIX/TAXII.

This platform supports each step: IOC Search -> Investigation -> Relationship
Graph -> AI Insights -> Reports -> Cases & Notes.
""",
    },
    {
        "id": "bp-02",
        "category": "best-practices",
        "title": "Data freshness and source health",
        "summary": "Why provenance and freshness matter for decision-making.",
        "body": """
Threat intelligence decays. An IOC observed months ago may no longer be
relevant; a source that has not collected successfully recently may be stale
or offline. This platform surfaces:

- last collection / last success / last failure per source,
- last updated timestamps on the dashboard,
- source health and status in Settings -> Data Sources.

Analysts should weight recency and source reliability alongside confidence
when making decisions.
""",
    },
]


def catalog() -> dict:
    return {
        "categories": [{"key": k, "name": v} for k, v in CATEGORIES.items()],
        "articles": [
            {"id": a["id"], "category": a["category"], "title": a["title"], "summary": a["summary"]}
            for a in ARTICLES
        ],
        "total": len(ARTICLES),
    }


def get_article(article_id: str) -> dict | None:
    for article in ARTICLES:
        if article["id"] == article_id:
            return article
    return None


def search(query: str) -> list[dict]:
    q = query.strip().lower()
    if not q:
        return []
    return [
        {"id": a["id"], "category": a["category"], "title": a["title"], "summary": a["summary"]}
        for a in ARTICLES
        if q in a["title"].lower() or q in a["summary"].lower() or q in (a.get("body") or "").lower()
    ]


__all__ = ["ARTICLES", "CATEGORIES", "catalog", "get_article", "search"]
