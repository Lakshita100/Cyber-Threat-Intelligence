"""Knowledge base content: structured, maintainable cybersecurity articles.

Content is stored as plain data (not in React components) so it can be
edited, versioned, and extended independently of the UI. Each article is
rendered by the frontend with a lightweight markdown-lite renderer that
supports section headings (``## Heading``), bullet lists (``- item``),
numbered lists (``1. item``), inline ``code`` and **bold** spans. Text is
trusted maintainer content, not user input.
"""

from __future__ import annotations

CATEGORIES: dict[str, str] = {
    "cyber-threat-basics": "Cyber Threat Basics",
    "ioc-types": "IOC Types & Formats",
    "risk-scoring": "Risk Scoring",
    "mitre-attack": "MITRE ATT&CK",
    "threat-actors": "Threat Actor Profiles",
    "malware": "Malware",
    "mitigations": "Mitigation Strategies",
}

ARTICLES: list[dict] = [
    {
        "id": "cb-01",
        "category": "cyber-threat-basics",
        "title": "What is a Cyber Threat Intelligence (CTI) platform?",
        "summary": "How CTI platforms collect, enrich, correlate and operationalize threat data.",
        "body": """
## Overview

A Cyber Threat Intelligence platform aggregates threat data from multiple open
and closed sources, normalizes it into a common schema, enriches it with
context (vulnerabilities, ATT&CK techniques, reputation), correlates related
observations, and presents the result to analysts as actionable intelligence.

## How it works

The platform follows the pipeline:

- **Collect** - ingest from feeds, scanners, OSINT sources and manual analyst input.
- **Extract** - pull Indicators of Compromise (IOCs) out of raw content.
- **Enrich** - add CVSS/CVE data, source reliability and reputation context.
- **Correlate** - link shared indicators, techniques, vulnerabilities and campaigns.
- **Analyze & score** - compute risk scores and severity from explainable evidence.
- **Operationalize** - alert, visualize, report and share via STIX/TAXII.

## Why it matters

Without a central platform, threat data lives in silos and is hard to
correlate. A CTI platform turns fragmented observations into evidence-backed,
prioritized intelligence that analysts can act on quickly and defend decisions
with. Indicators are stored defanged for safe display, with confidence, risk
score, severity and full source provenance.
""",
    },
    {
        "id": "cb-02",
        "category": "cyber-threat-basics",
        "title": "The threat intelligence lifecycle",
        "summary": "The six stages of producing and consuming threat intelligence.",
        "body": """
## Overview

Threat intelligence is not a one-shot download - it is a continuous lifecycle
that turns raw data into decisions. Understanding the lifecycle helps analysts
know where a piece of intelligence comes from and how trustworthy it is.

## The stages

1. **Direction** - define what intelligence is needed and why.
2. **Collection** - gather data from open sources, feeds and internal telemetry.
3. **Processing** - extract indicators and normalize data into a common schema.
4. **Analysis** - enrich, correlate and score the evidence to produce meaning.
5. **Dissemination** - deliver alerts, reports and visualizations to consumers.
6. **Feedback** - refine requirements and sources based on outcomes.

## Why it matters

Each stage adds context and confidence. A score is only as good as the
collection and analysis behind it - which is why this platform surfaces source
provenance, first/last-seen timestamps and explainable scoring reasons instead
of presenting intelligence as a black box.
""",
    },
    {
        "id": "cb-03",
        "category": "cyber-threat-basics",
        "title": "Threat severity and prioritization",
        "summary": "How severity drives triage and operational response.",
        "body": """
## Overview

Not every indicator is worth the same level of attention. Severity
prioritization tells an analyst which observations deserve immediate triage
and which can be reviewed in a batch. Severity is derived from the risk score
and the weight of supporting evidence.

## Severity buckets

- **Critical** - imminent, high-impact activity with strong evidence (e.g. a
  CVE under active exploitation reaching a critical target).
- **High** - significant risk backed by reliable enrichment and correlation.
- **Medium** - notable but lower-confidence or lower-impact activity.
- **Low** - informational or weak-evidence observations.

## Why it matters

Prioritization focuses scarce analyst time on the highest-impact threats first
and prevents alert fatigue. When severity is explainable, escalation decisions
can be justified to leadership and response teams.
""",
    },
    {
        "id": "cb-04",
        "category": "cyber-threat-basics",
        "title": "How CTI platforms collect, enrich, correlate and operationalize data",
        "summary": "The end-to-end data flow from raw source to actionable intelligence.",
        "body": """
## Overview

A single threat feed is rarely enough. CTI platforms stitch together many
sources and apply context so that a lone IP address becomes part of a larger,
actionable story.

## Collection

Data enters through scheduled collectors (feeds, scanners, OSINT sources) and
manual analyst input. Every record keeps provenance: which source, which
collector, when it was observed, and a confidence value.

## Enrichment

Enrichment adds meaning to raw indicators:

- authoritative NVD CVSS data for CVEs,
- source reliability ratings,
- ATT&CK technique mappings where evidence supports them,
- deduplication and normalization across formats.

## Correlation

Correlation links what looks unrelated: two indicators that resolve to the
same infrastructure, events that share an ATT&CK technique, or a CVE that
appears across multiple campaigns. The relationship graph visualizes these
evidence-backed connections.

## Operationalization

The result feeds dashboards, investigations, alerts, reports and STIX/TAXII
sharing - closing the loop from raw data to real-world defensive action.
""",
    },
    {
        "id": "ioc-01",
        "category": "ioc-types",
        "title": "Indicators of Compromise (IOC)",
        "summary": "What IOCs are and how they are used in detection and investigation.",
        "body": """
## Overview

An Indicator of Compromise is a forensic artifact observed on a host or in
network traffic that suggests malicious activity. Common IOCs include IP
addresses, domains, URLs, email addresses, file hashes (MD5/SHA1/SHA256) and
CVEs.

## How they are used

- **Detection** - blocklists and detection rules flag known-bad artifacts.
- **Investigation** - analysts pivot from one IOC to related infrastructure
  and campaigns.
- **Correlation** - shared indicators across events reveal attacker patterns.

## Why it matters

IOC value decays over time. Confidence and first/last-seen timestamps help
analysts judge how trustworthy and current an indicator is. Defanging (e.g.
``45[.]84[.]107[.]174``) keeps indicators safe to display and copy without
accidentally navigating to hostile hosts.
""",
    },
    {
        "id": "ioc-02",
        "category": "ioc-types",
        "title": "IPv4 and IPv6 addresses",
        "summary": "Format, defanging, and how IP indicators are stored.",
        "body": """
## Overview

IP addresses identify hosts that communicate with or are targeted by an
adversary. Both IPv4 and IPv6 are supported in this platform's IOC model.

## Format and defanging

- IPv4 is stored defanged with dotted notation replaced, e.g.
  ``45[.]84[.]107[.]174``.
- IPv6 uses ``[:]`` markers, e.g. ``2001:db8:85a3[:]8d3[:]1319[:]8a2e``.
- Onion addresses (``.onion``) are a separate IOC type.

## Why it matters

Defanging is applied at collection/extraction time and reversed only when the
value is converted for machine use (e.g. STIX patterns). This makes indicators
safe to render without risking accidental navigation to hostile infrastructure.
""",
    },
    {
        "id": "ioc-03",
        "category": "ioc-types",
        "title": "Domains and URLs",
        "summary": "Domain, URL and email indicator formats.",
        "body": """
## Overview

Domains, URLs and email addresses are the most common human-facing indicators.
They are stored defanged so they cannot be clicked accidentally.

## Defanged formats

- Domains use ``[.]``: ``evil[.]example[.]com``.
- URLs use ``hxxps://``/``hxxp://`` scheme obfuscation plus ``[.]`` for dots.
- Emails use ``[@]`` and ``[.]`` markers: ``bad[@]example[.]com``.

## Extraction

The extractor recognizes domains, URLs, emails, IPv4, IPv6, onion addresses
and file hashes (md5/sha1/sha256). Defanged storage keeps the platform safe
for rendering while remaining reversible for machine use.
""",
    },
    {
        "id": "ioc-04",
        "category": "ioc-types",
        "title": "File hashes and CVEs",
        "summary": "Hash indicators and vulnerability identifiers.",
        "body": """
## Overview

File hashes (MD5, SHA1, SHA256) uniquely fingerprint malicious samples, while
CVEs identify public vulnerabilities that attackers exploit.

## Hash indicators

A matching hash across samples and reports lets analysts connect a new
artifact to known malware. Hashes are stored in lowercase hex form.

## CVE enrichment

This platform enriches CVEs with NVD data (CVSS score, description,
references) when a live lookup succeeds. CVE findings map to ATT&CK
AttackPattern nodes only on evidence, so the graph never fabricates a
technique association.
""",
    },
    {
        "id": "ioc-05",
        "category": "ioc-types",
        "title": "Email indicators",
        "summary": "Email addresses and email-based attack indicators.",
        "body": """
## Overview

Email addresses are a primary vector for phishing, credential theft and
malware delivery. Email indicators help detect malicious senders and
campaigns before the payload lands.

## What is tracked

- Sender and reply-to addresses involved in phishing or malware delivery.
- Subject lines, attachment hashes and URLs embedded in messages.
- Authentication posture (SPF/DKIM/DMARC) where available.

## Why it matters

Email IOCs pair naturally with blocklist rules and gateway filters. Defanged
email addresses (``bad[@]example[.]com``) keep artifacts safe to display while
remaining machine-convertible for detection rules and STIX patterns.
""",
    },
    {
        "id": "ioc-06",
        "category": "ioc-types",
        "title": "Onion and dark-web indicators",
        "summary": "Dark-web infrastructure and .onion indicators.",
        "body": """
## Overview

Adversaries increasingly host command-and-control, marketplaces and leak
sites on the dark web. Onion addresses identify Tor-hidden services used in
campaigns.

## Format

Onion addresses are stored as their own IOC type and defanged with
``hxxps://`` obfuscation plus ``[.]`` markers, e.g.
``hxxps://abc123example[.]onion``.

## Why it matters

Tracking onion infrastructure lets analysts map campaigns that operate across
the clearnet and dark web, revealing relationships that surface-only
intelligence would miss. Correlation can link a clearnet domain to a hidden
service through shared email addresses, hashes or operational patterns.
""",
    },
    {
        "id": "rs-01",
        "category": "risk-scoring",
        "title": "Risk scoring and severity",
        "summary": "How risk scores and severity buckets are derived from evidence.",
        "body": """
## Overview

Risk scores in this platform are 0-1 values blended from enrichment
(authoritative NVD CVSS where available), source reliability and correlation
evidence. Severity buckets (critical/high/medium/low) are derived from the
score, with NVD severity promoted when a CVE is present.

## Explainable scores

Scores are not a black box. The reasons behind a score are shown alongside
the number:

- CVSS value from authoritative NVD data,
- observed by multiple independent sources,
- shared ATT&CK technique across events,
- temporal proximity to active campaigns,
- co-occurrence with other high-risk indicators.

## Why it matters

Explainable scoring lets analysts trust, audit and defend prioritization
decisions - and lets the platform consistently triage thousands of
observations.
""",
    },
    {
        "id": "rs-02",
        "category": "risk-scoring",
        "title": "How evidence contributes to risk scoring",
        "summary": "The evidence signals that raise or lower a risk score.",
        "body": """
## Overview

A risk score aggregates multiple independent signals so no single weak source
can dominate the result. Each signal is recorded and shown to the analyst.

## Contributing signals

- **Enrichment quality** - authoritative NVD CVSS data carries high weight.
- **Source reliability** - trusted, long-lived sources add confidence.
- **Corroboration** - the same indicator observed by multiple sources.
- **Correlation** - shared techniques, CVEs or infrastructure with known
  campaigns.
- **Recency** - fresher observations are weighted more than stale ones.

## Why it matters

Aggregating evidence protects against false positives from a single misbehaving
source and gives every score a paper trail the analyst can follow back to the
raw observations.
""",
    },
    {
        "id": "rs-03",
        "category": "risk-scoring",
        "title": "Critical, High, Medium and Low severity",
        "summary": "Severity bands and the actions they imply.",
        "body": """
## Overview

Severity bands translate a continuous risk score into an operational language
everyone - analysts, responders, leadership - can act on consistently.

## Bands

- **Critical** - score in the highest band with strong evidence. Escalate
  immediately, notify response teams, and treat as an active or imminent
  incident.
- **High** - significant risk. Investigate promptly and consider containment.
- **Medium** - notable activity. Review and monitor for escalation.
- **Low** - informational or weak-evidence observations. Log and batch-review.

## Why it matters

Clear bands reduce triage ambiguity, prevent alert fatigue, and make
escalation decisions defensible. This platform displays the band, the score
and the underlying reasons side by side.
""",
    },
    {
        "id": "mitre-01",
        "category": "mitre-attack",
        "title": "MITRE ATT&CK framework",
        "summary": "Tactics, techniques and procedures for describing attacker behavior.",
        "body": """
## Overview

MITRE ATT&CK is a knowledge base of adversary tactics and techniques based on
real-world observations. It gives defenders a common vocabulary for describing
and comparing attacker behavior.

## Tactics and techniques

- **Tactics** are the "why" - the goal of an action: initial access,
  execution, persistence, exfiltration and more.
- **Techniques** are the "how" - the specific method: T1190 (Exploit
  Public-Facing Application), T1195.001 (Compromise Software Supply Chain), etc.

## Evidence-based mapping

This platform ships an evidence-based ATT&CK mapping: indicators map to
techniques only when content mentions a technique ID or a documented
CVE-to-technique relationship exists. The mapping degrades gracefully when the
catalog is unavailable.
""",
    },
    {
        "id": "mitre-02",
        "category": "mitre-attack",
        "title": "Tactics and techniques",
        "summary": "Understanding the tactic-to-technique hierarchy.",
        "body": """
## Overview

Every technique belongs to one or more tactics. Reading an ATT&CK matrix
tactics column-by-column shows the stages of an attack chain an adversary
moves through.

## How they relate

1. **Initial Access** - techniques for getting a foothold (T1190, T1566
   phishing).
2. **Execution & Persistence** - running code and surviving restarts.
3. **Privilege Escalation & Defense Evasion** - gaining rights and hiding.
4. **Discovery, Lateral Movement & Collection** - mapping and moving through
   the environment.
5. **Exfiltration & Impact** - stealing data or disrupting operations.

## Why it matters

Framing observations in ATT&CK terms turns isolated IOCs into a story: an
analyst can see which stage of the kill chain a finding corresponds to and
anticipate the next likely move.
""",
    },
    {
        "id": "mitre-03",
        "category": "mitre-attack",
        "title": "Mapping observed activity to ATT&CK techniques",
        "summary": "From indicators to techniques, and techniques to related events.",
        "body": """
## Overview

Once an indicator is mapped to an ATT&CK technique, the platform can find
other events whose indicators map to the same technique - a powerful
correlation signal (shared_technique contribution).

## The mapping rules

- A technique is associated only on evidence: content mentions a technique ID
  or a documented CVE-to-technique relationship exists.
- The technique catalog is versioned and stored in
  ``processing/enrichment/attack_data/``.
- Without the catalog, the mapping degrades gracefully and never fabricates a
  technique link.

## In the UI

ATT&CK techniques appear in the IOC investigation (Techniques section) and in
correlation reasons for related findings, so the analyst always sees the
evidence trail behind every technique label.
""",
    },
    {
        "id": "ta-01",
        "category": "threat-actors",
        "title": "Threat actors in this platform",
        "summary": "How threat actor knowledge is represented (evidence-only).",
        "body": """
## Overview

Threat actor, malware, campaign and tool entities are reserved in this
platform's Level 3 contract: they are never fabricated from an indicator
alone. They appear only where backend evidence supports them - for example a
documented CVE-to-technique mapping or a source record naming an actor.

## Direct vs derived evidence

The UI distinguishes direct evidence from derived/correlated relationships, so
an analyst always knows what is observed vs what is inferred.

## Why it matters

Attribution is easy to get wrong. Restricting actor claims to documented
evidence keeps the platform honest and prevents false accusations that damage
an investigation's credibility.
""",
    },
    {
        "id": "ta-02",
        "category": "threat-actors",
        "title": "Analyzing actor infrastructure",
        "summary": "Pivoting from IOCs to related infrastructure and campaigns.",
        "body": """
## Overview

A single IOC is a thread. Pulling it reveals an actor's infrastructure:
domains that resolve to the same IP, samples that call the same URL, CVEs the
campaign exploits.

## How to pivot

Start from IOC Search, open the investigation, then explore the relationship
graph to see evidence-backed neighbors:

- shared indicators,
- co-occurring indicators,
- shared vulnerabilities,
- shared ATT&CK techniques,
- temporal proximity.

## Why it matters

Correlation surfaces explainable reasons for every connection, so an analyst
can follow a thread across infrastructure and campaigns with confidence in
what is observed vs what is inferred.
""",
    },
    {
        "id": "ta-03",
        "category": "threat-actors",
        "title": "Campaign relationships",
        "summary": "How campaigns link actors, tools and infrastructure.",
        "body": """
## Overview

A campaign is a connected set of activity toward a goal - the same tooling,
infrastructure or techniques across many events. Recognizing campaigns turns
a pile of indicators into a strategic picture.

## What connects a campaign

- **Shared infrastructure** - the same domains, IPs or onion services.
- **Shared tooling** - identical hashes or malware family signatures.
- **Shared techniques** - a recurring ATT&CK pattern.
- **Shared targets** - the same industries, regions or technologies.

## Why it matters

Campaign awareness supports proactive defense: when a new indicator maps to a
known campaign, analysts can anticipate objectives and apply historical
mitigations instead of starting from scratch.
""",
    },
    {
        "id": "mal-01",
        "category": "malware",
        "title": "Malware families",
        "summary": "How malware families are identified and tracked.",
        "body": """
## Overview

A malware family is a group of samples that share code, behavior or
infrastructure. Family identification lets defenders respond with known
playbooks instead of reverse-engineering each sample from zero.

## How families are identified

- **Static hashes** - identical or similar file hashes across samples.
- **Behavioral similarity** - shared network calls, persistence methods, or
  evasion techniques.
- **Infrastructure reuse** - the same C2 domains or drop servers.

## Why it matters

Attaching a sample to a family instantly imports prior knowledge: indicators
to block, techniques to hunt for, and mitigations that have worked before.
This platform tracks family relationships only on evidence, never by guesswork.
""",
    },
    {
        "id": "mal-02",
        "category": "malware",
        "title": "Ransomware",
        "summary": "Ransomware behavior, impact and key indicators.",
        "body": """
## Overview

Ransomware encrypts victim data and demands payment for decryption. Modern
variants also exfiltrate data first, using double-extortion as leverage.

## Key indicators

- Mass file encryption (unusual file extension changes, ransom notes).
- Outbound data exfiltration ahead of encryption.
- Lateral movement and privilege escalation via RDP or exploited CVEs.
- Tor or onion infrastructure for payment and leak sites.

## Why it matters

Early detection of pre-encryption activity (exfiltration, lateral movement) is
the best defense. Indicators linked to ransomware should trigger immediate
containment and activation of offline backup restore procedures.
""",
    },
    {
        "id": "mal-03",
        "category": "malware",
        "title": "Credential stealers",
        "summary": "How stealers harvest credentials and what to watch for.",
        "body": """
## Overview

Credential stealers extract passwords, cookies, tokens and saved sessions from
infected hosts, then exfiltrate them for resale or use in further attacks.

## Typical behavior

- Keystroke logging and clipboard monitoring.
- Harvesting browser storage and password managers.
- Stealing authentication tokens and session cookies.
- Beaconing to C2 with the harvested data.

## Why it matters

Stolen credentials are a force multiplier for attackers - they enable
phishing, lateral movement and account takeover. Indicators of stealer
activity justify immediate credential rotation and MFA enforcement across the
affected scope.
""",
    },
    {
        "id": "mal-04",
        "category": "malware",
        "title": "Botnets",
        "summary": "Botnet structure, C2 infrastructure and defense.",
        "body": """
## Overview

A botnet is a network of compromised hosts (bots) controlled by an attacker
through command-and-control (C2) infrastructure. Botnets deliver spam, DDoS,
credential attacks and proxy services.

## Structure

- **Bots** - compromised endpoints executing commands.
- **C2 servers** - controllers issuing commands, often on fast-flux domains or
  onion services.
- **Management panels** - attacker dashboards orchestrating the swarm.

## Why it matters

Blocking a botnet's C2 infrastructure disrupts the entire swarm. Hunting for
common botnet indicators - repeated beaconing, known C2 domains and IPs -
lets defenders choke off the control channel before it causes damage.
""",
    },
    {
        "id": "mit-01",
        "category": "mitigations",
        "title": "Mitigation strategies for common attack types",
        "summary": "Practical mitigations for malware, phishing, ransomware and exploits.",
        "body": """
## Overview

Mitigations are organized by the attack type they counter. This platform's
reports derive mitigation recommendations from the observed threat categories
and severity of real findings.

## Mitigations by attack type

- **Malware** - keep signatures updated, use application allowlisting, monitor
  for outbound beaconing, maintain endpoint detection and response.
- **Phishing** - enforce MFA, conduct user awareness training, deploy URL
  filtering, validate sender domains with DMARC/DKIM/SPF.
- **Ransomware** - maintain offline backups with tested restore, restrict
  privilege, disable macro content by default, monitor for mass file
  encryption.
- **Exploits** - prioritize patching for CVE-scored vulnerabilities, use
  virtual patching, segment externally exposed services.

## Why it matters

Guidance tied to observed threat categories is actionable, not generic - an
analyst can hand a report to an operations team and the team knows exactly what
to fix first.
""",
    },
    {
        "id": "mit-02",
        "category": "mitigations",
        "title": "Defending against credential abuse",
        "summary": "Reducing the impact of stolen credentials and email-based attacks.",
        "body": """
## Overview

Credential abuse underpins most major breaches: stolen or phished credentials
grant attackers legitimate access that is hard to detect. Defense focuses on
making credentials harder to steal and less useful when stolen.

## Key defenses

- Enforce phishing-resistant MFA everywhere it can be applied.
- Rotate credentials after any suspected compromise.
- Monitor for anomalous logins, including impossible travel.
- Validate email authentication (SPF/DKIM/DMARC) to stop spoofing.

## Operationalizing indicators

Indicators like suspicious email addresses and malicious URLs in the threat
feed can be operationalized into blocklists and detection rules, turning
intelligence directly into defense.
""",
    },
    {
        "id": "mit-03",
        "category": "mitigations",
        "title": "IOC investigation workflow",
        "summary": "A repeatable workflow for investigating an IOC.",
        "body": """
## Overview

A structured workflow prevents missed steps and keeps investigations
repeatable and auditable. Every step maps to a feature in this platform.

## The workflow

1. **Classify** the IOC type (IP/domain/URL/hash/CVE).
2. **Check provenance** - which source, collector, when observed, confidence.
3. **Review enrichment** - CVE/CVSS, source reliability.
4. **Assess risk** - severity, risk score, explainable reasons.
5. **Pivot** - find related IOCs, shared indicators, techniques, CVE
   co-occurrence.
6. **Document** - save an investigation, open a case, add analyst notes.
7. **Act** - create alerts, generate a report, share via STIX/TAXII.

## Platform path

IOC Search -> Investigation -> Relationship Graph -> AI Insights -> Reports ->
Cases & Notes.
""",
    },
    {
        "id": "mit-04",
        "category": "mitigations",
        "title": "Threat containment and incident response",
        "summary": "Containing active threats and running the response lifecycle.",
        "body": """
## Overview

When an active threat is confirmed, speed and coordination matter. Containment
limits blast radius while the response lifecycle ensures the incident is
understood, documented and closed out.

## Containment steps

- Isolate affected hosts and revoke compromised credentials.
- Block confirmed C2, malicious domains and hashes at the edge.
- Preserve evidence and logs before destructive cleanup.
- Apply emergency patching for actively exploited CVEs.

## Response lifecycle

1. **Detect** - confirmed via alerts, IOCs or investigations.
2. **Contain** - stop the spread using evidence-backed indicators.
3. **Eradicate & recover** - clean affected systems, restore from verified
   backups.
4. **Post-incident** - document findings, update detections, feed lessons back
   into the threat intelligence lifecycle.
""",
    },
    {
        "id": "mit-05",
        "category": "mitigations",
        "title": "IOC blocking and threat monitoring",
        "summary": "Turning intelligence into blocklists and continuous monitoring.",
        "body": """
## Overview

Intelligence only pays off when it is operationalized. Blocking known-bad
indicators and monitoring for new activity closes the loop between detection
and defense.

## Blocking

- Export confirmed IOCs to blocklists for firewalls, DNS and email gateways.
- Share indicators via STIX/TAXII so partner teams can enforce them.
- Prioritize blocking by severity and recency - stale IOCs waste policy space.

## Monitoring

- Watch for re-observation of previously seen indicators (fresh sightings).
- Track source health: last collection, last success, last failure per source.
- Review last-updated timestamps on the dashboard and in Settings -> Data
  Sources to avoid acting on stale data.

## Why it matters

Threat intelligence decays. Continuous monitoring and source-health visibility
ensure decisions are based on current, reliable data rather than outdated
observations.
""",
    },
]


def catalog() -> dict:
    return {
        "categories": [
            {"key": k, "name": v, "count": sum(1 for a in ARTICLES if a["category"] == k)}
            for k, v in CATEGORIES.items()
        ],
        "articles": [
            {
                "id": a["id"],
                "category": a["category"],
                "title": a["title"],
                "summary": a["summary"],
                "body": a.get("body"),
                "references": a.get("references"),
            }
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