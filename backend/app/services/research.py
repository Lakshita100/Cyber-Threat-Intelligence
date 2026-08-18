"""Research & References content: open CTI platforms and tools that informed
or are used by this project.

Only tools/projects this platform actually references or integrates with are
listed as integrated; everything else is documented as a reference to avoid
implying integration that does not exist.
"""

from __future__ import annotations

REFERENCES: list[dict] = [
    {
        "id": "ref-opencti",
        "category": "Key CTI Platforms",
        "name": "OpenCTI",
        "url": "https://www.opencti.io/",
        "description": "Open-source threat intelligence platform for storing, visualizing and sharing knowledge graphs of threats.",
        "relevance": "Reference architecture for CTI knowledge-graph analysis; informs our relationship graph and STIX-based sharing goals.",
        "integrated": False,
    },
    {
        "id": "ref-misp",
        "category": "Key CTI Platforms",
        "name": "MISP",
        "url": "https://www.misp-project.org/",
        "description": "Malware Information Sharing Platform: collaborative threat intelligence and IOC sharing.",
        "relevance": "Reference for IOC formats, classification and community sharing workflows.",
        "integrated": False,
    },
    {
        "id": "ref-threatkg",
        "category": "Key CTI Platforms",
        "name": "ThreatKG",
        "url": "https://github.com/THUDM/ThreatKG",
        "description": "Large-scale threat knowledge graph over threat intelligence reports.",
        "relevance": "Research inspiration for automated knowledge-graph construction from reports.",
        "integrated": False,
    },
    {
        "id": "ref-tinker",
        "category": "Key CTI Platforms",
        "name": "TINKER",
        "url": "https://github.com/CRED-CLUB/TINKER",
        "description": "An automated threat intelligence generation framework.",
        "relevance": "Research inspiration for automated intelligence generation from IOCs.",
        "integrated": False,
    },
    {
        "id": "ref-mitre-attack",
        "category": "Threat Databases",
        "name": "MITRE ATT&CK",
        "url": "https://attack.mitre.org/",
        "description": "Adversary tactics and techniques knowledge base.",
        "relevance": "Integrated: an evidence-based ATT&CK mapping provider ships in the enrichment stage.",
        "integrated": True,
    },
    {
        "id": "ref-abuse-ch",
        "category": "Threat Databases",
        "name": "Abuse.ch Feodo Tracker",
        "url": "https://feodotracker.abuse.ch/",
        "description": "C2 botnet IP blocklist and malware tracker.",
        "relevance": "Integrated: the Feodo collector ingests the ipblocklist feed.",
        "integrated": True,
    },
    {
        "id": "ref-otx",
        "category": "Threat Databases",
        "name": "AlienVault OTX",
        "url": "https://otx.alienvault.com/",
        "description": "Open Threat Exchange: collaborative threat intelligence with pulses and IOCs.",
        "relevance": "Integrated: OTX collector is part of the multi-source collector set.",
        "integrated": True,
    },
    {
        "id": "ref-nvd",
        "category": "Threat Databases",
        "name": "CVE / NVD",
        "url": "https://nvd.nist.gov/",
        "description": "National Vulnerability Database: CVE records with CVSS scores and references.",
        "relevance": "Integrated: the enrichment stage performs live NVD API 2.0 CVE lookups with caching and retries.",
        "integrated": True,
    },
    {
        "id": "ref-stix",
        "category": "Sharing Standards",
        "name": "STIX 2.1",
        "url": "https://oasis-open.github.io/cti-documentation/stix/intro",
        "description": "Structured Threat Information eXpression: standardized CTI object model.",
        "relevance": "Integrated: Level 4 sharing exports intelligence as STIX 2.1.",
        "integrated": True,
    },
    {
        "id": "ref-taxii",
        "category": "Sharing Standards",
        "name": "TAXII 2.1",
        "url": "https://oasis-open.github.io/cti-documentation/taxii/intro",
        "description": "Trusted Automated eXchange of Intelligence Information: transport for STIX.",
        "relevance": "Integrated: the platform runs a TAXII 2.1 server.",
        "integrated": True,
    },
    {
        "id": "ref-ipinfo",
        "category": "OSINT Tools",
        "name": "IP & Domain investigation",
        "url": "https://otx.alienvault.com/",
        "description": "Reputation and passive DNS lookups for IPs and domains.",
        "relevance": "Reference for the Threat Map's geolocation ambition; no external API key is embedded in the frontend.",
        "integrated": False,
    },
    {
        "id": "ref-tor",
        "category": "Dark Web & Forums",
        "name": "Tor",
        "url": "https://www.torproject.org/",
        "description": "Anonymity network used to reach onion services.",
        "relevance": "Integrated: dark-web collection fetches through a Tor SOCKS5 proxy with fail-closed enforcement.",
        "integrated": True,
    },
]


def catalog() -> dict:
    categories: dict[str, list[dict]] = {}
    for ref in REFERENCES:
        categories.setdefault(ref["category"], []).append(
            {k: v for k, v in ref.items() if k != "category"}
        )
    return {
        "categories": [{"name": k, "items": v} for k, v in categories.items()],
        "total": len(REFERENCES),
    }


__all__ = ["REFERENCES", "catalog"]
