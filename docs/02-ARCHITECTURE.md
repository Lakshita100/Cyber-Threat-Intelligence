# System Architecture

The project is organized into five logical levels.

## Level 1 — Ingestion

Collectors gather public threat information.

Technologies proposed in project materials include Python/Scrapy, Celery and Redis. Darknet sources use Tor SOCKS5.

## Level 2 — Processing

Raw information is transformed into structured intelligence.

Pipeline:

```text
raw content
 -> parsing
 -> sanitization
 -> IOC/entity extraction
 -> defanging
 -> normalization
 -> deduplication
 -> enrichment
 -> NLP / threat intent
 -> risk score
```

## Level 3 — Storage and Correlation

PostgreSQL/Elasticsearch can store structured intelligence and Neo4j can represent relationships.

Example:

```text
Threat Actor -> Malware -> IoC -> Vulnerability -> ATT&CK Technique
```

## Level 4 — Sharing

Internal intelligence can be represented as STIX 2.1 and exposed through TAXII 2.1.

## Level 5 — Presentation

React/Tailwind dashboard provides:

- ingestion status
- threat overview
- risk distribution
- graph exploration
- search/investigation
- alerts
- historical intelligence

## Service boundaries

Collectors should publish normalized events. They should not directly modify frontend state or duplicate backend business logic.

```text
collector -> queue -> processing -> storage -> API -> frontend
```
