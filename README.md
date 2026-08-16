# OSINT-Based Cyber Threat Intelligence Platform

A modular OSINT-based Cyber Threat Intelligence platform for collecting public threat data, extracting indicators, enriching and scoring intelligence, correlating relationships, storing results, exposing APIs, and presenting analyst-facing dashboards.

## Repository rule

This repository is the **shared base** for all six team members. Do not create a separate project structure for individual modules.

### Current collector ownership

1. Abuse.ch Feodo Tracker
2. RSS / Security Blogs
3. AlienVault OTX
4. Generic Clear Web
5. Darknet Paste Sites
6. Darknet Underground Forums

The Darknet Paste Sites collector is designed to use Tor SOCKS5 and must fail closed if Tor is unavailable.

## Architecture

```text
                PUBLIC SOURCES
                     |
        +------------+------------+
        |                         |
     CLEAR WEB                 DARK WEB
        |                         |
     Scrapers                    Tor
        |                         |
        +------------+------------+
                     |
              CELERY + REDIS
                     |
              RAW INGESTION
                     |
        +------------+-------------+
        |                          |
   EXTRACTION                  SANITIZATION
        |                          |
        +------------+-------------+
                     |
              IOC / ENTITY DATA
                     |
          ENRICHMENT + AI/NLP
                     |
                RISK SCORE
                     |
          +----------+----------+
          |                     |
      PostgreSQL             Neo4j
          |                     |
          +----------+----------+
                     |
               FastAPI Backend
                     |
          +----------+----------+
          |                     |
       Dashboard            STIX/TAXII
```

## Development rule

Before parallel development, the team must agree on:

- shared observation/event schema
- shared finding schema
- API contract
- source naming convention
- severity vocabulary
- logging format
- branch/PR rules

See `docs/`.
