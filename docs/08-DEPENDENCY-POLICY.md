# Dependency Policy

Keep dependencies boring and explicit.

## Backend baseline

- FastAPI
- Pydantic
- requests / HTTP client
- Scrapy where useful
- BeautifulSoup/selectolax for safe HTML parsing
- redis-py
- Celery
- PostgreSQL driver
- Neo4j driver
- pytest
- ruff
- mypy

Do not add a dependency merely because it is popular.

Every new dependency should have:

1. clear purpose
2. license compatibility check
3. maintenance check
4. security review
5. version pin/range decision
