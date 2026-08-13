# Development Setup

## Prerequisites

Install:

- Git
- Python 3.11+
- Docker Desktop
- WSL2 on Windows
- Node.js LTS
- VS Code

Scrapy officially supports Python 3.10+ and recommends a dedicated virtual environment. Python's `venv` provides isolated project environments. Redis provides the Python `redis-py` client.

## Clone

```bash
git clone <TEAM_REPOSITORY_URL>
cd osint-cti-platform
```

## Python environment

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Then:

```bash
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
```

## Frontend

```bash
cd frontend
npm install
cd ..
```

## Environment

```bash
cp .env.example .env
```

Never commit `.env`.

## Start infrastructure

```bash
docker compose up -d
```

Check:

```bash
docker compose ps
```

## Stop infrastructure

```bash
docker compose down
```

## Verify Python

```bash
python --version
pip --version
```

## Verify Redis

```bash
docker compose exec redis redis-cli ping
```

Expected:

```text
PONG
```

## First development target

Do not start by connecting every external source.

First verify:

```text
fixture -> collector -> normalized event -> Redis
```

Then add real sources one at a time.
