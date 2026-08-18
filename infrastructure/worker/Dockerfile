FROM python:3.11-slim

WORKDIR /app

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend /app/backend
COPY processing /app/processing
COPY collectors /app/collectors

ENV PYTHONPATH=/app:/app/backend

CMD ["celery", "-A", "processing.ingestion.celery_app:celery_app", "worker", "--beat", "-l", "info", "-Q", "cti.ingestion,celery"]
