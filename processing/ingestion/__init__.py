"""Ingestion layer: boundary between collectors and downstream processing."""

from .celery_app import celery_app
from .config import IngestionSettings

__all__ = ["IngestionSettings", "celery_app"]
