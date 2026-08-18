"""Level 5 analyst notes API.

Notes are stored plain text and sanitized server-side before persistence.
Content is rendered as text by the frontend; HTML is never trusted.
"""

import html

from fastapi import APIRouter, HTTPException

from app.core.config import settings
from app.services.level5 import Level5Store

router = APIRouter(prefix="/notes", tags=["notes"])


def _store() -> Level5Store:
    store = Level5Store(settings.postgres_url)
    store.init_schema()
    return store


@router.post("")
def create_note(target_type: str, target_id: str, content: str, author: str = "analyst") -> dict:
    if not content.strip():
        raise HTTPException(status_code=422, detail="content is required")
    if len(content) > 10_000:
        raise HTTPException(status_code=422, detail="content too long")
    # Server-side sanitization: strip tags/entities so no HTML is stored.
    sanitized = html.escape(content.strip())
    return _store().add_note(target_type, target_id, sanitized, author=author)


@router.get("")
def list_notes(target_type: str, target_id: str) -> list[dict]:
    return _store().list_notes(target_type, target_id)
