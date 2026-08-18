"""TAXII 2.1 server exposing the STIX export.

Implements the TAXII 2.1 read surface on FastAPI:
- discovery: ``GET /taxii/``
- api root: ``GET /taxii/{api_root}/``
- collections: ``GET /taxii/{api_root}/collections/`` and
  ``GET /taxii/{api_root}/collections/{id}/``
- objects: ``GET /taxii/{api_root}/collections/{id}/objects/``
- manifest: ``GET /taxii/{api_root}/collections/{id}/manifest/``

Optional shared API-key auth (``TAXII_API_KEY``) via ``Authorization:
Bearer <key>``; when the key is empty no auth is enforced, matching the
platform-wide known limitation. The server is a thin, read-only facade over
:class:`app.sharing.stix_export.StixExporter`; it never mutates findings.
"""

from __future__ import annotations

import json
from base64 import b64decode, b64encode
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import JSONResponse

from app.services.findings import FindingsRepository

from .config import SharingSettings
from .config import settings as default_settings
from .stix_export import StixExporter

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"

router = APIRouter(prefix="/taxii", tags=["taxii"])

_FINDING_FILTERS = ("severity", "indicator_type", "source_name", "event_id")


def _exporter(repository: FindingsRepository) -> StixExporter:
    return StixExporter(repository, default_settings)


def _repository() -> FindingsRepository:
    from app.core.config import settings as app_settings

    return FindingsRepository(app_settings.postgres_url)


def _cursor_offset(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        return int(b64decode(cursor.encode()).decode())
    except (ValueError, UnicodeDecodeError) as err:
        raise HTTPException(status_code=400, detail="invalid cursor") from err


def _cursor_for(offset: int) -> str | None:
    if offset <= 0:
        return None
    return b64encode(str(offset).encode()).decode()


def _require_auth(settings: SharingSettings, authorization: str | None) -> None:
    if not settings.api_key:
        return
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or token.strip() != settings.api_key:
        raise HTTPException(status_code=401, detail="invalid credentials")


@router.get(
    "",
    response_class=JSONResponse,
    responses={
        200: {"content": {TAXII_MEDIA_TYPE: {}}},
        401: {"description": "authentication required"},
    },
)
def discovery(
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """TAXII 2.1 discovery endpoint."""
    _require_auth(default_settings, authorization)
    root = default_settings.api_root_path.rstrip("/")
    payload: dict[str, Any] = {
        "title": default_settings.identity_name,
        "description": default_settings.identity_description,
        "contact": "",
        "versions": ["taxii-2.1"],
        "default": root,
        "api_roots": [root],
    }
    return JSONResponse(content=payload, media_type=TAXII_MEDIA_TYPE)


@router.get(
    "/{api_root}/",
    response_class=JSONResponse,
    responses={404: {"description": "unknown api root"}},
)
def api_root_info(
    api_root: str,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """Return information about an api root."""
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root):
        raise HTTPException(status_code=404, detail="unknown api root")
    payload = {
        "title": default_settings.api_root_title,
        "description": default_settings.api_root_description,
        "versions": ["taxii-2.1"],
        "max_content_length": default_settings.max_content_length,
    }
    return JSONResponse(content=payload, media_type=TAXII_MEDIA_TYPE)


@router.get(
    "/{api_root}/collections/",
    response_class=JSONResponse,
    responses={404: {"description": "unknown api root"}},
)
def list_collections(
    api_root: str,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """List the collections available on an api root."""
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root):
        raise HTTPException(status_code=404, detail="unknown api root")
    payload = {"collections": [_collection_summary()]}
    return JSONResponse(content=payload, media_type=TAXII_MEDIA_TYPE)


@router.get(
    "/{api_root}/collections/{collection_id}/",
    response_class=JSONResponse,
    responses={404: {"description": "unknown collection"}},
)
def get_collection(
    api_root: str,
    collection_id: str,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """Return a single collection's metadata."""
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root) or collection_id != default_settings.collection_id:
        raise HTTPException(status_code=404, detail="unknown collection")
    return JSONResponse(content=_collection_summary(), media_type=TAXII_MEDIA_TYPE)


@router.get(
    "/{api_root}/collections/{collection_id}/objects/",
    response_class=JSONResponse,
    responses={404: {"description": "unknown collection"}},
)
def get_objects(
    api_root: str,
    collection_id: str,
    limit: int = Query(100, ge=1, le=1000),
    cursor: str | None = Query(default=None),
    added_after: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    indicator_type: str | None = Query(default=None),
    source_name: str | None = Query(default=None),
    event_id: str | None = Query(default=None),
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """Return a STIX bundle of objects in the collection.

    Supports TAXII pagination (``limit``/``cursor``) plus the platform's
    findings filters passed through as query parameters.
    """
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root) or collection_id != default_settings.collection_id:
        raise HTTPException(status_code=404, detail="unknown collection")

    offset = _cursor_offset(cursor)
    exporter = _exporter(_repository())
    bundle = exporter.export_bundle(
        severity=severity,
        indicator_type=indicator_type,
        source_name=source_name,
        event_id=event_id,
        limit=limit,
        offset=offset,
        dedupe=True,
    )
    parsed = json.loads(bundle.serialize())
    objects = parsed.get("objects", [])
    more = _cursor_for(offset + limit) if len(objects) == limit else None
    payload = {"objects": objects, "more": more}

    return JSONResponse(content=payload, media_type=STIX_MEDIA_TYPE)


@router.get(
    "/{api_root}/collections/{collection_id}/manifest/",
    response_class=JSONResponse,
    responses={404: {"description": "unknown collection"}},
)
def get_manifest(
    api_root: str,
    collection_id: str,
    limit: int = Query(100, ge=1, le=1000),
    cursor: str | None = Query(default=None),
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """Return the manifest (id/date/version/type) of objects in the collection."""
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root) or collection_id != default_settings.collection_id:
        raise HTTPException(status_code=404, detail="unknown collection")

    offset = _cursor_offset(cursor)
    exporter = _exporter(_repository())
    bundle = exporter.export_bundle(
        limit=limit,
        offset=offset,
        dedupe=True,
    )
    objects = json.loads(bundle.serialize()).get("objects", [])

    manifest = []
    for obj in objects:
        item = {
            "id": obj["id"],
            "date_added": _first_date(obj),
            "version": obj.get("spec_version", "2.1"),
            "media_type": STIX_MEDIA_TYPE,
        }
        obj_type = obj.get("type")
        if obj_type:
            item["type"] = obj_type
        manifest.append(item)

    more = _cursor_for(offset + limit) if len(manifest) == limit else None
    return JSONResponse(
        content={"objects": manifest, "more": more},
        media_type=TAXII_MEDIA_TYPE,
    )


def _is_valid_api_root(api_root: str) -> bool:
    return api_root == default_settings.api_root_path.strip("/")


def _collection_summary() -> dict[str, Any]:
    return {
        "id": default_settings.collection_id,
        "title": default_settings.collection_title,
        "description": default_settings.collection_description,
        "can_read": True,
        "can_write": False,
        "media_types": [STIX_MEDIA_TYPE],
    }


def _first_date(obj: dict[str, Any]) -> str:
    for key in ("created", "valid_from", "first_observed", "published"):
        value = obj.get(key)
        if value:
            return value
    return ""


__all__ = ["STIX_MEDIA_TYPE", "TAXII_MEDIA_TYPE", "router"]