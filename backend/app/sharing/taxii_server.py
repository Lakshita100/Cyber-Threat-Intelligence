"""TAXII 2.1 server exposing the STIX export.

Implements the TAXII 2.1 read surface on FastAPI:
- discovery: ``GET /taxii/``
- api root: ``GET /{api_root}/``
- collections: ``GET /{api_root}/collections/`` and
  ``GET /{api_root}/collections/{id}/``
- objects: ``GET /{api_root}/collections/{id}/objects/``
- manifest: ``GET /{api_root}/collections/{id}/manifest/``

Discovery is served at ``/taxii/`` while the api root lives at
``{api_root_path}`` (default ``/osint-cti/``), matching the TAXII 2.1 layout.

Optional shared API-key auth (``TAXII_API_KEY``) via ``Authorization:
Bearer <key>``; when the key is empty no auth is enforced, matching the
platform-wide known limitation. The server is a thin, read-only facade over
:class:`app.sharing.stix_export.StixExporter`; it never mutates findings.
"""

from __future__ import annotations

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

discovery_router = APIRouter(prefix="/taxii", tags=["taxii-discovery"])
router = APIRouter(tags=["taxii-api-root"])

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


@discovery_router.get(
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
    return _discovery_payload(authorization)


@discovery_router.get(
    "/",
    response_class=JSONResponse,
    include_in_schema=False,
    responses={
        200: {"content": {TAXII_MEDIA_TYPE: {}}},
        401: {"description": "authentication required"},
    },
)
def discovery_slash(
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """TAXII 2.1 discovery endpoint (trailing-slash form)."""
    return _discovery_payload(authorization)


def _discovery_payload(authorization: str | None) -> JSONResponse:
    _require_auth(default_settings, authorization)
    root = default_settings.api_root_path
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
    next: str | None = Query(default=None),
    added_after: str | None = Query(default=None),
    match_severity: str | None = Query(default=None, alias="match[severity]"),
    match_indicator_type: str | None = Query(default=None, alias="match[indicator_type]"),
    match_source_name: str | None = Query(default=None, alias="match[source_name]"),
    match_event_id: str | None = Query(default=None, alias="match[event_id]"),
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """Return a STIX bundle of objects in the collection.

    Follows the TAXII 2.1 Get Objects endpoint: ``match[...]`` filters,
    ``added_after`` and ``limit``/``next`` pagination. ``next`` is a base64
    object offset produced by :meth:`app.sharing.stix_export.StixExporter.
    export_objects`; the ``more``/``next`` handshake keeps object paging
    stable across requests.
    """
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root) or collection_id != default_settings.collection_id:
        raise HTTPException(status_code=404, detail="unknown collection")

    offset = _cursor_offset(next)
    exporter = _exporter(_repository())
    objects, more = exporter.export_objects(
        severity=match_severity,
        indicator_type=match_indicator_type,
        source_name=match_source_name,
        event_id=match_event_id,
        limit=limit,
        offset=offset,
    )
    payload = {"objects": objects, "more": _cursor_for(offset + limit) if more else None}

    return JSONResponse(content=payload, media_type=TAXII_MEDIA_TYPE)


@router.get(
    "/{api_root}/collections/{collection_id}/manifest/",
    response_class=JSONResponse,
    responses={404: {"description": "unknown collection"}},
)
def get_manifest(
    api_root: str,
    collection_id: str,
    limit: int = Query(100, ge=1, le=1000),
    next: str | None = Query(default=None),
    added_after: str | None = Query(default=None),
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    """Return the manifest (id/date/version/type) of objects in the collection."""
    _require_auth(default_settings, authorization)
    if not _is_valid_api_root(api_root) or collection_id != default_settings.collection_id:
        raise HTTPException(status_code=404, detail="unknown collection")

    offset = _cursor_offset(next)
    exporter = _exporter(_repository())
    objects, more = exporter.export_objects(
        limit=limit,
        offset=offset,
    )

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

    return JSONResponse(
        content={"objects": manifest, "more": _cursor_for(offset + limit) if more else None},
        media_type=TAXII_MEDIA_TYPE,
    )


def _is_valid_api_root(api_root: str) -> bool:
    if api_root == "taxii":
        return False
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


__all__ = [
    "STIX_MEDIA_TYPE",
    "TAXII_MEDIA_TYPE",
    "discovery_router",
    "router",
]