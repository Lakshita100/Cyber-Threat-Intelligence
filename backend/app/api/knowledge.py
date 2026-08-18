"""Level 5 knowledge base API."""

from fastapi import APIRouter, HTTPException, Query

from app.services import knowledge

router = APIRouter(prefix="/knowledge", tags=["knowledge"])


@router.get("")
def knowledge_catalog(q: str | None = Query(None)) -> dict:
    if q:
        return {"categories": [], "articles": knowledge.search(q), "total": len(knowledge.search(q))}
    return knowledge.catalog()


@router.get("/{article_id}")
def knowledge_article(article_id: str) -> dict:
    article = knowledge.get_article(article_id)
    if not article:
        raise HTTPException(status_code=404, detail="article not found")
    return article
