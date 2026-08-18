"""Global search (Level 5).

Searches across persisted findings, knowledge base and research references
using real data. Type-aware results distinguish findings, knowledge articles
and references.
"""

from __future__ import annotations

from app.services import knowledge, research
from app.services.iocs import IOCSearch


class GlobalSearch:
    """Type-aware search across platform content."""

    def __init__(self, ioc_search: IOCSearch) -> None:
        self._iocs = ioc_search

    def search(self, query: str, *, limit: int = 10) -> dict:
        q = (query or "").strip()
        if not q:
            return {"query": q, "results": [], "total": 0}

        results: list[dict] = []
        if len(q) >= 2:
            ioc_page = self._iocs.search(q, limit=limit)
            for item in ioc_page.get("items", []):
                results.append(
                    {
                        "type": "finding",
                        "title": str(item["indicator_value"]),
                        "subtitle": f"{item['indicator_type']} · {item['source_name']} · {item['severity']}",
                        "ref": {"kind": "finding", "id": item["id"]},
                        "score": item.get("risk_score"),
                        "ioc": {"type": item.get("indicator_type"), "value": item.get("indicator_value")},
                    }
                )
            for article in knowledge.search(q):
                results.append(
                    {
                        "type": "knowledge",
                        "title": article["title"],
                        "subtitle": f"Knowledge Base · {article['category']}",
                        "ref": {"kind": "knowledge", "id": article["id"]},
                        "score": None,
                    }
                )
            for ref in research.REFERENCES:
                if q.lower() in ref["name"].lower() or q.lower() in ref["description"].lower():
                    results.append(
                        {
                            "type": "reference",
                            "title": ref["name"],
                            "subtitle": f"Research · {ref['category']}",
                            "ref": {"kind": "reference", "id": ref["id"]},
                            "score": None,
                        }
                    )

        return {"query": q, "results": results[: limit * 3], "total": len(results)}
