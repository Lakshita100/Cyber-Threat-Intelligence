from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.ai import router as ai_router
from app.api.alerts import router as alerts_router
from app.api.cases import router as cases_router
from app.api.collectors import router as collectors_router
from app.api.correlation_graph import router as correlation_graph_router
from app.api.correlations import router as correlations_router
from app.api.dashboard import router as dashboard_router
from app.api.findings import router as findings_router
from app.api.geo import router as geo_router
from app.api.investigations_v2 import router as investigations_v2_router
from app.api.iocs import router as iocs_router
from app.api.knowledge import router as knowledge_router
from app.api.notes import router as notes_router
from app.api.reports import router as reports_router
from app.api.research import router as research_router
from app.api.search import router as search_router
from app.api.settings import router as settings_router
from app.api.sources import router as sources_router
from app.api.threat_stories import router as threat_stories_router
from app.api.threats import router as threats_router
from app.sharing.taxii_server import discovery_router
from app.sharing.taxii_server import router as taxii_router

app = FastAPI(title="OSINT CTI Platform", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(sources_router)
app.include_router(findings_router)
app.include_router(correlations_router)
app.include_router(dashboard_router)
app.include_router(iocs_router)
app.include_router(threats_router)
app.include_router(alerts_router)
app.include_router(reports_router)
app.include_router(knowledge_router)
app.include_router(research_router)
app.include_router(ai_router)
app.include_router(cases_router)
app.include_router(notes_router)
app.include_router(search_router)
app.include_router(geo_router)
app.include_router(settings_router)
app.include_router(collectors_router)
app.include_router(threat_stories_router)
app.include_router(correlation_graph_router)
app.include_router(investigations_v2_router)
app.include_router(discovery_router)
app.include_router(taxii_router)

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
