from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.correlations import router as correlations_router
from app.api.findings import router as findings_router
from app.api.sources import router as sources_router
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
app.include_router(discovery_router)
app.include_router(taxii_router)

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
