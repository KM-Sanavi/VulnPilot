
from fastapi import FastAPI

from app.api.v1.repositories import router as repositories_router
from app.api.v1.scans import router as scans_router
from app.api.v1.findings import router as findings_router
from app.api.v1.vulnerabilities import router as vulnerabilities_router


app = FastAPI(
    title="VulnPilot API",
    description="Evidence-Driven Application Security & Remediation Platform API",
    version="0.1.0",
)

app.include_router(repositories_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")
app.include_router(findings_router, prefix="/api/v1")
app.include_router(vulnerabilities_router, prefix="/api/v1")


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "vulnpilot-backend",
        "version": "0.1.0",
    }
