from __future__ import annotations
import json, os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from .models import AuditRequest, AuditResult
from .engine import audit
from .store import AuditStore

store = AuditStore(os.getenv("VOICEGUARD_DB", "data/voiceguard.db"))
FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
SAMPLE_PATH = Path(__file__).resolve().parents[2] / "data" / "sample_conversations.json"


def seed_initial_demo_data() -> int:
    """Seed sample calls once so a fresh one-command deployment is demonstrable."""
    if store.summary("demo")["total_calls"] > 0:
        return 0
    samples = json.loads(SAMPLE_PATH.read_text())
    for item in samples:
        store.save(audit(AuditRequest.model_validate(item)))
    return len(samples)


@asynccontextmanager
async def lifespan(application: FastAPI):
    seed_initial_demo_data()
    yield


app = FastAPI(title="VOICEGUARD AI", version="0.1.0",
              description="Evidence-backed safety auditing for autonomous voice agents",
              lifespan=lifespan)

@app.get("/health")
def health():
    return {"status": "ok", "service": "voiceguard", "version": app.version}

@app.post("/api/v1/audits", response_model=AuditResult)
def create_audit(payload: AuditRequest):
    result = audit(payload)
    return store.save(result)

@app.get("/api/v1/audits/{call_id}", response_model=AuditResult)
def get_audit(call_id: str, tenant_id: str = Query(...)):
    result = store.get(tenant_id, call_id)
    if not result:
        raise HTTPException(status_code=404, detail="Audit not found")
    return result

@app.get("/api/v1/audits")
def list_audits(tenant_id: str = Query(...), limit: int = Query(100, ge=1, le=1000)):
    return [x.model_dump(mode="json") for x in store.list(tenant_id, limit)]

@app.get("/api/v1/metrics")
def metrics(tenant_id: str = Query("demo")):
    return store.summary(tenant_id)

@app.post("/api/v1/demo/seed")
def seed_demo():
    samples = json.loads(SAMPLE_PATH.read_text())
    output = []
    for item in samples:
        output.append(store.save(audit(AuditRequest.model_validate(item))).model_dump(mode="json"))
    return {"seeded": len(output), "audits": output}

if FRONTEND.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")

@app.get("/", response_class=HTMLResponse)
def dashboard():
    index = FRONTEND / "index.html"
    return index.read_text() if index.exists() else "<h1>VOICEGUARD API is running</h1>"
