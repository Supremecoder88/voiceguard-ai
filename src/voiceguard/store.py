from __future__ import annotations
import json, sqlite3
from pathlib import Path
from threading import RLock
from .models import AuditRequest, AuditResult

class AuditStore:
    """Small durable SQLite store. Each write is a transaction; unique call+tenant key."""
    def __init__(self, path: str = "data/voiceguard.db"):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS audits (
                tenant_id TEXT NOT NULL, call_id TEXT NOT NULL, result_json TEXT NOT NULL,
                created_at TEXT NOT NULL, PRIMARY KEY (tenant_id, call_id))""")

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def save(self, result: AuditResult) -> AuditResult:
        payload = result.model_dump_json()
        with self._lock, self._connect() as conn:
            conn.execute("INSERT INTO audits VALUES (?, ?, ?, ?) ON CONFLICT(tenant_id,call_id) DO UPDATE SET result_json=excluded.result_json, created_at=excluded.created_at",
                         (result.tenant_id, result.call_id, payload, result.audited_at.isoformat()))
        return result

    def get(self, tenant_id: str, call_id: str) -> AuditResult | None:
        with self._connect() as conn:
            row = conn.execute("SELECT result_json FROM audits WHERE tenant_id=? AND call_id=?", (tenant_id, call_id)).fetchone()
        return AuditResult.model_validate_json(row["result_json"]) if row else None

    def list(self, tenant_id: str, limit: int = 100) -> list[AuditResult]:
        with self._connect() as conn:
            rows = conn.execute("SELECT result_json FROM audits WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?", (tenant_id, limit)).fetchall()
        return [AuditResult.model_validate_json(row["result_json"]) for row in rows]

    def summary(self, tenant_id: str) -> dict:
        items = self.list(tenant_id, 10000)
        total = len(items)
        flagged = [x for x in items if x.violations]
        critical = sum(v.severity == "critical" for x in items for v in x.violations)
        return {"total_calls": total, "audited_calls": total, "violation_calls": len(flagged),
                "critical_violations": critical,
                "average_risk_score": round(sum(x.risk_score for x in items) / total, 2) if total else 0.0,
                "violation_rate": round(len(flagged) / total, 4) if total else 0.0}
