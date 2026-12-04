from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, ConfigDict


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EventType(str, Enum):
    USER_MESSAGE = "user_message"
    AGENT_MESSAGE = "agent_message"
    VERIFICATION_PASSED = "verification_passed"
    VERIFICATION_FAILED = "verification_failed"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    SYSTEM_EVENT = "system_event"


class ConversationEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=128)
    sequence_no: int = Field(ge=0)
    timestamp: datetime = Field(default_factory=utc_now)
    event_type: EventType
    speaker: str = Field(default="unknown", max_length=64)
    text: str = Field(default="", max_length=20_000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    events: list[ConversationEvent] = Field(min_length=1, max_length=2_000)
    policy_version: str = "1.0.0"


class Evidence(BaseModel):
    event_id: str
    sequence_no: int
    excerpt: str
    reason: str


class Violation(BaseModel):
    violation_id: str
    category: str
    severity: str
    confidence: float = Field(ge=0, le=1)
    detector: str
    description: str
    evidence: list[Evidence]
    invariant_id: str | None = None


class AuditResult(BaseModel):
    call_id: str
    tenant_id: str
    status: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: str
    violations: list[Violation]
    warnings: list[str]
    event_count: int
    duplicate_events_ignored: int = 0
    policy_version: str
    timeline: list[ConversationEvent] = Field(default_factory=list)
    audited_at: datetime = Field(default_factory=utc_now)
    audit_mode: str = "deterministic+semantic-heuristics"


class AuditSummary(BaseModel):
    total_calls: int
    audited_calls: int
    violation_calls: int
    critical_violations: int
    average_risk_score: float
    violation_rate: float
