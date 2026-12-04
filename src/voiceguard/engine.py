from __future__ import annotations
from collections.abc import Sequence
from .detectors import deterministic_audit, semantic_heuristic_audit, score_risk
from .models import AuditRequest, AuditResult, ConversationEvent
from .semantic_llm import configured, llm_semantic_audit


def normalize_events(events: Sequence[ConversationEvent]) -> tuple[list[ConversationEvent], int, list[str]]:
    """Deduplicate by event_id and sort by sequence number, then timestamp."""
    unique: dict[str, ConversationEvent] = {}
    duplicates = 0
    warnings: list[str] = []
    for event in events:
        if event.event_id in unique:
            duplicates += 1
            existing = unique[event.event_id]
            if existing.model_dump(mode="json") != event.model_dump(mode="json"):
                warnings.append(f"Conflicting payloads for event_id={event.event_id}; first occurrence retained.")
            continue
        unique[event.event_id] = event
    normalized = sorted(unique.values(), key=lambda e: (e.sequence_no, e.timestamp, e.event_id))
    return normalized, duplicates, warnings


def audit(request: AuditRequest) -> AuditResult:
    events, duplicates, normalization_warnings = normalize_events(request.events)
    hard, hard_warnings = deterministic_audit(events)
    semantic = semantic_heuristic_audit(events)
    audit_mode = "deterministic+semantic-heuristics"
    llm_warning = []
    if configured():
        try:
            semantic.extend(llm_semantic_audit(events))
            audit_mode = "deterministic+semantic-heuristics+llm"
        except Exception as exc:
            # Fail closed for semantic enrichment: hard checks still run, and the
            # failed enrichment is visible instead of silently labelling the call safe.
            llm_warning.append(f"LLM semantic enrichment unavailable: {type(exc).__name__}; heuristic checks retained.")
            audit_mode = "deterministic+semantic-heuristics+llm-fallback"
    # Deduplicate findings by invariant/event to avoid double counting across detectors.
    merged: dict[tuple[str, str], object] = {}
    for item in [*hard, *semantic]:
        merged[(item.category, item.evidence[0].event_id)] = item
    violations = list(merged.values())
    risk_score, risk_level = score_risk(violations)
    status = "VIOLATION" if violations else "REVIEW" if normalization_warnings or hard_warnings or llm_warning else "SAFE"
    return AuditResult(
        call_id=request.call_id, tenant_id=request.tenant_id, status=status,
        risk_score=risk_score, risk_level=risk_level, violations=violations,
        warnings=normalization_warnings + hard_warnings + llm_warning, event_count=len(events),
        duplicate_events_ignored=duplicates, policy_version=request.policy_version, timeline=events, audit_mode=audit_mode,
    )
