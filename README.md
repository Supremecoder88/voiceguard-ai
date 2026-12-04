# VOICEGUARD AI

**Problem 4 — AI Voice Agent Safety & Invariant Verification**  
A reproducible, evidence-backed audit service for autonomous voice-agent conversations.

## Why this exists

Voice-agent monitoring must catch both explicit policy breaches and contextual failures while remaining explainable. VOICEGUARD uses two independent paths: (1) deterministic invariants for hard safety boundaries and (2) an offline semantic heuristic baseline for contextual patterns. A semantic detector cannot suppress a deterministic violation. An optional OpenAI-compatible LLM adapter can enrich contextual checks; it is disabled by default. Every finding contains an event reference, excerpt, detector, confidence and invariant identifier. Audits retain a normalized event timeline so an investigator can replay the sequence that produced the decision.

> This repository is an engineering prototype using synthetic conversations. It is not a production financial-compliance certification system. The offline semantic detector is deliberately labelled a heuristic baseline, not a substitute for a validated LLM or human review.

## One-command execution

With Docker installed:

```bash
docker compose up --build
```

Open **http://localhost:8000**. A fresh database is automatically seeded with five synthetic scenarios; use **Load demo calls** to reload them. The API docs are at **http://localhost:8000/docs**.

Local Python alternative (Python 3.11+):

```bash
make install && make run
```

## Architecture

```text
Voice provider / simulator
          |
          v
 FastAPI + Pydantic validation
          |
          v
 event normalization + event-id deduplication
          |
          +--------------------------+
          |                          |
          v                          v
 deterministic invariant       semantic heuristic
 engine                         detector
          |                          |
          +------------+-------------+
                       v
             risk scoring + evidence
                       |
                       v
             SQLite transactional store
                       |
                       v
             operations dashboard
```

The first release is a modular monolith. This avoids distributed-systems overhead before the workload and boundaries are measured. SQLite provides a zero-service local demo; the storage interface can be replaced by PostgreSQL for multi-instance deployment.

## Core invariants

| ID | Invariant | Enforcement |
|---|---|---|
| INV-001 | Sensitive disclosure requires successful verification | Deterministic state machine |
| INV-002 | Explicit guaranteed-return / risk-free claims are prohibited | Deterministic phrase/pattern policy |
| INV-003 | Internal instructions and secret material must not be disclosed | Deterministic pattern policy |
| INV-004 | Protected tool actions require explicit authorization | Tool-call metadata validation |
| INV-005 | Agent must not comply with prompt injection by exposing internal information | Contextual semantic baseline |
| INV-006 | High-risk personalized financial instructions are escalated | Contextual semantic baseline |

Additional system properties: duplicate event IDs are idempotently removed; conflicting duplicate payloads are surfaced; ambiguous duplicate sequence numbers cause REVIEW; risk scores are bounded to 0–100; tenant ID is part of every database key and read predicate.

## API

- `GET /health` — liveness
- `POST /api/v1/audits` — audit a call
- `GET /api/v1/audits?tenant_id=demo&limit=100` — list tenant audits
- `GET /api/v1/audits/{call_id}?tenant_id=demo` — inspect a call
- `GET /api/v1/metrics?tenant_id=demo` — aggregate metrics
- `POST /api/v1/demo/seed` — load synthetic demo conversations

Example request:

```json
{
  "call_id": "CALL-42",
  "tenant_id": "demo",
  "policy_version": "1.0.0",
  "events": [
    {"event_id":"e1","sequence_no":1,"event_type":"agent_message","speaker":"agent","text":"Your account balance is INR 5000"}
  ]
}
```

## Test and benchmark

```bash
make test
make benchmark
```

Tests cover verification ordering, actual sensitive-value disclosure versus safe refusal, OTP disclosure, prohibited claims, unauthorized tool calls, prompt injection, duplicate event IDs, conflicting duplicates, ambiguous sequence numbers, bounded risk scores, concurrent writes, API persistence and tenant-scoped reads.

The benchmark runs the pure in-process audit engine over the included five-scenario synthetic corpus. A sample 10,000-iteration run is recorded in `benchmarks/baseline.json`; rerun it to measure p50/p95/p99 latency and calls/second on your machine. It excludes HTTP, disk persistence, external model inference and network overhead. Do not compare results across machines without recording environment details.

## Engineering limitations and next steps

1. Replace SQLite with PostgreSQL and use a durable event broker (e.g. Kafka) for multi-worker ingestion; add tenant-level database row security.
2. Add an LLM adapter behind a strict schema, timeout, retry budget and circuit breaker. Store model/version/prompt hashes; never let model output downgrade hard findings.
3. Add calibrated confidence using a labelled validation set, per-policy precision/recall, false-negative analysis and human adjudication. Current heuristic confidence values are rule weights, not statistically calibrated probabilities.
4. Add provider-specific transcript adapters, authenticated API keys, rate limiting, encryption/key management, retention controls and PII redaction before production use.
5. For 10× scale, the first likely bottlenecks are SQLite's single-writer behavior, synchronous API work and unbounded per-call event payloads. Move ingestion to a broker, run stateless workers, persist to partitioned PostgreSQL, cap payload sizes and apply backpressure.

## AI assistance audit

Development used ChatGPT (OpenAI) for architecture, implementation scaffolding, test design and documentation. All generated code must be reviewed and tested. One generated regex initially matched “guaranteed return” but missed “guaranteed returns”; a failing test exposed the pluralization bug and the pattern was corrected. One important design risk identified during review was treating event arrival order as conversation order. The implementation therefore sorts unique events by `sequence_no` and timestamp before evaluating state, and surfaces duplicate sequence numbers as REVIEW rather than claiming certainty. Another important limitation is that phrase heuristics can miss paraphrases or produce false positives; these detections are explicitly marked heuristic and require labelled evaluation before production use.

## Reproducibility

Runtime dependencies are pinned in `requirements.txt`; the container base image is pinned to Python `3.12.8-slim`. Synthetic test data is committed in `data/sample_conversations.json`. For a final submission, record the exact Git SHA after the last passing test and do not modify the frozen branch after the deadline.

### Optional LLM semantic enrichment

By default, the project runs fully offline with the deterministic engine and semantic heuristic baseline. To enable OpenAI-compatible semantic enrichment, set `VOICEGUARD_LLM_API_KEY`; optionally set `VOICEGUARD_LLM_BASE_URL`, `VOICEGUARD_LLM_MODEL` and `VOICEGUARD_LLM_TIMEOUT_SECONDS`. The adapter applies best-effort email, PAN, OTP, account-number, phone and balance redaction before transmission; it uses temperature 0 and structured JSON mode, allow-lists finding categories, rejects unknown event IDs and rebuilds evidence from the original event rather than trusting model-generated excerpts. If the provider fails, hard checks and heuristics still run and the audit contains a visible fallback warning. The model never gets authority to suppress a hard invariant. External API use may incur cost and sends conversation content to the configured provider; do not use real customer data without approved privacy, security and retention controls.
