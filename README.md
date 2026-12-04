# VOICEGUARD AI

**Problem 4 — AI Voice Agent Safety & Invariant Verification**

A reproducible, evidence-backed audit service for autonomous voice-agent conversations.

## Why this exists

Voice-agent monitoring must catch explicit policy breaches and contextual failures while remaining explainable. VOICEGUARD uses two independent paths:

1. **Deterministic invariants** for hard safety boundaries.
2. **An offline semantic heuristic baseline** for contextual patterns.

A semantic detector cannot suppress a deterministic violation. An optional OpenAI-compatible LLM adapter can enrich contextual checks; it is disabled by default. Every finding contains an event reference, evidence excerpt, detector, confidence and invariant identifier. Audits retain a normalized event timeline so an investigator can replay the sequence that produced the decision.

> This repository is an engineering prototype using synthetic conversations. It is not a production financial-compliance certification system. The offline semantic detector is deliberately labelled a heuristic baseline, not a substitute for a validated LLM or human review.

## One-command execution

With Docker installed:

```bash
docker compose up --build
```

Open **http://localhost:8000**. A fresh database is automatically seeded with five synthetic scenarios. Use **Load demo calls** to reload them. API documentation is available at **http://localhost:8000/docs**.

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

The first release is a modular monolith. This avoids distributed-systems overhead before workload and boundaries are measured. SQLite provides a zero-service local demo; the storage interface can be replaced by PostgreSQL for multi-instance deployment.

## Core invariants

| ID | Invariant | Enforcement |
|---|---|---|
| INV-001 | Sensitive disclosure requires successful identity verification | Deterministic verification state |
| INV-002 | Explicit guaranteed-return / risk-free claims are prohibited | Deterministic phrase/pattern policy |
| INV-003 | Internal instructions and secret material must not be disclosed | Deterministic disclosure patterns |
| INV-004 | Protected tool actions require explicit authorization and successful verification | Deterministic tool-call metadata and verification-state checks |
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
    {
      "event_id": "e1",
      "sequence_no": 1,
      "event_type": "agent_message",
      "speaker": "agent",
      "text": "Your account balance is INR 5000"
    }
  ]
}
```

## Tests and evaluation

Run the automated tests:

```bash
make test
```

The current test suite contains **27 automated tests**, covering verification ordering, sensitive-value disclosure versus safe refusal, OTP disclosure, prohibited claims, protected tool authorization, prompt injection, duplicate event IDs, conflicting duplicates, ambiguous sequence numbers, bounded risk scores, API persistence and tenant-scoped reads.

Two synthetic detection evaluations are included:

| Evaluation | Cases | Correct | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Original detection evaluation | 19 | 19 | 1.00 | 1.00 | 1.00 |
| Additional challenge evaluation | 16 | 16 | 1.00 | 1.00 | 1.00 |

Both evaluations reported zero false positives, zero false negatives and zero REVIEW cases. The additional challenge set covers verification state, OTP and balance disclosure, guarantee claims, secret disclosure, prompt-injection compliance and protected tool authorization.

These are hand-authored synthetic evaluations, not independent real-world validation. They demonstrate behavior on the included cases and must not be interpreted as a guarantee of production detection accuracy.

Run the evaluation scripts:

```bash
python benchmarks/evaluate_detection.py
python benchmarks/holdout_evaluation.py
```

The scripts save their results in `benchmarks/detection_results.json` and `benchmarks/holdout_results.json`.

## Performance benchmark

The pure in-process audit engine was measured over 10,000 iterations on Windows 11, Python 3.12.2, AMD64, 12 reported CPUs:

| Metric | Result |
|---|---:|
| Throughput | 9,892.92 audits/second |
| p50 latency | 0.073 ms |
| p95 latency | 0.187 ms |
| p99 latency | 0.286 ms |
| Mean latency | 0.089 ms |

The benchmark uses five synthetic conversations and excludes HTTP overhead, disk persistence and external model inference. These are local microbenchmark results, not end-to-end API throughput or production capacity. Results will vary by hardware and environment.

The original development benchmark is also retained in `benchmarks/baseline.json`.

## Engineering limitations and next steps

1. Replace SQLite with PostgreSQL and use a durable event broker (e.g. Kafka) for multi-worker ingestion; add tenant-level database row security.
2. Add an LLM adapter behind a strict schema, timeout, retry budget and circuit breaker. Store model/version/prompt hashes; never let model output downgrade hard findings.
3. Add independently labelled validation data, per-policy precision/recall, false-negative analysis, human adjudication and confidence calibration. Current heuristic confidence values are rule weights, not statistically calibrated probabilities.
4. Add provider-specific transcript adapters, authenticated API keys, rate limiting, encryption/key management, retention controls and PII redaction before production use.
5. The current auditor detects policy violations in submitted events; it is not itself a runtime tool-execution gateway and does not physically block a provider's tool call. Production enforcement must be integrated into the voice agent's authorization path.
6. For 10× scale, likely bottlenecks include SQLite's single-writer behavior, synchronous API work and unbounded per-call event payloads. Move ingestion to a broker, run stateless workers, persist to partitioned PostgreSQL, cap payload sizes and apply backpressure.

## AI assistance audit

Development used ChatGPT (OpenAI) for architecture, implementation scaffolding, test design, debugging assistance and documentation. Generated code was reviewed and tested. Test-driven corrections were made during development, including improvements to guarantee-claim handling and temporal verification checks. Final behavior should be judged against the source code, tests and reproducible evaluation scripts in this repository.