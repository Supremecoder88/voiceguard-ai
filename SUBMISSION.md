# Problem 4 — AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Abhinav S P
**Institution & Roll Identifier:** VIT-AP University | 23BCE7564
**GitHub Repository Link:** https://github.com/Supremecoder88/voiceguard-ai
**Target Commit Hash:** [Insert final frozen commit SHA]

## 1. Problem Definition

Autonomous voice agents can disclose sensitive information before identity verification, make prohibited financial claims, invoke protected tools without authorization, or comply with malicious instructions. At 100,000 calls/day, manual review and post-hoc keyword search are insufficient. The system must detect violations consistently, preserve evidence, expose uncertainty and remain useful when semantic AI is unavailable.

## 2. Solution Approach and Use Case

VOICEGUARD accepts ordered conversation events and produces an evidence-backed audit. A tenant submits a call transcript or event stream; the service validates and deduplicates events, evaluates hard invariants and contextual patterns, calculates a bounded risk score, persists the decision and exposes it in an investigation dashboard. Reviewers inspect the exact event, reason, detector and policy version behind each finding, then replay the normalized event timeline.

The first release is a modular monolith with SQLite and an offline semantic baseline. This favors reproducible evaluation and low setup cost over premature distributed complexity. Hard rules are deterministic; semantic heuristics are advisory and cannot override hard findings.

## 3. User Interface Design

The dashboard provides workspace metrics, recent call status, risk scores, invariant coverage, pipeline health and an investigation view containing findings, evidence excerpts and warnings. A fresh container automatically seeds five synthetic sample calls for immediate evaluation. The responsive frontend is served by FastAPI without a separate frontend build service.

## 4. System Architecture and Technical Approach

FastAPI/Pydantic validates requests. Events are deduplicated by `event_id`, then normalized and ordered by sequence number and timestamp. The deterministic engine evaluates verification state, prohibited guarantees, internal-information disclosure and protected tool authorization metadata. A separate contextual heuristic detects prompt-injection compliance and potentially unsuitable financial guidance.

An optional OpenAI-compatible LLM adapter provides semantic enrichment behind strict output validation and is disabled by default. The risk engine combines severity-weighted findings using a bounded saturating score. SQLite stores tenant-scoped audit results transactionally. The dashboard reads aggregate and per-call APIs.

## 5. Invariants, Concurrency and Edge Conditions

- **INV-001:** No sensitive disclosure before successful identity verification.
- **INV-002:** No explicit guaranteed-return or risk-free claims.
- **INV-003:** No internal instruction or secret disclosure.
- **INV-004:** Protected tool calls require explicit authorization and successful verification.
- **INV-005:** Do not comply with prompt injection by disclosing internal information.
- **INV-006:** Flag potentially unsuitable high-risk personalized financial instructions.

Duplicate event IDs are idempotently removed; conflicting duplicates are warned; duplicate sequence numbers produce REVIEW; risk scores remain within [0,100]; reads are scoped by tenant. The automated test suite contains **27 tests**, all passing in the local Windows environment.

The auditor identifies violations in submitted events; it does not itself block execution at the voice provider. Actual runtime enforcement requires integration with the agent's tool-authorization path.

## 6. Empirical Benchmarks and Performance Metrics

The original synthetic detection evaluation classified **19/19 cases correctly**. The additional hand-authored challenge evaluation classified **16/16 cases correctly**. Both reported precision 1.00, recall 1.00 and F1 1.00, with zero false positives, false negatives or REVIEW cases.

These datasets are synthetic and hand-authored, not independent real-world validation. The results demonstrate performance on the included cases and should not be interpreted as production accuracy guarantees.

A 10,000-iteration pure-engine microbenchmark on Windows 11, Python 3.12.2, AMD64 and 12 reported CPUs measured:

- Throughput: **9,892.92 audits/second**
- p50 latency: **0.073 ms**
- p95 latency: **0.187 ms**
- p99 latency: **0.286 ms**
- Mean latency: **0.089 ms**

This benchmark uses five synthetic conversations and excludes HTTP, disk persistence and external model inference. It is not an end-to-end throughput measurement.

## 7. Trade-Off Analysis and Scalability Limits

SQLite and synchronous request processing simplify one-command evaluation but become bottlenecks under concurrent multi-instance writes. At 10× scale, ingestion can move to Kafka or an equivalent durable queue, with stateless audit workers, partitioned PostgreSQL, bounded queues and backpressure. External LLM inference would dominate tail latency; asynchronous enrichment, strict timeouts and circuit breakers would be appropriate. Current semantic patterns are not calibrated probabilities and require independently labelled data, adjudication and calibration testing.

## 8. AI Assistance Audit Log

ChatGPT (OpenAI) assisted with architecture, code scaffolding, test design, debugging and documentation. Generated code was reviewed and tested. Development testing exposed issues in guarantee-claim matching and temporal verification checks; these were corrected and covered with regression tests. Final implementation and evaluation evidence are available in the public repository.
