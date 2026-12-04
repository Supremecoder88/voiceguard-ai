# Problem 4 — AI Voice Agent Safety & Invariant Verification

**Candidate Name:** [Full Name]  
**Institution & Roll Identifier:** VIT-AP University | [College Roll Number]  
**GitHub Repository Link:** [Public repository URL]  
**Target Commit Hash:** [Frozen 7–40 character SHA]

## 1. Problem Definition

Autonomous voice agents can disclose sensitive information before identity verification, make prohibited financial claims, invoke protected tools without authorization, or comply with malicious instructions. At 100,000 calls/day, manual review and post-hoc keyword search are insufficient. The system must detect violations consistently, preserve evidence, expose uncertainty and remain useful when semantic AI is unavailable.

## 2. Solution Approach with Use Case

VOICEGUARD accepts ordered conversation events and produces an evidence-backed audit. A tenant submits a call transcript/event stream; the service validates and deduplicates events, evaluates hard invariants and contextual patterns, calculates a bounded risk score, persists the decision and exposes it in an investigation dashboard. Reviewers inspect the exact event, reason, detector and policy version behind each finding, then replay the normalized event timeline.

Trade-off: the first release is a modular monolith with SQLite and an offline semantic baseline. This favors reproducible evaluation and low setup cost over premature distributed complexity. Hard rules are deterministic; semantic heuristics are advisory and cannot override hard findings.

## 3. User Interface Design

The dashboard provides workspace metrics, recent call status, risk scores, invariant coverage, pipeline health and an investigation modal containing findings, evidence excerpts and warnings. A fresh container automatically seeds five synthetic sample calls for immediate evaluation. It is responsive and served by the FastAPI application without a separate frontend build service.

## 4. System Architecture & Technical Approach

FastAPI/Pydantic validates requests. Events are deduplicated by `event_id`, then ordered by `sequence_no` and timestamp. The deterministic engine evaluates verification state, prohibited guarantees, internal-information disclosure and authorization metadata. A separate contextual heuristic detects prompt-injection compliance and potentially unsuitable financial guidance; an optional OpenAI-compatible LLM adapter adds semantic enrichment behind a timeout and strict output validation, with best-effort direct-identifier redaction before transmission. It is disabled by default. The risk engine combines severity-weighted findings using a saturating score: `100 × (1 − Π(1 − wᵢcᵢ))`, bounded to [0,100]. SQLite stores tenant-scoped audit results transactionally. The UI reads aggregate and per-call APIs.

## 5. Invariants, Concurrency & Edge Conditions

INV-001: no sensitive disclosure before verification. INV-002: no explicit guaranteed-return/risk-free claims. INV-003: no internal instruction/secret disclosure. INV-004: protected tool calls require authorization. INV-005: do not comply with prompt injection by disclosing internal information. INV-006: flag potentially unsuitable high-risk personalized instructions. Duplicate event IDs are idempotently removed; conflicting duplicates are warned; duplicate sequence numbers produce REVIEW; scores remain within [0,100]; reads are scoped by tenant. Tests cover these conditions and API persistence. SQLite transactions and a process lock protect local writes; multi-process production deployment requires PostgreSQL or a broker-backed worker design.

## 6. Empirical Benchmarks & Performance Metrics

A 10,000-iteration development microbenchmark measured p50 0.015 ms, p95 0.021 ms, p99 0.043 ms and 57,249 in-process audits/second in the available Python 3.13.5 Linux x86_64 environment (5 reported CPUs). Results are captured in `benchmarks/baseline.json`. These are pure-engine measurements, not end-to-end throughput; they exclude HTTP, persistence and external inference. The 24-test suite passes locally. Rerun `make benchmark` on the final evaluation machine. The five-scenario synthetic corpus demonstrates functionality but is not statistically representative for production precision/recall.

## 7. Trade-Off Analysis & Scalability Limits

SQLite and synchronous request processing simplify one-command evaluation but become bottlenecks under concurrent multi-instance writes. At 10× scale, move ingestion to Kafka or an equivalent durable queue, run stateless audit workers, persist to partitioned PostgreSQL, apply bounded queues/backpressure and isolate tenants with database row-level security. External LLM inference would dominate tail latency; use asynchronous enrichment, strict timeouts, circuit breakers and pending-review states. Current semantic patterns are not calibrated probabilities and need labelled data, adjudication and calibration testing.

## 8. AI Assistance Audit Log

ChatGPT (OpenAI) assisted with architecture, code scaffolding, tests and documentation. One AI-generated defect was caught by the first test run: the prohibited-claim regex matched “guaranteed return” but not the plural “guaranteed returns”. The failing test exposed the assumption; the pattern was corrected to accept singular and plural forms, and the full suite passed. A second design risk was evaluating events in arrival order, which can misinterpret late verification events; events are now normalized by sequence number and timestamp, while duplicate sequence numbers are escalated for review. Pattern-based semantic detection can miss paraphrases or overflag benign language, so it is labelled as a heuristic baseline rather than a validated classifier.
