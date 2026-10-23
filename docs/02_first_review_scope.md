# First Review Scope — October 28, 2026

## Milestone Objective

Demonstrate a working, minimal edge-to-cloud security event pipeline:
**Synthetic Telemetry → C1 Edge Classification → Forwarding Decision → C2 Correlation → Incident Risk Score → Console/JSON Output**

This represents approximately 10–15% of the full six-month architecture.

## Implementation Boundary

### In scope (October 28)

| Component | Scope | Status |
|-----------|-------|--------|
| C1 Edge Security Gateway | Synthetic telemetry generation, feature extraction, Decision Tree classifier, threshold-based forwarding, structured JSON events | First-review prototype |
| C2 Correlation & Risk Engine | Time-window correlation, deterministic grouping, risk scoring, incident ID assignment | First-review prototype |
| End-to-end demo | Single command runs full pipeline with console output | First-review prototype |
| Automated tests | pytest suite covering edge classification, forwarding, correlation, risk scoring | First-review prototype |

### Out of scope (future phases)

| Component | Status | Target Phase |
|-----------|--------|--------------|
| C3 RAG Reasoning Layer | PLANNED | Phase 2 |
| C4 Policy & Safety Layer | PLANNED | Phase 2 |
| C5 Three-Tier Memory | PLANNED | Phase 3 |
| C6 Analyst Dashboard | PLANNED | Phase 3 |
| C7 Actuator Execution Guard | PLANNED | Phase 3 |
| FastAPI HTTP transport | PLANNED | Phase 2 |
| Docker Compose deployment | PLANNED | Phase 3 |
| Raspberry Pi deployment | PLANNED | Phase 4 |
| Real dataset evaluation | PLANNED | Phase 4 |

## Acceptance Criteria

1. `python demo.py` runs end-to-end and produces structured output.
2. Edge classifier correctly separates benign from suspicious events on synthetic data.
3. Uncertain events are forwarded, not dropped.
4. Correlated incidents group related events by source IP and time window.
5. Unrelated events are not incorrectly grouped.
6. Risk scores are deterministic and explainable.
7. All event and incident IDs are unique.
8. `pytest` passes all tests without requiring network, LLM, or hardware.

## Key Limitations

- All telemetry is synthetic. Classifier performance numbers are on synthetic data only.
- No real network capture or device integration.
- No HTTP transport — components are connected via direct Python function calls.
- No LLM reasoning, policy engine, dashboard, or actuator.
- Decision Tree confidence is a coarse estimate (class probability), not a calibrated confidence score.

## Folder Structure

```
Major Project/
├── docs/
│   ├── 01_architecture.md
│   └── 02_first_review_scope.md
├── src/
│   ├── edge/
│   │   ├── __init__.py
│   │   ├── telemetry.py
│   │   ├── features.py
│   │   ├── classifier.py
│   │   └── gateway.py
│   ├── correlation/
│   │   ├── __init__.py
│   │   ├── engine.py
│   │   └── risk.py
│   └── common/
│       ├── __init__.py
│       └── schemas.py
├── tests/
│   ├── __init__.py
│   ├── test_edge.py
│   └── test_correlation.py
├── scripts/
│   └── train_model.py
├── demo.py
├── requirements.txt
├── .gitignore
└── README.md
```

