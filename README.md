# AI-SOC Edge

An edge-assisted AI security monitoring and response system.

> **Project Status:** First-review prototype (October 28, 2026).
> Only C1 and C2 are implemented. All data is synthetic.

## Project Objective

Build and evaluate an edge-to-cloud Security Operations Centre (SOC) pipeline that integrates lightweight edge filtering, cloud-side correlation, MITRE ATT&CK enrichment, RAG-powered LLM reasoning, and human-in-the-loop policy enforcement.

This repository implements the first milestone: a working C1 (Edge Security Gateway) and C2 (Correlation & Risk Engine) with synthetic telemetry.

## Architecture

See [docs/01_architecture.md](docs/01_architecture.md) for the full system design.

```
Synthetic Telemetry -> C1 Edge Classification -> Forwarding Decision
    -> C2 Correlation -> Incident Risk Score -> Console/JSON Output
```

## Component Status

| Component | Status |
|---|---|
| C1 Edge Security Gateway | First-review prototype (synthetic data only) |
| C2 Correlation and Risk Engine | First-review prototype |
| C3 RAG Reasoning | PLANNED |
| C4 Policy and Safety | PLANNED |
| C5 Memory | PLANNED |
| C6 Dashboard | PLANNED |
| C7 Actuator Guard | PLANNED |
| Real hardware integration | PLANNED |
| Full evaluation | PLANNED |

## Folder Structure

```
Major Project/
├── docs/
│   ├── 01_architecture.md          # Full system architecture
│   ├── 02_first_review_scope.md    # First milestone scope
│   ├── 03_first_review_report.md   # Baseline audit & evaluation report
│   └── evaluation_results.json     # Raw benchmark metrics
├── src/
│   ├── common/
│   │   └── schemas.py              # Pydantic data contracts
│   ├── edge/
│   │   ├── telemetry.py            # Synthetic telemetry generator
│   │   ├── features.py             # Feature extraction and validation
│   │   ├── classifier.py           # Decision Tree classifier
│   │   └── gateway.py              # Edge gateway orchestration
│   └── correlation/
│       ├── engine.py               # Correlation engine with deduplication
│       └── risk.py                 # Risk scoring
├── tests/
│   ├── test_edge.py                # 14 tests for C1
│   └── test_correlation.py         # 16 tests for C2
├── scripts/
│   ├── train_model.py              # Standalone model training script
│   └── evaluate.py                 # Reproducible evaluation benchmark
├── demo.py                         # End-to-end demonstration
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

```bash
# Python 3.11+ required (tested on 3.13)
pip install -r requirements.txt
```

## Run the Demo

```bash
python demo.py
```

This generates 50 synthetic events (30 benign, 20 attack), classifies them through the edge gateway, forwards suspicious events, and correlates them into incidents with risk scores.

## Run Evaluation Benchmark

```bash
python scripts/evaluate.py
```

Runs the held-out standard benchmark and the realistic borderline benchmark (evaluating both classifier diagnostics and gateway routing), auditing correlation edge cases and latency.

## Run Tests

```bash
python -m pytest tests/ -v
```

30 tests covering:
- Feature extraction (valid, missing, malformed)
- Benign and suspicious classification
- Forwarding above attack threshold
- Forwarding when confidence is below floor
- Uncertain/malformed event handling
- Event ID uniqueness
- Correlation of related events
- Separation of unrelated events
- Time window splitting
- Incident ID uniqueness
- Deterministic risk scoring and monotonicity
- Event ID preservation in incidents
- Intra-batch and cross-batch event deduplication (idempotency)

## Key Design Decisions

| Decision | Choice | Reason |
|----------|--------|--------|
| Edge ML model | scikit-learn Decision Tree (max_depth=5) | Lightweight, interpretable, fits Pi 4 constraints |
| Data contracts | Pydantic schemas | Type safety, validation, JSON serialization |
| Forwarding rule | `attack_prob >= 0.5 OR confidence < 0.7` | Preserves uncertain events for cloud analysis |
| Correlation rule | Same (src_ip, dst_ip) within 5-min window | Requires structural link, not just temporal proximity |
| Risk scoring | Deterministic weighted formula (event count + attack prob + patterns + duration) | Transparent, explainable, reproducible |

## Known Limitations

- **All data is synthetic.** Performance numbers represent synthetic-data accuracy only.
- **No real network capture** — edge runs on a laptop as a stand-in for a Raspberry Pi 4.
- **No HTTP transport** — components are connected via direct Python function calls.
- **Decision Tree confidence** is `max(class_probs)` from leaf-node purity, not a calibrated probability.
- **100% accuracy on synthetic data** is expected because the synthetic patterns are highly separable. This does NOT predict real-world detection performance.

## Planned Next Milestones

1. **Phase 2:** C3 (RAG reasoning with mock LLM) + C4 (policy engine) + FastAPI endpoints
2. **Phase 3:** C5 (memory) + C6 (Streamlit dashboard) + C7 (actuator guard)
3. **Phase 4:** Real dataset evaluation + Raspberry Pi deployment
4. **Phase 5:** Full evaluation and report

