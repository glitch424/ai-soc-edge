"""
AI-SOC Edge — End-to-End Demonstration

Runs the complete first-review pipeline:
  Synthetic Telemetry → C1 Edge Classification → Forwarding Decision
  → C2 Correlation → Incident Risk Score → Console/JSON Output

All data is synthetic.  All results are from synthetic data only.

Usage:
    python demo.py
"""

from __future__ import annotations

import json
import logging
import os
import sys

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.edge.telemetry import generate_telemetry
from src.edge.features import extract_features, features_to_vector
from src.edge.classifier import EdgeClassifier, ClassifierConfig
from src.edge.gateway import EdgeGateway
from src.correlation.engine import CorrelationEngine, CorrelationConfig
from src.common.schemas import Classification

# Configure logging
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
)


def train_classifier(seed: int = 42) -> EdgeClassifier:
    """Train the edge classifier on synthetic data for this demo."""
    # Generate training data (separate from demo data)
    records = generate_telemetry(n_benign=200, n_attack=150, seed=seed)

    X = []
    y = []
    for record in records:
        features, error = extract_features(record)
        if features is None:
            continue
        X.append(features_to_vector(features))
        y.append(record["is_attack"])

    config = ClassifierConfig(
        attack_threshold=0.5,
        confidence_floor=0.7,
        max_depth=5,
        random_state=42,
    )
    clf = EdgeClassifier(config)
    clf.train(X, y)
    return clf


def main():
    print()
    print("=" * 70)
    print("  AI-SOC EDGE — End-to-End Demonstration (Synthetic Data)")
    print("=" * 70)

    # ===================================================================
    # STAGE 1: Train the edge classifier
    # ===================================================================
    print("\n[Stage 1] Training edge classifier on synthetic data...")
    classifier = train_classifier(seed=42)
    print("  Classifier trained (Decision Tree, max_depth=5)")
    print(f"  Attack threshold: {classifier.config.attack_threshold}")
    print(f"  Confidence floor: {classifier.config.confidence_floor}")

    # ===================================================================
    # STAGE 2: Generate demo telemetry (different seed from training)
    # ===================================================================
    print("\n[Stage 2] Generating synthetic telemetry...")
    demo_records = generate_telemetry(n_benign=30, n_attack=20, seed=99)
    print(f"  Generated {len(demo_records)} events")
    n_actual_attack = sum(1 for r in demo_records if r["is_attack"] == 1)
    n_actual_benign = sum(1 for r in demo_records if r["is_attack"] == 0)
    print(f"  Ground truth: {n_actual_benign} benign, {n_actual_attack} attack")

    # ===================================================================
    # STAGE 3: Process through Edge Gateway (C1)
    # ===================================================================
    print("\n[Stage 3] Processing through Edge Security Gateway (C1)...")
    gateway = EdgeGateway(classifier)
    all_events = []
    for record in demo_records:
        event = gateway.process_event(record)
        all_events.append((record, event))

    # Gather stats
    stats = gateway.get_stats()
    forwarded_events = [e for (_, e) in all_events if e.forwarded]
    filtered_events = [e for (_, e) in all_events if not e.forwarded]

    print(f"\n  --- Edge Gateway Results ---")
    print(f"  Total processed:  {stats['total_processed']}")
    print(f"  Forwarded:        {stats['forwarded']}")
    print(f"  Filtered:         {stats['filtered']}")
    print(f"  Uncertain:        {stats['uncertain']}")
    print(f"  Feature errors:   {stats['feature_errors']}")

    # Classification breakdown
    classifications = {}
    for _, event in all_events:
        c = event.classification.value
        classifications[c] = classifications.get(c, 0) + 1
    print(f"\n  Classifications:")
    for label, count in sorted(classifications.items()):
        print(f"    {label}: {count}")

    # Check classifier diagnostics and gateway routing against ground truth
    print(f"\n  --- Classifier Diagnostic Performance (SYNTHETIC DATA ONLY) ---")
    clf_tp = sum(1 for r, e in all_events if r["is_attack"] == 1 and e.classification == Classification.SUSPICIOUS)
    clf_tn = sum(1 for r, e in all_events if r["is_attack"] == 0 and e.classification == Classification.BENIGN)
    clf_fp = sum(1 for r, e in all_events if r["is_attack"] == 0 and e.classification == Classification.SUSPICIOUS)
    clf_fn = sum(1 for r, e in all_events if r["is_attack"] == 1 and e.classification == Classification.BENIGN)
    clf_prec = clf_tp / (clf_tp + clf_fp) if (clf_tp + clf_fp) > 0 else 0.0
    clf_rec = clf_tp / (clf_tp + clf_fn) if (clf_tp + clf_fn) > 0 else 0.0
    clf_acc = (clf_tp + clf_tn) / len(all_events) if all_events else 0.0
    print(f"  Confusion Matrix: TN={clf_tn}, FP={clf_fp}, FN={clf_fn}, TP={clf_tp}")
    print(f"  Accuracy:  {clf_acc:.2%}")
    print(f"  Precision: {clf_prec:.2%}")
    print(f"  Recall:    {clf_rec:.2%}")

    print(f"\n  --- Gateway Routing Performance (Policy P2) ---")
    atk_fwd = sum(1 for r, e in all_events if r["is_attack"] == 1 and e.forwarded)
    atk_miss = sum(1 for r, e in all_events if r["is_attack"] == 1 and not e.forwarded)
    ben_filt = sum(1 for r, e in all_events if r["is_attack"] == 0 and not e.forwarded)
    ben_fwd = sum(1 for r, e in all_events if r["is_attack"] == 0 and e.forwarded)
    ben_filt_rate = ben_filt / n_actual_benign if n_actual_benign > 0 else 0.0
    atk_miss_rate = atk_miss / n_actual_attack if n_actual_attack > 0 else 0.0
    print(f"  Benign Filter Rate (Reduction): {ben_filt_rate:.2%} ({ben_filt}/{n_actual_benign})")
    print(f"  Attack Miss Rate (Safety):       {atk_miss_rate:.2%} ({atk_miss}/{n_actual_attack})")
    print(f"  False Alarms Forwarded:          {ben_fwd}")

    # ===================================================================
    # STAGE 4: Forward events to Correlation Engine (C2)
    # ===================================================================
    print(f"\n[Stage 4] Correlating {len(forwarded_events)} forwarded events (C2)...")
    correlation = CorrelationEngine(CorrelationConfig(time_window_seconds=300))
    incidents = correlation.correlate(forwarded_events)

    corr_stats = correlation.get_stats()
    print(f"\n  --- Correlation Results ---")
    print(f"  Events received:    {corr_stats['events_received']}")
    print(f"  Events correlated:  {corr_stats['events_correlated']}")
    print(f"  Incidents created:  {corr_stats['incidents_created']}")

    # ===================================================================
    # STAGE 5: Display incidents
    # ===================================================================
    print(f"\n[Stage 5] Incident Details")
    print("-" * 70)

    for i, incident in enumerate(incidents, 1):
        print(f"\n  Incident {i}: {incident.incident_id[:12]}...")
        print(f"    Severity:      {incident.severity.value}")
        print(f"    Risk Score:    {incident.risk_score}/100")
        print(f"    Event Count:   {incident.event_count}")
        print(f"    Source IPs:    {', '.join(incident.src_ips)}")
        print(f"    Dest IPs:      {', '.join(incident.dst_ips)}")
        print(f"    First Seen:    {incident.first_seen}")
        print(f"    Last Seen:     {incident.last_seen}")
        print(f"    Correlation:   {incident.correlation_reason}")
        print(f"    Risk Explain:  {incident.risk_explanation}")
        print(f"    Event IDs:     {', '.join(eid[:8] + '...' for eid in incident.event_ids)}")

    # ===================================================================
    # STAGE 6: Output JSON summary
    # ===================================================================
    print(f"\n{'=' * 70}")
    print("  JSON Output (machine-readable)")
    print("=" * 70)

    summary = {
        "demo_run": {
            "total_events": stats["total_processed"],
            "forwarded": stats["forwarded"],
            "filtered": stats["filtered"],
            "uncertain": stats["uncertain"],
            "classifier_diagnostics": {
                "true_positives": clf_tp,
                "true_negatives": clf_tn,
                "false_positives": clf_fp,
                "false_negatives": clf_fn,
                "precision": clf_prec,
                "recall": clf_rec,
                "note": "SYNTHETIC DATA ONLY",
            },
            "gateway_routing": {
                "benign_filter_rate": ben_filt_rate,
                "attack_miss_rate": atk_miss_rate,
                "false_alarms_forwarded": ben_fwd,
            },
        },
        "incidents": [
            incident.model_dump(mode="json") for incident in incidents
        ],
    }
    print(json.dumps(summary, indent=2))

    # ===================================================================
    # Summary
    # ===================================================================
    print(f"\n{'=' * 70}")
    print("  DEMO COMPLETE")
    print(f"  Pipeline: Telemetry({stats['total_processed']}) -> "
          f"C1 Filter(fwd={stats['forwarded']}, drop={stats['filtered']}) -> "
          f"C2 Correlate({len(incidents)} incidents)")
    print(f"  NOTE: All data is synthetic. Results are synthetic-data only.")
    print("=" * 70)


if __name__ == "__main__":
    main()
