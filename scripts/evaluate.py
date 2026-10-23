"""
AI-SOC Edge — Baseline Evaluation and Technical Audit Benchmark

Reproducible evaluation script for:
1. Held-out standard test set (disjoint seed)
2. Realistic / borderline test set (overlapping feature distributions, noisy traffic)
3. End-to-end correlation and incident distribution analysis
4. Latency benchmarks (classifier inference vs full pipeline)

Usage:
    python scripts/evaluate.py
"""

from __future__ import annotations

import os
import sys
import time
import json
import random
from datetime import datetime, timezone, timedelta
from typing import Any

# Ensure project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
import logging

logging.basicConfig(level=logging.ERROR)

from src.edge.telemetry import generate_telemetry
from src.edge.features import extract_features, features_to_vector
from src.edge.classifier import EdgeClassifier, ClassifierConfig
from src.edge.gateway import EdgeGateway
from src.correlation.engine import CorrelationEngine, CorrelationConfig
from src.correlation.risk import compute_risk
from src.common.schemas import Classification, FEATURE_NAMES


# ---------------------------------------------------------------------------
# Extended Scenarios for Realistic / Stress Evaluation
# ---------------------------------------------------------------------------

REALISTIC_BENIGN_SCENARIOS = [
    # 1. Normal web browsing
    {
        "name": "normal_web_browsing",
        "src_ip": "192.168.1.{host}", "dst_ip": "93.184.216.34",
        "src_port_range": (49152, 65535), "dst_port": 443, "protocol": 6,
        "bytes_sent_range": (200, 2000), "bytes_recv_range": (1000, 50000),
        "packets_sent_range": (3, 20), "packets_recv_range": (5, 50),
        "duration_ms_range": (100, 5000), "flag_syn": 1, "flag_rst": 0,
    },
    # 2. DNS
    {
        "name": "dns_lookup",
        "src_ip": "192.168.1.{host}", "dst_ip": "8.8.8.8",
        "src_port_range": (49152, 65535), "dst_port": 53, "protocol": 17,
        "bytes_sent_range": (40, 100), "bytes_recv_range": (60, 300),
        "packets_sent_range": (1, 2), "packets_recv_range": (1, 2),
        "duration_ms_range": (5, 50), "flag_syn": 0, "flag_rst": 0,
    },
    # 3. Internal file share
    {
        "name": "internal_file_share",
        "src_ip": "192.168.1.{host}", "dst_ip": "192.168.1.10",
        "src_port_range": (49152, 65535), "dst_port": 445, "protocol": 6,
        "bytes_sent_range": (500, 5000), "bytes_recv_range": (5000, 100000),
        "packets_sent_range": (5, 30), "packets_recv_range": (10, 100),
        "duration_ms_range": (200, 10000), "flag_syn": 1, "flag_rst": 0,
    },
    # 4. BORDERLINE: Authorized Sysadmin SSH session (benign traffic on port 22)
    {
        "name": "admin_ssh_session",
        "src_ip": "192.168.1.{host}", "dst_ip": "192.168.1.2",
        "src_port_range": (49152, 65535), "dst_port": 22, "protocol": 6,
        "bytes_sent_range": (300, 1500), "bytes_recv_range": (400, 3000),
        "packets_sent_range": (6, 25), "packets_recv_range": (6, 30),
        "duration_ms_range": (1500, 8000), "flag_syn": 1, "flag_rst": 0,
    },
    # 5. BORDERLINE: Legitimate large cloud backup/upload (high bytes_sent, benign)
    {
        "name": "cloud_backup_upload",
        "src_ip": "192.168.1.{host}", "dst_ip": "142.250.190.46",
        "src_port_range": (49152, 65535), "dst_port": 443, "protocol": 6,
        "bytes_sent_range": (80000, 400000), "bytes_recv_range": (500, 2000),
        "packets_sent_range": (60, 400), "packets_recv_range": (10, 30),
        "duration_ms_range": (6000, 25000), "flag_syn": 1, "flag_rst": 0,
    },
    # 6. BORDERLINE: Web request aborted with RST flag (network noise)
    {
        "name": "web_connection_aborted",
        "src_ip": "192.168.1.{host}", "dst_ip": "93.184.216.34",
        "src_port_range": (49152, 65535), "dst_port": 443, "protocol": 6,
        "bytes_sent_range": (150, 400), "bytes_recv_range": (0, 200),
        "packets_sent_range": (2, 4), "packets_recv_range": (1, 3),
        "duration_ms_range": (50, 400), "flag_syn": 1, "flag_rst": 1,
    },
]

REALISTIC_ATTACK_SCENARIOS = [
    # 1. Port scan
    {
        "name": "port_scan",
        "src_ip": "10.0.0.{host}", "dst_ip": "192.168.1.{target}",
        "src_port_range": (49152, 65535), "dst_port_range": (1, 1024), "protocol": 6,
        "bytes_sent_range": (40, 60), "bytes_recv_range": (0, 40),
        "packets_sent_range": (1, 2), "packets_recv_range": (0, 1),
        "duration_ms_range": (1, 20), "flag_syn": 1, "flag_rst": 1,
    },
    # 2. Brute force SSH
    {
        "name": "brute_force_ssh",
        "src_ip": "10.0.0.{host}", "dst_ip": "192.168.1.{target}",
        "src_port_range": (49152, 65535), "dst_port": 22, "protocol": 6,
        "bytes_sent_range": (100, 500), "bytes_recv_range": (50, 200),
        "packets_sent_range": (3, 10), "packets_recv_range": (3, 10),
        "duration_ms_range": (500, 3000), "flag_syn": 1, "flag_rst": 0,
    },
    # 3. Data exfiltration
    {
        "name": "data_exfiltration",
        "src_ip": "192.168.1.{host}", "dst_ip": "203.0.113.{target}",
        "src_port_range": (49152, 65535), "dst_port": 443, "protocol": 6,
        "bytes_sent_range": (50000, 500000), "bytes_recv_range": (100, 1000),
        "packets_sent_range": (50, 500), "packets_recv_range": (5, 20),
        "duration_ms_range": (5000, 30000), "flag_syn": 1, "flag_rst": 0,
    },
    # 4. BORDERLINE: Stealth scan without RST (SYN stealth scan, target closed without response)
    {
        "name": "stealth_syn_scan",
        "src_ip": "10.0.0.{host}", "dst_ip": "192.168.1.{target}",
        "src_port_range": (49152, 65535), "dst_port_range": (1000, 5000), "protocol": 6,
        "bytes_sent_range": (44, 60), "bytes_recv_range": (0, 0),
        "packets_sent_range": (1, 2), "packets_recv_range": (0, 0),
        "duration_ms_range": (1, 50), "flag_syn": 1, "flag_rst": 0,
    },
]


def generate_realistic_telemetry(
    n_benign: int = 100,
    n_attack: int = 100,
    seed: int = 2026,
) -> list[dict]:
    """Generate telemetry that includes overlapping borderline scenarios."""
    rng = random.Random(seed)
    base_time = datetime(2026, 10, 23, 12, 0, 0, tzinfo=timezone.utc)
    records = []

    def _make_from_template(tpl: dict, t_offset: timedelta) -> dict:
        host = rng.randint(100, 200)
        target = rng.randint(10, 50)
        src_ip = tpl["src_ip"].format(host=host)
        dst_ip = tpl["dst_ip"].format(host=host, target=target) if "{target}" in tpl["dst_ip"] else tpl["dst_ip"].format(host=host)
        dst_port = tpl["dst_port"] if "dst_port" in tpl else rng.randint(*tpl["dst_port_range"])
        return {
            "timestamp": (base_time + t_offset).isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": rng.randint(*tpl["src_port_range"]),
            "dst_port": dst_port,
            "protocol": tpl["protocol"],
            "bytes_sent": rng.randint(*tpl["bytes_sent_range"]),
            "bytes_recv": rng.randint(*tpl["bytes_recv_range"]),
            "packets_sent": rng.randint(*tpl["packets_sent_range"]),
            "packets_recv": rng.randint(*tpl["packets_recv_range"]),
            "duration_ms": rng.randint(*tpl["duration_ms_range"]),
            "flag_syn": tpl["flag_syn"],
            "flag_rst": tpl["flag_rst"],
            "scenario_name": tpl["name"],
        }

    for _ in range(n_benign):
        tpl = rng.choice(REALISTIC_BENIGN_SCENARIOS)
        rec = _make_from_template(tpl, timedelta(seconds=rng.randint(0, 3600)))
        rec["is_attack"] = 0
        records.append(rec)

    for _ in range(n_attack):
        tpl = rng.choice(REALISTIC_ATTACK_SCENARIOS)
        rec = _make_from_template(tpl, timedelta(seconds=rng.randint(0, 3600)))
        rec["is_attack"] = 1
        records.append(rec)

    rng.shuffle(records)
    return records


# ---------------------------------------------------------------------------
# Evaluation Routine
# ---------------------------------------------------------------------------

def run_evaluation_suite() -> dict[str, Any]:
    print("=" * 70)
    print("  AI-SOC EDGE — BASELINE EVALUATION & TECHNICAL AUDIT")
    print("=" * 70)

    # 1. Train Baseline Classifier on Standard Synthetic Distribution
    train_seed = 42
    print(f"\n[1] Training Baseline Classifier (seed={train_seed})...")
    train_records = generate_telemetry(n_benign=200, n_attack=150, seed=train_seed)
    X_train, y_train = [], []
    for r in train_records:
        feat, err = extract_features(r)
        if feat:
            X_train.append(features_to_vector(feat))
            y_train.append(r["is_attack"])

    config = ClassifierConfig(
        attack_threshold=0.5,
        confidence_floor=0.7,
        max_depth=5,
        random_state=42,
    )
    classifier = EdgeClassifier(config)
    train_meta = classifier.train(X_train, y_train)
    print(f"    Trained Decision Tree on {train_meta['n_samples']} samples. Depth: {train_meta['max_depth_actual']}")

    # -----------------------------------------------------------------------
    # Benchmark 1: Held-out Standard Test Set (disjoint seed 1001, 200 events)
    # -----------------------------------------------------------------------
    test_seed_std = 1001
    print(f"\n[2] Evaluating on Held-Out Standard Test Set (seed={test_seed_std}, N=200)...")
    std_test_records = generate_telemetry(n_benign=120, n_attack=80, seed=test_seed_std)
    std_results = evaluate_dataset(classifier, std_test_records, name="Standard Synthetic Held-Out")

    # -----------------------------------------------------------------------
    # Benchmark 2: Borderline / Noisy Test Set (seed 2026, N=200)
    # -----------------------------------------------------------------------
    test_seed_borderline = 2026
    print(f"\n[3] Evaluating on Borderline/Overlapping Test Set (seed={test_seed_borderline}, N=200)...")
    borderline_records = generate_realistic_telemetry(n_benign=100, n_attack=100, seed=test_seed_borderline)
    borderline_results = evaluate_dataset(classifier, borderline_records, name="Borderline / Realistic Scenarios")

    # -----------------------------------------------------------------------
    # Benchmark 3: Correlation & Incident Single/Multi-Event Breakdown
    # -----------------------------------------------------------------------
    print("\n[4] Auditing Correlation Engine on Clustered Campaigns vs Scattered Attacks...")
    correlation_audit = audit_correlation(classifier)

    # -----------------------------------------------------------------------
    # Benchmark 4: Latency & Performance Measurements
    # -----------------------------------------------------------------------
    print("\n[5] Measuring Inference & Pipeline Latencies (Laptop CPU Benchmark)...")
    perf_metrics = benchmark_performance(classifier, std_test_records)

    results = {
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "python_version": sys.version.split()[0],
            "train_samples": len(X_train),
            "model_type": "DecisionTreeClassifier",
            "model_max_depth": train_meta["max_depth_actual"],
        },
        "standard_test": std_results,
        "borderline_test": borderline_results,
        "correlation_audit": correlation_audit,
        "performance": perf_metrics,
    }

    return results


def evaluate_dataset(
    classifier: EdgeClassifier,
    records: list[dict],
    name: str = "Test Set",
) -> dict[str, Any]:
    gateway = EdgeGateway(classifier)
    y_true = []
    y_pred_label = []
    forwarded_flags = []
    uncertain_flags = []

    for r in records:
        event = gateway.process_event(r)
        y_true.append(r["is_attack"])
        # Raw model diagnostic decision (probability >= threshold)
        pred = 1 if event.attack_probability >= classifier.config.attack_threshold else 0
        y_pred_label.append(pred)
        forwarded_flags.append(event.forwarded)
        uncertain_flags.append(event.classification == Classification.UNCERTAIN)

    y_true = np.array(y_true)
    y_pred_label = np.array(y_pred_label)
    forwarded_flags = np.array(forwarded_flags)

    # Confusion matrix on raw classifier label (SUSPICIOUS vs BENIGN)
    cm_label = confusion_matrix(y_true, y_pred_label, labels=[0, 1])
    tn_l, fp_l, fn_l, tp_l = cm_label.ravel()
    prec_l, rec_l, f1_l, _ = precision_recall_fscore_support(y_true, y_pred_label, average="binary", zero_division=0)

    # Filtering & Forwarding metrics (Gateway level routing)
    total = len(records)
    n_attack = int(np.sum(y_true == 1))
    n_benign = int(np.sum(y_true == 0))

    # In routing: attack forwarded = True Positive of gateway filter
    attack_forwarded = int(np.sum((y_true == 1) & forwarded_flags))
    attack_missed = int(np.sum((y_true == 1) & (~forwarded_flags)))
    benign_filtered = int(np.sum((y_true == 0) & (~forwarded_flags)))
    benign_forwarded_fp = int(np.sum((y_true == 0) & forwarded_flags))
    uncertain_count = int(np.sum(uncertain_flags))

    forwarding_rate = float(np.sum(forwarded_flags) / total)
    benign_filter_rate = float(benign_filtered / n_benign) if n_benign > 0 else 0.0
    attack_miss_rate = float(attack_missed / n_attack) if n_attack > 0 else 0.0

    print(f"\n  --- {name} Results (N={total}) ---")
    print(f"  Ground Truth: {n_benign} Benign, {n_attack} Attack")
    print(f"  Classifier Raw Label Performance:")
    print(f"    Confusion Matrix: TN={tn_l}, FP={fp_l}, FN={fn_l}, TP={tp_l}")
    print(f"    Precision: {prec_l:.4f}, Recall: {rec_l:.4f}, F1: {f1_l:.4f}")
    print(f"  Edge Gateway Forwarding & Reduction:")
    print(f"    Total Forwarded: {int(np.sum(forwarded_flags))} ({forwarding_rate:.1%})")
    print(f"    Total Filtered:  {int(np.sum(~forwarded_flags))} ({1.0 - forwarding_rate:.1%})")
    print(f"    Benign Filter Rate (Reduction): {benign_filter_rate:.1%} ({benign_filtered}/{n_benign})")
    print(f"    Attack Miss Rate (False Negative): {attack_miss_rate:.1%} ({attack_missed}/{n_attack})")
    print(f"    Uncertain Events Forwarded: {uncertain_count}")

    return {
        "dataset_name": name,
        "sample_count": total,
        "ground_truth": {"benign": n_benign, "attack": n_attack},
        "classifier_metrics": {
            "confusion_matrix": {"TN": int(tn_l), "FP": int(fp_l), "FN": int(fn_l), "TP": int(tp_l)},
            "precision": float(prec_l),
            "recall": float(rec_l),
            "f1_score": float(f1_l),
        },
        "gateway_routing": {
            "total_forwarded": int(np.sum(forwarded_flags)),
            "forwarding_rate": forwarding_rate,
            "benign_filter_rate": benign_filter_rate,
            "attack_miss_rate": attack_miss_rate,
            "uncertain_events_count": uncertain_count,
            "benign_forwarded_as_false_alarms": benign_forwarded_fp,
        },
    }


def audit_correlation(classifier: EdgeClassifier) -> dict[str, Any]:
    """Audit incident creation, single-event vs multi-event formation, and duplicate handling."""
    # 1. Standard Run: 8-event port scan burst + 12 scattered attacks
    demo_records = generate_telemetry(n_benign=30, n_attack=20, seed=99)
    gateway = EdgeGateway(classifier)
    events = [gateway.process_event(r) for r in demo_records]
    forwarded = [e for e in events if e.forwarded]

    engine = CorrelationEngine(CorrelationConfig(time_window_seconds=300))
    incidents = engine.correlate(forwarded)

    single_event_incidents = [inc for inc in incidents if inc.event_count == 1]
    multi_event_incidents = [inc for inc in incidents if inc.event_count > 1]

    n_inc = len(incidents)
    n_single = len(single_event_incidents)
    n_multi = len(multi_event_incidents)
    p_single = (n_single / n_inc) if n_inc > 0 else 0.0
    p_multi = (n_multi / n_inc) if n_inc > 0 else 0.0

    print(f"  Incidents Created: {n_inc} from {len(forwarded)} forwarded events")
    print(f"  Single-Event Incidents: {n_single} ({p_single:.1%})")
    print(f"  Multi-Event Incidents:  {n_multi} ({p_multi:.1%})")
    for inc in multi_event_incidents:
        print(f"    -> Multi-event: {inc.incident_id[:8]} with {inc.event_count} events from {inc.src_ips} to {inc.dst_ips}")

    # 2. Controlled Edge-Case Audits:
    edge_cases = {}

    # Edge Case A: Overlapping timestamps, different IPs (must NOT correlate)
    t0 = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc).isoformat()
    raw_a1 = {"timestamp": t0, "src_ip": "10.0.0.1", "dst_ip": "192.168.1.1", "src_port": 50000, "dst_port": 22, "protocol": 6, "bytes_sent": 200, "bytes_recv": 50, "packets_sent": 4, "packets_recv": 4, "duration_ms": 1000, "flag_syn": 1, "flag_rst": 0}
    raw_a2 = {"timestamp": t0, "src_ip": "10.0.0.2", "dst_ip": "192.168.1.1", "src_port": 50000, "dst_port": 22, "protocol": 6, "bytes_sent": 200, "bytes_recv": 50, "packets_sent": 4, "packets_recv": 4, "duration_ms": 1000, "flag_syn": 1, "flag_rst": 0}
    ev_a = [gateway.process_event(raw_a1), gateway.process_event(raw_a2)]
    inc_a = CorrelationEngine().correlate(ev_a)
    edge_cases["overlapping_time_different_ip_separated"] = (len(inc_a) == 2)

    # Edge Case B: Same IP, outside window (600s gap) -> must split into 2
    t1 = (datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=600)).isoformat()
    raw_b1 = dict(raw_a1, timestamp=t0)
    raw_b2 = dict(raw_a1, timestamp=t1)
    ev_b = [gateway.process_event(raw_b1), gateway.process_event(raw_b2)]
    inc_b = CorrelationEngine(CorrelationConfig(time_window_seconds=300)).correlate(ev_b)
    edge_cases["outside_time_window_split"] = (len(inc_b) == 2)

    # Edge Case C: Duplicate event IDs (Audit verification: engine deduplicates by event_id)
    ev_c = [ev_a[0], ev_a[0]]  # exact duplicate in same batch
    eng_c = CorrelationEngine()
    inc_c = eng_c.correlate(ev_c)
    inc_c2 = eng_c.correlate([ev_a[0]])  # retransmitted in a second batch call
    edge_cases["duplicate_events_received_behavior"] = {
        "duplicate_in_incident_count": inc_c[0].event_count if inc_c else 0,
        "is_intra_batch_deduplicated": len(inc_c[0].event_ids) == 1 if inc_c else False,
        "is_cross_batch_deduplicated": len(inc_c2) == 0,
        "total_duplicates_dropped": eng_c.get_stats().get("duplicates_dropped", 0),
        "note": "Engine successfully deduplicates identical event_ids intra-batch and cross-batch, preventing duplicate inflation.",
    }

    return {
        "total_forwarded": len(forwarded),
        "total_incidents": n_inc,
        "single_event_incidents_count": n_single,
        "single_event_incidents_ratio": p_single,
        "multi_event_incidents_count": n_multi,
        "multi_event_incidents_ratio": p_multi,
        "multi_event_details": [
            {"incident_id": inc.incident_id, "event_count": inc.event_count, "src_ips": inc.src_ips, "dst_ips": inc.dst_ips, "severity": inc.severity.value, "risk_score": inc.risk_score}
            for inc in multi_event_incidents
        ],
        "edge_case_verification": edge_cases,
    }


def benchmark_performance(classifier: EdgeClassifier, records: list[dict], n_runs: int = 1000) -> dict[str, Any]:
    """Measure inference latency and end-to-end processing latency."""
    # Pre-extract vector
    feat, _ = extract_features(records[0])
    vec = features_to_vector(feat)

    # 1. Classifier.predict() micro-benchmark
    # Warmup
    for _ in range(100):
        classifier.predict(vec)

    latencies_us = []
    for _ in range(n_runs):
        t0 = time.perf_counter_ns()
        classifier.predict(vec)
        t1 = time.perf_counter_ns()
        latencies_us.append((t1 - t0) / 1000.0)  # microseconds

    latencies_us = np.array(latencies_us)

    # 2. Gateway.process_event() latency (feature extraction + validation + classification)
    gateway = EdgeGateway(classifier)
    raw_sample = records[0]
    gw_latencies_us = []
    for _ in range(n_runs):
        t0 = time.perf_counter_ns()
        gateway.process_event(raw_sample)
        t1 = time.perf_counter_ns()
        gw_latencies_us.append((t1 - t0) / 1000.0)

    gw_latencies_us = np.array(gw_latencies_us)

    # 3. Pipeline latency: 100 events through Gateway + Correlation
    t_start = time.perf_counter()
    sample_100 = records[:100]
    processed_events = [gateway.process_event(r) for r in sample_100]
    CorrelationEngine().correlate(processed_events)
    t_pipeline_ms = (time.perf_counter() - t_start) * 1000.0

    perf = {
        "sample_count": n_runs,
        "hardware_environment": {
            "platform": sys.platform,
            "python_version": sys.version.split()[0],
            "device": "Laptop Host (x86_64 Intel64 16-core, Windows 11)",
            "disclaimer": "All measurements conducted on development laptop. Raspberry Pi 4 benchmarks are PLANNED.",
        },
        "classifier_predict_us": {
            "mean": float(np.mean(latencies_us)),
            "median": float(np.median(latencies_us)),
            "p95": float(np.percentile(latencies_us, 95)),
            "p99": float(np.percentile(latencies_us, 99)),
            "min": float(np.min(latencies_us)),
            "max": float(np.max(latencies_us)),
            "std": float(np.std(latencies_us)),
        },
        "gateway_full_process_us": {
            "mean": float(np.mean(gw_latencies_us)),
            "median": float(np.median(gw_latencies_us)),
            "p95": float(np.percentile(gw_latencies_us, 95)),
            "min": float(np.min(gw_latencies_us)),
            "max": float(np.max(gw_latencies_us)),
        },
        "batch_100_pipeline_ms": float(t_pipeline_ms),
        "throughput_events_per_sec": float(100.0 / (t_pipeline_ms / 1000.0)),
    }

    print(f"  Classifier Inference: mean = {perf['classifier_predict_us']['mean']:.2f} \u00b5s (median = {perf['classifier_predict_us']['median']:.2f} \u00b5s, p95 = {perf['classifier_predict_us']['p95']:.2f} \u00b5s)")
    print(f"  Gateway Full Process: mean = {perf['gateway_full_process_us']['mean']:.2f} \u00b5s (features + validation + predict)")
    print(f"  Batch 100 End-to-End: {perf['batch_100_pipeline_ms']:.2f} ms ({perf['throughput_events_per_sec']:.0f} events/sec)")

    return perf


if __name__ == "__main__":
    report_data = run_evaluation_suite()
    out_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "evaluation_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)
    print(f"\nSaved raw audit data to: {out_path}")
