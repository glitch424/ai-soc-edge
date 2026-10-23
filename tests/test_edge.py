"""
Tests for Edge Security Gateway (C1).

Covers: feature extraction, classification, forwarding decisions,
uncertain events, malformed input handling, and event ID uniqueness.
"""

from __future__ import annotations

import pytest

from src.common.schemas import (
    EdgeEvent,
    Classification,
    TelemetryFeatures,
    FEATURE_NAMES,
)
from src.edge.telemetry import generate_telemetry
from src.edge.features import extract_features, features_to_vector
from src.edge.classifier import EdgeClassifier, ClassifierConfig
from src.edge.gateway import EdgeGateway


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def trained_classifier():
    """Train a classifier on synthetic data for testing."""
    records = generate_telemetry(n_benign=200, n_attack=150, seed=42)
    X, y = [], []
    for r in records:
        features, err = extract_features(r)
        if features:
            X.append(features_to_vector(features))
            y.append(r["is_attack"])
    clf = EdgeClassifier(ClassifierConfig(
        attack_threshold=0.5,
        confidence_floor=0.7,
        max_depth=5,
        random_state=42,
    ))
    clf.train(X, y)
    return clf


@pytest.fixture
def gateway(trained_classifier):
    """Create an EdgeGateway with a trained classifier."""
    return EdgeGateway(trained_classifier)


def _make_raw(overrides=None):
    """Create a valid raw telemetry record with optional overrides."""
    record = {
        "timestamp": "2026-10-23T10:00:00+00:00",
        "src_ip": "10.0.0.1",
        "dst_ip": "192.168.1.1",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": 6,
        "bytes_sent": 500,
        "bytes_recv": 2000,
        "packets_sent": 5,
        "packets_recv": 10,
        "duration_ms": 1000,
        "flag_syn": 1,
        "flag_rst": 0,
    }
    if overrides:
        record.update(overrides)
    return record


# ---------------------------------------------------------------------------
# Test 1: Valid telemetry feature extraction
# ---------------------------------------------------------------------------

class TestFeatureExtraction:
    def test_valid_extraction(self):
        raw = _make_raw()
        features, error = extract_features(raw)
        assert features is not None
        assert error is None
        assert features.src_port == 50000
        assert features.dst_port == 443

    def test_missing_field(self):
        raw = _make_raw()
        del raw["src_port"]
        features, error = extract_features(raw)
        assert features is None
        assert "Missing" in error
        assert "src_port" in error

    def test_invalid_field_value(self):
        raw = _make_raw({"src_port": -1})
        features, error = extract_features(raw)
        assert features is None
        assert "validation failed" in error.lower() or "Feature" in error

    def test_vector_order(self):
        raw = _make_raw()
        features, _ = extract_features(raw)
        vec = features_to_vector(features)
        assert len(vec) == len(FEATURE_NAMES)
        assert vec[0] == 50000.0  # src_port
        assert vec[1] == 443.0    # dst_port


# ---------------------------------------------------------------------------
# Test 2-4: Classification and forwarding
# ---------------------------------------------------------------------------

class TestClassification:
    def test_benign_classification(self, gateway):
        """A clearly benign record should be classified benign."""
        raw = _make_raw({
            "src_ip": "192.168.1.100",
            "dst_ip": "8.8.8.8",
            "src_port": 55000,
            "dst_port": 53,
            "protocol": 17,
            "bytes_sent": 60,
            "bytes_recv": 120,
            "packets_sent": 1,
            "packets_recv": 1,
            "duration_ms": 20,
            "flag_syn": 0,
            "flag_rst": 0,
        })
        event = gateway.process_event(raw)
        assert event.classification == Classification.BENIGN

    def test_suspicious_classification(self, gateway):
        """A port-scan-like record should be classified suspicious."""
        raw = _make_raw({
            "src_ip": "10.0.0.150",
            "dst_ip": "192.168.1.20",
            "src_port": 55000,
            "dst_port": 80,
            "protocol": 6,
            "bytes_sent": 44,
            "bytes_recv": 0,
            "packets_sent": 1,
            "packets_recv": 0,
            "duration_ms": 5,
            "flag_syn": 1,
            "flag_rst": 1,
        })
        event = gateway.process_event(raw)
        assert event.classification in (Classification.SUSPICIOUS, Classification.UNCERTAIN)
        assert event.forwarded is True

    def test_forwarding_above_threshold(self, gateway):
        """Events with high attack probability must be forwarded."""
        raw = _make_raw({
            "src_port": 55000,
            "dst_port": 22,
            "bytes_sent": 44,
            "bytes_recv": 0,
            "packets_sent": 1,
            "packets_recv": 0,
            "duration_ms": 5,
            "flag_syn": 1,
            "flag_rst": 1,
        })
        event = gateway.process_event(raw)
        if event.attack_probability >= 0.5:
            assert event.forwarded is True

    def test_forwarding_low_confidence(self, trained_classifier):
        """Events where model confidence is below the floor should be forwarded."""
        # Use a very high confidence floor to force uncertainty
        config = ClassifierConfig(
            attack_threshold=0.99,
            confidence_floor=0.999,  # almost everything is uncertain
            max_depth=5,
            random_state=42,
        )
        clf = EdgeClassifier(config)
        records = generate_telemetry(n_benign=200, n_attack=150, seed=42)
        X, y = [], []
        for r in records:
            features, err = extract_features(r)
            if features:
                X.append(features_to_vector(features))
                y.append(r["is_attack"])
        clf.train(X, y)

        gw = EdgeGateway(clf)
        raw = _make_raw()
        event = gw.process_event(raw)
        # With confidence_floor=0.999, most events should be forwarded
        # because model_confidence is rarely >= 0.999
        if event.model_confidence < 0.999:
            assert event.forwarded is True


# ---------------------------------------------------------------------------
# Test 5: Malformed / missing features -> UNCERTAIN, forwarded
# ---------------------------------------------------------------------------

class TestMalformedInput:
    def test_missing_features_forward_uncertain(self, gateway):
        """Events with missing features must be marked UNCERTAIN and forwarded."""
        raw = {"timestamp": "2026-10-23T10:00:00+00:00", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}
        event = gateway.process_event(raw)
        assert event.classification == Classification.UNCERTAIN
        assert event.forwarded is True
        assert event.uncertainty_notes is not None

    def test_empty_input(self, gateway):
        """Empty input should produce UNCERTAIN event."""
        event = gateway.process_event({})
        assert event.classification == Classification.UNCERTAIN
        assert event.forwarded is True


# ---------------------------------------------------------------------------
# Test 6: Event ID uniqueness
# ---------------------------------------------------------------------------

class TestEventIdUniqueness:
    def test_unique_ids(self, gateway):
        """All generated events must have unique event_ids."""
        raw = _make_raw()
        events = [gateway.process_event(raw) for _ in range(100)]
        ids = [e.event_id for e in events]
        assert len(ids) == len(set(ids)), "Duplicate event_ids found!"


# ---------------------------------------------------------------------------
# Test: Untrained model safe fallback
# ---------------------------------------------------------------------------

class TestUntrainedModel:
    def test_untrained_forwards_all(self):
        """An untrained classifier should forward everything."""
        clf = EdgeClassifier()
        gw = EdgeGateway(clf)
        raw = _make_raw()
        event = gw.process_event(raw)
        assert event.forwarded is True

    def test_untrained_returns_valid_event(self):
        clf = EdgeClassifier()
        gw = EdgeGateway(clf)
        raw = _make_raw()
        event = gw.process_event(raw)
        # Must still produce a valid EdgeEvent
        assert isinstance(event, EdgeEvent)
        assert event.event_id is not None


# ---------------------------------------------------------------------------
# Test: Gateway stats
# ---------------------------------------------------------------------------

class TestGatewayStats:
    def test_stats_count(self, gateway):
        """Stats must accurately reflect processed events."""
        records = generate_telemetry(n_benign=10, n_attack=5, seed=77)
        for r in records:
            gateway.process_event(r)
        stats = gateway.get_stats()
        assert stats["total_processed"] == 15
        assert stats["forwarded"] + stats["filtered"] == 15

