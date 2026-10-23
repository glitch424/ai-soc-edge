"""
Tests for Correlation & Risk Engine (C2).

Covers: correlation of related events, separation of unrelated events,
incident ID generation, deterministic risk scoring, and event ID
preservation.
"""

from __future__ import annotations

import pytest
from datetime import datetime, timezone, timedelta

from src.common.schemas import (
    EdgeEvent,
    CorrelatedIncident,
    Classification,
    Severity,
    TelemetryFeatures,
)
from src.correlation.engine import CorrelationEngine, CorrelationConfig
from src.correlation.risk import compute_risk


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_event(
    src_ip="10.0.0.1",
    dst_ip="192.168.1.1",
    timestamp="2026-10-23T10:00:00+00:00",
    attack_prob=0.9,
    confidence=0.95,
    dst_port=80,
    bytes_sent=50,
    bytes_recv=20,
    duration_ms=10,
    flag_rst=1,
    forwarded=True,
    classification=Classification.SUSPICIOUS,
) -> EdgeEvent:
    """Create a test EdgeEvent."""
    features = TelemetryFeatures(
        src_port=50000,
        dst_port=dst_port,
        protocol=6,
        bytes_sent=bytes_sent,
        bytes_recv=bytes_recv,
        packets_sent=1,
        packets_recv=0,
        duration_ms=duration_ms,
        flag_syn=1,
        flag_rst=flag_rst,
    )
    return EdgeEvent(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        features=features,
        classification=classification,
        attack_probability=attack_prob,
        model_confidence=confidence,
        forwarded=forwarded,
    )


# ---------------------------------------------------------------------------
# Test 7: Correlation of related events
# ---------------------------------------------------------------------------

class TestCorrelation:
    def test_related_events_grouped(self):
        """Events with same src_ip and dst_ip within time window are grouped."""
        base_time = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
        events = [
            _make_event(
                src_ip="10.0.0.150",
                dst_ip="192.168.1.20",
                timestamp=(base_time + timedelta(seconds=i * 2)).isoformat(),
                dst_port=i + 1,
            )
            for i in range(5)
        ]
        engine = CorrelationEngine(CorrelationConfig(time_window_seconds=300))
        incidents = engine.correlate(events)

        assert len(incidents) == 1
        assert incidents[0].event_count == 5
        assert len(incidents[0].event_ids) == 5

    def test_unrelated_events_separate(self):
        """Events with different src_ip should NOT be grouped together."""
        base_time = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
        events = [
            _make_event(
                src_ip=f"10.0.0.{i}",
                dst_ip="192.168.1.20",
                timestamp=base_time.isoformat(),
            )
            for i in range(3)
        ]
        engine = CorrelationEngine(CorrelationConfig(time_window_seconds=300))
        incidents = engine.correlate(events)

        # Each event comes from a different src_ip, so they should be separate
        assert len(incidents) == 3

    def test_time_window_split(self):
        """Events outside the time window should form separate incidents."""
        base_time = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
        events = [
            _make_event(
                src_ip="10.0.0.1",
                dst_ip="192.168.1.1",
                timestamp=base_time.isoformat(),
            ),
            _make_event(
                src_ip="10.0.0.1",
                dst_ip="192.168.1.1",
                # 10 minutes later = outside 5-min window
                timestamp=(base_time + timedelta(minutes=10)).isoformat(),
            ),
        ]
        engine = CorrelationEngine(CorrelationConfig(time_window_seconds=300))
        incidents = engine.correlate(events)

        assert len(incidents) == 2

    def test_not_grouped_by_time_alone(self):
        """Events at the same time but different IPs must NOT be grouped."""
        ts = "2026-10-23T10:00:00+00:00"
        events = [
            _make_event(src_ip="10.0.0.1", dst_ip="192.168.1.1", timestamp=ts),
            _make_event(src_ip="10.0.0.2", dst_ip="192.168.1.2", timestamp=ts),
        ]
        engine = CorrelationEngine()
        incidents = engine.correlate(events)
        assert len(incidents) == 2

    def test_filtered_events_ignored(self):
        """Events with forwarded=False should be excluded from correlation."""
        events = [
            _make_event(forwarded=False),
            _make_event(forwarded=False),
        ]
        engine = CorrelationEngine()
        incidents = engine.correlate(events)
        assert len(incidents) == 0


# ---------------------------------------------------------------------------
# Test 8: Incident ID generation
# ---------------------------------------------------------------------------

class TestIncidentId:
    def test_unique_incident_ids(self):
        """All incidents must have unique incident_ids."""
        base_time = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
        events = [
            _make_event(
                src_ip=f"10.0.0.{i}",
                dst_ip="192.168.1.20",
                timestamp=base_time.isoformat(),
            )
            for i in range(10)
        ]
        engine = CorrelationEngine()
        incidents = engine.correlate(events)

        ids = [inc.incident_id for inc in incidents]
        assert len(ids) == len(set(ids)), "Duplicate incident_ids found!"


# ---------------------------------------------------------------------------
# Test 9: Deterministic risk scoring
# ---------------------------------------------------------------------------

class TestRiskScoring:
    def test_risk_score_range(self):
        """Risk score must be between 0 and 100."""
        events = [_make_event()]
        result = compute_risk(events)
        assert 0.0 <= result["risk_score"] <= 100.0

    def test_deterministic(self):
        """Same input must produce the same risk score."""
        events = [_make_event(), _make_event()]
        r1 = compute_risk(events)
        r2 = compute_risk(events)
        assert r1["risk_score"] == r2["risk_score"]

    def test_more_events_higher_risk(self):
        """More events in a group should produce a higher event_count component."""
        one_event = [_make_event()]
        many_events = [_make_event(dst_port=i) for i in range(10)]
        r1 = compute_risk(one_event)
        r2 = compute_risk(many_events)
        assert r2["risk_score"] >= r1["risk_score"]

    def test_explanation_present(self):
        """Risk explanation must be a non-empty string."""
        events = [_make_event()]
        result = compute_risk(events)
        assert len(result["explanation"]) > 0
        assert "Risk=" in result["explanation"]

    def test_severity_mapping(self):
        """Severity must correspond to risk score ranges."""
        # Low risk: single benign-looking event
        low_events = [_make_event(attack_prob=0.1, flag_rst=0, duration_ms=1000, bytes_sent=500)]
        result = compute_risk(low_events)
        if result["risk_score"] < 25:
            assert result["severity"] == Severity.LOW


# ---------------------------------------------------------------------------
# Test 10: Event ID preservation
# ---------------------------------------------------------------------------

class TestEventIdPreservation:
    def test_event_ids_preserved(self):
        """Incident must reference the original event_ids."""
        events = [_make_event() for _ in range(3)]
        original_ids = [e.event_id for e in events]

        # Make them share src_ip and dst_ip
        for e in events:
            e.src_ip = "10.0.0.99"
            e.dst_ip = "192.168.1.99"

        engine = CorrelationEngine()
        incidents = engine.correlate(events)

        assert len(incidents) == 1
        for eid in original_ids:
            assert eid in incidents[0].event_ids


# ---------------------------------------------------------------------------
# Test: Correlation stats
# ---------------------------------------------------------------------------

class TestCorrelationStats:
    def test_stats_accuracy(self):
        """Stats should accurately reflect correlation results."""
        events = [
            _make_event(src_ip="10.0.0.1", dst_ip="192.168.1.1"),
            _make_event(src_ip="10.0.0.1", dst_ip="192.168.1.1"),
            _make_event(src_ip="10.0.0.2", dst_ip="192.168.1.2"),
        ]
        engine = CorrelationEngine()
        incidents = engine.correlate(events)
        stats = engine.get_stats()

        assert stats["events_received"] == 3
        assert stats["incidents_created"] == 2


# ---------------------------------------------------------------------------
# Test: Deduplication and Edge Cases
# ---------------------------------------------------------------------------

class TestDeduplicationAndEdgeCases:
    def test_duplicate_events_deduplicated(self):
        """Duplicate event_ids within the same batch must be dropped."""
        ev = _make_event(src_ip="10.0.0.1", dst_ip="192.168.1.1")
        # Submit the exact same event twice in one call
        engine = CorrelationEngine()
        incidents = engine.correlate([ev, ev])

        assert len(incidents) == 1
        assert incidents[0].event_count == 1
        assert len(incidents[0].event_ids) == 1
        assert engine.get_stats()["duplicates_dropped"] == 1

    def test_cross_batch_duplicate_deduplication(self):
        """Duplicate event_ids sent across separate batch calls must also be dropped."""
        ev = _make_event(src_ip="10.0.0.1", dst_ip="192.168.1.1")
        engine = CorrelationEngine()
        inc1 = engine.correlate([ev])
        inc2 = engine.correlate([ev])  # retransmitted in a second batch

        assert len(inc1) == 1
        assert len(inc2) == 0  # second batch should not create a duplicate incident
        assert engine.get_stats()["duplicates_dropped"] == 1

    def test_risk_monotonicity_with_event_count(self):
        """Higher event count for identical patterns must yield equal or higher risk score."""
        base_time = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
        ev_1 = [_make_event(src_ip="10.0.0.5", dst_ip="192.168.1.50")]
        ev_5 = [
            _make_event(
                src_ip="10.0.0.5",
                dst_ip="192.168.1.50",
                timestamp=(base_time + timedelta(seconds=i * 5)).isoformat(),
            )
            for i in range(5)
        ]
        r1 = compute_risk(ev_1)
        r5 = compute_risk(ev_5)
        assert r5["risk_score"] > r1["risk_score"]


