"""
Edge Security Gateway (C1) — main orchestration module.

Ties together telemetry ingestion, feature extraction, classification,
and forwarding decisions into a single process_event() function.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from src.common.schemas import (
    EdgeEvent,
    Classification,
    TelemetryFeatures,
)
from src.edge.features import extract_features, features_to_vector
from src.edge.classifier import EdgeClassifier, ClassifierConfig

logger = logging.getLogger(__name__)


class EdgeGateway:
    """
    The Edge Security Gateway processes raw telemetry into structured
    EdgeEvent objects, classifies them, and decides whether to forward
    to the cloud correlation engine.
    """

    def __init__(self, classifier: EdgeClassifier):
        self.classifier = classifier
        # Counters for observability
        self.stats = {
            "total_processed": 0,
            "forwarded": 0,
            "filtered": 0,
            "uncertain": 0,
            "feature_errors": 0,
        }

    def process_event(self, raw: dict) -> EdgeEvent:
        """
        Process a single raw telemetry record.

        Steps:
          1. Extract and validate features.
          2. Classify (or mark UNCERTAIN on feature failure).
          3. Apply forwarding decision.
          4. Return a structured EdgeEvent.

        Args:
            raw: raw telemetry dict with IP addresses and flow features.

        Returns:
            EdgeEvent with classification and forwarding decision.
        """
        self.stats["total_processed"] += 1
        timestamp = raw.get("timestamp", datetime.now(timezone.utc).isoformat())
        src_ip = raw.get("src_ip", "0.0.0.0")
        dst_ip = raw.get("dst_ip", "0.0.0.0")

        # Step 1: Extract features
        features, error = extract_features(raw)

        if features is None:
            # Feature extraction failed — mark UNCERTAIN and forward
            self.stats["feature_errors"] += 1
            self.stats["uncertain"] += 1
            self.stats["forwarded"] += 1

            # Create a zeroed-out feature set as placeholder
            zero_features = TelemetryFeatures(
                src_port=0, dst_port=0, protocol=0,
                bytes_sent=0, bytes_recv=0,
                packets_sent=0, packets_recv=0,
                duration_ms=0, flag_syn=0, flag_rst=0,
            )

            logger.warning(
                "Feature extraction failed for event from %s: %s — forwarding as UNCERTAIN",
                src_ip, error,
            )

            return EdgeEvent(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                features=zero_features,
                classification=Classification.UNCERTAIN,
                attack_probability=0.0,
                model_confidence=0.0,
                forwarded=True,
                uncertainty_notes=f"Feature extraction failed: {error}",
            )

        # Step 2: Classify
        vector = features_to_vector(features)
        result = self.classifier.predict(vector)

        # Step 3: Determine classification label
        if result["should_forward"] and result["model_confidence"] < self.classifier.config.confidence_floor:
            classification = Classification.UNCERTAIN
            self.stats["uncertain"] += 1
            uncertainty_notes = result["forward_reason"]
        elif result["label"] == 1:
            classification = Classification.SUSPICIOUS
            uncertainty_notes = None
        else:
            classification = Classification.BENIGN
            uncertainty_notes = None

        # Step 4: Update stats
        if result["should_forward"]:
            self.stats["forwarded"] += 1
        else:
            self.stats["filtered"] += 1

        event = EdgeEvent(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            features=features,
            classification=classification,
            attack_probability=result["attack_probability"],
            model_confidence=result["model_confidence"],
            forwarded=result["should_forward"],
            uncertainty_notes=uncertainty_notes,
        )

        logger.info(
            "Processed event %s: %s (attack_prob=%.3f, confidence=%.3f, forwarded=%s)",
            event.event_id[:8], classification.value,
            result["attack_probability"], result["model_confidence"],
            result["should_forward"],
        )

        return event

    def get_stats(self) -> dict:
        """Return current processing statistics."""
        return dict(self.stats)

