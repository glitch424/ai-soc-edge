"""
Feature extraction and validation for edge telemetry.

Extracts the fixed set of numeric features from raw telemetry dicts
and validates them against the TelemetryFeatures schema.
"""

from __future__ import annotations

from typing import Optional
from pydantic import ValidationError

from src.common.schemas import TelemetryFeatures, FEATURE_NAMES


def extract_features(raw: dict) -> tuple[Optional[TelemetryFeatures], Optional[str]]:
    """
    Extract and validate features from a raw telemetry record.

    Args:
        raw: raw telemetry dict (from telemetry generator or real capture).

    Returns:
        (features, error_message):
          - On success: (TelemetryFeatures instance, None)
          - On failure: (None, human-readable error string)
    """
    # Collect the fields the schema expects
    feature_data = {}
    missing = []
    for name in FEATURE_NAMES:
        if name in raw:
            feature_data[name] = raw[name]
        else:
            missing.append(name)

    if missing:
        return None, f"Missing feature fields: {', '.join(missing)}"

    try:
        features = TelemetryFeatures(**feature_data)
        return features, None
    except ValidationError as e:
        return None, f"Feature validation failed: {e}"


def features_to_vector(features: TelemetryFeatures) -> list[float]:
    """
    Convert a TelemetryFeatures instance into a flat numeric list
    in the order expected by the classifier.

    Args:
        features: validated TelemetryFeatures.

    Returns:
        list of floats in FEATURE_NAMES order.
    """
    return [float(getattr(features, name)) for name in FEATURE_NAMES]

