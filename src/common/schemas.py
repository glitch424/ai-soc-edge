"""
Common Pydantic schemas for AI-SOC Edge.

Defines the data contracts between components:
- EdgeEvent: output of C1 (edge gateway), carries event_id
- CorrelatedIncident: output of C2 (correlation engine), carries incident_id
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class Classification(str, Enum):
    """Edge classifier output label."""
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    UNCERTAIN = "uncertain"  # model confidence below floor


class Severity(str, Enum):
    """Incident severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Feature schema — the fixed set of numeric features the classifier expects
# ---------------------------------------------------------------------------

class TelemetryFeatures(BaseModel):
    """
    Numeric features extracted from raw telemetry.

    All fields are required for classifier inference.  If any field is
    missing or invalid, the event should be marked UNCERTAIN and forwarded.
    """
    src_port: int = Field(..., ge=0, le=65535, description="Source port number")
    dst_port: int = Field(..., ge=0, le=65535, description="Destination port number")
    protocol: int = Field(..., ge=0, le=255, description="IP protocol number (6=TCP, 17=UDP, 1=ICMP)")
    bytes_sent: int = Field(..., ge=0, description="Total bytes sent")
    bytes_recv: int = Field(..., ge=0, description="Total bytes received")
    packets_sent: int = Field(..., ge=0, description="Total packets sent")
    packets_recv: int = Field(..., ge=0, description="Total packets received")
    duration_ms: int = Field(..., ge=0, description="Flow duration in milliseconds")
    flag_syn: int = Field(..., ge=0, le=1, description="SYN flag seen (0 or 1)")
    flag_rst: int = Field(..., ge=0, le=1, description="RST flag seen (0 or 1)")


# Feature names in the order the classifier expects them
FEATURE_NAMES = [
    "src_port", "dst_port", "protocol",
    "bytes_sent", "bytes_recv",
    "packets_sent", "packets_recv",
    "duration_ms", "flag_syn", "flag_rst",
]


# ---------------------------------------------------------------------------
# C1 output — EdgeEvent
# ---------------------------------------------------------------------------

class EdgeEvent(BaseModel):
    """
    Structured event produced by the Edge Security Gateway (C1).

    - event_id is assigned at the edge.
    - incident_id is NOT set here; it is assigned by C2 (correlation).
    """
    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique event identifier assigned at the edge",
    )
    device_id: str = Field(
        default="edge-laptop-01",
        description="Identifier of the edge device that produced this event",
    )
    schema_version: str = Field(
        default="1.0.0",
        description="Version of this event schema",
    )
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="UTC ISO-8601 timestamp of event creation",
    )
    src_ip: str = Field(..., description="Source IP address from raw telemetry")
    dst_ip: str = Field(..., description="Destination IP address from raw telemetry")
    features: TelemetryFeatures = Field(..., description="Extracted numeric features")
    classification: Classification = Field(..., description="Classifier label")
    attack_probability: float = Field(
        ..., ge=0.0, le=1.0,
        description="Model's estimated attack-class probability",
    )
    model_confidence: float = Field(
        ..., ge=0.0, le=1.0,
        description=(
            "Confidence estimate derived from the Decision Tree's class-probability "
            "margin. This is NOT a calibrated probability; it is max(class_probs) and "
            "reflects the tree's leaf-node purity, not true predictive certainty."
        ),
    )
    forwarded: bool = Field(
        ...,
        description="Whether this event was forwarded to the cloud",
    )
    uncertainty_notes: Optional[str] = Field(
        default=None,
        description="Explanation when the event is classified as UNCERTAIN",
    )


# ---------------------------------------------------------------------------
# C2 output — CorrelatedIncident
# ---------------------------------------------------------------------------

class CorrelatedIncident(BaseModel):
    """
    Structured incident produced by the Correlation & Risk Engine (C2).

    - incident_id is created here, not at the edge.
    - event_ids references the EdgeEvents that were grouped.
    """
    incident_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique incident identifier assigned by the correlation engine",
    )
    schema_version: str = Field(
        default="1.0.0",
        description="Version of this incident schema",
    )
    event_ids: list[str] = Field(
        ..., min_length=1,
        description="List of event_ids grouped into this incident",
    )
    device_ids: list[str] = Field(
        ...,
        description="Unique device IDs from the grouped events",
    )
    src_ips: list[str] = Field(
        ...,
        description="Unique source IPs across grouped events",
    )
    dst_ips: list[str] = Field(
        ...,
        description="Unique destination IPs across grouped events",
    )
    first_seen: str = Field(
        ..., description="ISO-8601 timestamp of the earliest event in this group",
    )
    last_seen: str = Field(
        ..., description="ISO-8601 timestamp of the latest event in this group",
    )
    event_count: int = Field(
        ..., ge=1, description="Number of events in this incident",
    )
    severity: Severity = Field(
        ..., description="Computed incident severity",
    )
    risk_score: float = Field(
        ..., ge=0.0, le=100.0,
        description="Deterministic risk score (0-100)",
    )
    risk_explanation: str = Field(
        ...,
        description="Human-readable explanation of the risk score calculation",
    )
    correlation_reason: str = Field(
        ...,
        description="Why these events were grouped (e.g. same src_ip within time window)",
    )
    technique_ids: list[str] = Field(
        default_factory=list,
        description="MITRE ATT&CK technique IDs (enrichment — PLANNED for later phases)",
    )

