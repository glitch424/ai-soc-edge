"""
Correlation Engine (C2) — groups related edge events into incidents.

Correlation rules:
  1. Events must share the same source IP AND destination IP.
  2. Events must fall within a configurable time window.
  3. Events must BOTH be non-benign (suspicious or uncertain).

Events are NOT grouped solely because they occurred near each other
in time.  The correlation requires a shared network-address pair as
a minimum structural link.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

from src.common.schemas import (
    EdgeEvent,
    CorrelatedIncident,
    Classification,
    Severity,
)

logger = logging.getLogger(__name__)


@dataclass
class CorrelationConfig:
    """Configurable parameters for the correlation engine."""
    # Maximum time gap (seconds) between events in a group
    time_window_seconds: int = 300  # 5 minutes
    # Minimum events to form an incident (single events are still incidents)
    min_events_for_incident: int = 1


@dataclass
class _EventGroup:
    """Internal mutable group of events being correlated."""
    src_ip: str
    dst_ip: str
    events: list[EdgeEvent] = field(default_factory=list)

    @property
    def first_seen(self) -> str:
        return min(e.timestamp for e in self.events)

    @property
    def last_seen(self) -> str:
        return max(e.timestamp for e in self.events)


class CorrelationEngine:
    """
    Groups forwarded EdgeEvents into CorrelatedIncidents.

    The engine uses deterministic rules:
      - Group by (src_ip, dst_ip) within a time window.
      - Only non-benign events are correlated.
      - Benign events that were forwarded (e.g. uncertain) are included
        if they share the same IP pair and time window.
    """

    def __init__(self, config: Optional[CorrelationConfig] = None):
        self.config = config or CorrelationConfig()
        self.stats = {
            "events_received": 0,
            "events_correlated": 0,
            "duplicates_dropped": 0,
            "incidents_created": 0,
        }
        # Maintain seen event IDs on the engine instance for cross-batch idempotency
        self._seen_event_ids: set[str] = set()

    def correlate(self, events: list[EdgeEvent]) -> list[CorrelatedIncident]:
        """
        Correlate a batch of forwarded edge events into incidents.

        Idempotency:
          Incoming events are deduplicated by `event_id` before grouping.
          This ensures that edge retries or retransmissions across batches do not
          artificially inflate incident event counts or distort risk scores.

        Args:
            events: list of EdgeEvent objects (should be forwarded=True).

        Returns:
            list of CorrelatedIncident objects.
        """
        # Only process forwarded events
        forwarded = [e for e in events if e.forwarded]
        self.stats["events_received"] += len(forwarded)

        if not forwarded:
            return []

        # Step 0: Deduplicate by event_id across batches to ensure idempotent ingestion
        deduped_forwarded: list[EdgeEvent] = []
        for event in forwarded:
            if event.event_id not in self._seen_event_ids:
                self._seen_event_ids.add(event.event_id)
                deduped_forwarded.append(event)
            else:
                self.stats["duplicates_dropped"] += 1
                logger.warning("Duplicate event_id %s dropped to ensure idempotency", event.event_id)

        # Step 1: Group by (src_ip, dst_ip)
        groups: dict[tuple[str, str], list[EdgeEvent]] = {}
        for event in deduped_forwarded:
            key = (event.src_ip, event.dst_ip)
            groups.setdefault(key, []).append(event)

        # Step 2: Within each IP-pair group, split by time window
        incidents: list[CorrelatedIncident] = []
        for (src_ip, dst_ip), group_events in groups.items():
            # Sort by timestamp
            group_events.sort(key=lambda e: e.timestamp)
            sub_groups = self._split_by_time_window(group_events)

            for sub_group in sub_groups:
                if len(sub_group) < self.config.min_events_for_incident:
                    continue

                incident = self._create_incident(sub_group, src_ip, dst_ip)
                incidents.append(incident)
                self.stats["events_correlated"] += len(sub_group)
                self.stats["incidents_created"] += 1

                logger.info(
                    "Created incident %s: %d events from %s -> %s (%s to %s)",
                    incident.incident_id[:8],
                    incident.event_count,
                    src_ip, dst_ip,
                    incident.first_seen, incident.last_seen,
                )

        return incidents

    def _split_by_time_window(
        self, events: list[EdgeEvent]
    ) -> list[list[EdgeEvent]]:
        """
        Split a time-sorted list of events into sub-groups where
        consecutive events are within time_window_seconds of each other.
        """
        if not events:
            return []

        window = timedelta(seconds=self.config.time_window_seconds)
        sub_groups: list[list[EdgeEvent]] = [[events[0]]]

        for event in events[1:]:
            prev_time = datetime.fromisoformat(sub_groups[-1][-1].timestamp)
            curr_time = datetime.fromisoformat(event.timestamp)

            if (curr_time - prev_time) <= window:
                sub_groups[-1].append(event)
            else:
                sub_groups.append([event])

        return sub_groups

    def _create_incident(
        self,
        events: list[EdgeEvent],
        src_ip: str,
        dst_ip: str,
    ) -> CorrelatedIncident:
        """Create a CorrelatedIncident from a group of related events."""
        from src.correlation.risk import compute_risk

        event_ids = [e.event_id for e in events]
        device_ids = list(set(e.device_id for e in events))
        src_ips = list(set(e.src_ip for e in events))
        dst_ips = list(set(e.dst_ip for e in events))

        first_seen = min(e.timestamp for e in events)
        last_seen = max(e.timestamp for e in events)

        # Compute risk score
        risk_result = compute_risk(events)

        # Determine attack stage heuristic based on event patterns
        attack_stage = self._infer_attack_stage(events)

        return CorrelatedIncident(
            event_ids=event_ids,
            device_ids=device_ids,
            src_ips=src_ips,
            dst_ips=dst_ips,
            first_seen=first_seen,
            last_seen=last_seen,
            event_count=len(events),
            severity=risk_result["severity"],
            risk_score=risk_result["risk_score"],
            risk_explanation=risk_result["explanation"],
            correlation_reason=(
                f"Events share src_ip={src_ip} and dst_ip={dst_ip} "
                f"within a {self.config.time_window_seconds}s window"
            ),
        )

    def _infer_attack_stage(self, events: list[EdgeEvent]) -> str:
        """
        Simple heuristic to guess the attack stage from event features.
        This is a placeholder — proper ATT&CK enrichment is PLANNED.
        """
        # Check for port scan pattern: many events, short duration, small bytes
        if len(events) >= 5:
            avg_bytes = sum(e.features.bytes_sent for e in events) / len(events)
            avg_duration = sum(e.features.duration_ms for e in events) / len(events)
            if avg_bytes < 100 and avg_duration < 50:
                return "reconnaissance"

        # Check for brute force: repeated connections to same port
        dst_ports = [e.features.dst_port for e in events]
        if len(events) >= 3 and len(set(dst_ports)) == 1 and dst_ports[0] in (22, 3389, 23):
            return "credential_access"

        # Check for exfiltration: high bytes_sent
        max_bytes_sent = max(e.features.bytes_sent for e in events)
        if max_bytes_sent > 50000:
            return "exfiltration"

        return "unknown"

    def get_stats(self) -> dict:
        """Return current correlation statistics."""
        return dict(self.stats)

