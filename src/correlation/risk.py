"""
Risk scoring for correlated incidents.

The risk score is a deterministic, transparent formula.
Every component of the score is documented and traceable.

Risk Score (0–100) = weighted sum of:
  - event_count_score   (0-25): more events → higher risk
  - attack_prob_score   (0-30): average attack probability
  - pattern_score       (0-25): suspicious patterns (port diversity, etc.)
  - duration_score      (0-20): very short or very long durations are suspicious
"""

from __future__ import annotations

from src.common.schemas import EdgeEvent, Severity


def compute_risk(events: list[EdgeEvent]) -> dict:
    """
    Compute a deterministic risk score and severity for a group of events.

    Args:
        events: list of EdgeEvent objects in one correlated group.

    Returns:
        dict with:
          - risk_score: float [0, 100]
          - severity: Severity enum
          - explanation: human-readable breakdown
    """
    n = len(events)
    parts: list[str] = []

    # --- Component 1: Event count (0-25) ---
    # 1 event = 5, 2-3 = 10, 4-7 = 15, 8-15 = 20, 16+ = 25
    if n >= 16:
        event_count_score = 25.0
    elif n >= 8:
        event_count_score = 20.0
    elif n >= 4:
        event_count_score = 15.0
    elif n >= 2:
        event_count_score = 10.0
    else:
        event_count_score = 5.0
    parts.append(f"event_count({n})={event_count_score:.0f}/25")

    # --- Component 2: Average attack probability (0-30) ---
    avg_attack_prob = sum(e.attack_probability for e in events) / n
    attack_prob_score = avg_attack_prob * 30.0
    parts.append(f"avg_attack_prob({avg_attack_prob:.2f})={attack_prob_score:.1f}/30")

    # --- Component 3: Pattern score (0-25) ---
    pattern_score = 0.0

    # 3a: Port diversity — many different dst_ports suggest scanning (0-10)
    unique_dst_ports = len(set(e.features.dst_port for e in events))
    if unique_dst_ports >= 10:
        port_diversity = 10.0
    elif unique_dst_ports >= 5:
        port_diversity = 7.0
    elif unique_dst_ports >= 3:
        port_diversity = 4.0
    else:
        port_diversity = 0.0
    pattern_score += port_diversity
    parts.append(f"port_diversity({unique_dst_ports})={port_diversity:.0f}/10")

    # 3b: RST flag ratio — high RST flags suggest scan/probe (0-8)
    rst_count = sum(1 for e in events if e.features.flag_rst == 1)
    rst_ratio = rst_count / n
    rst_score = rst_ratio * 8.0
    pattern_score += rst_score
    parts.append(f"rst_ratio({rst_ratio:.2f})={rst_score:.1f}/8")

    # 3c: Bytes ratio anomaly — high sent/recv ratio may indicate exfiltration (0-7)
    total_sent = sum(e.features.bytes_sent for e in events)
    total_recv = sum(e.features.bytes_recv for e in events)
    if total_recv > 0:
        send_recv_ratio = total_sent / total_recv
    else:
        send_recv_ratio = float(total_sent) if total_sent > 0 else 0.0

    if send_recv_ratio > 50:
        bytes_score = 7.0
    elif send_recv_ratio > 10:
        bytes_score = 5.0
    elif send_recv_ratio > 5:
        bytes_score = 3.0
    else:
        bytes_score = 0.0
    pattern_score += bytes_score
    parts.append(f"send_recv_ratio({send_recv_ratio:.1f})={bytes_score:.1f}/7")

    # --- Component 4: Duration anomaly (0-20) ---
    avg_duration = sum(e.features.duration_ms for e in events) / n
    if avg_duration < 10:
        # Extremely short flows — possible scan
        duration_score = 15.0
    elif avg_duration < 50:
        duration_score = 10.0
    elif avg_duration > 20000:
        # Very long flows — possible exfiltration or C2
        duration_score = 12.0
    elif avg_duration > 10000:
        duration_score = 8.0
    else:
        duration_score = 0.0
    parts.append(f"avg_duration_ms({avg_duration:.0f})={duration_score:.1f}/20")

    # --- Total ---
    risk_score = min(100.0, event_count_score + attack_prob_score + pattern_score + duration_score)
    risk_score = round(risk_score, 1)

    # Severity mapping
    if risk_score >= 75:
        severity = Severity.CRITICAL
    elif risk_score >= 50:
        severity = Severity.HIGH
    elif risk_score >= 25:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW

    explanation = f"Risk={risk_score}/100 [{severity.value}]: " + " + ".join(parts)

    return {
        "risk_score": risk_score,
        "severity": severity,
        "explanation": explanation,
    }

