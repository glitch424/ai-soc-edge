"""
Synthetic telemetry generator for AI-SOC Edge.

Produces raw telemetry dicts that simulate network flow records.
Each record includes source/destination IPs, ports, protocol,
byte/packet counts, duration, and TCP flags.

All data is synthetic.  Performance numbers derived from this data
must be labelled "synthetic-data only".
"""

from __future__ import annotations

import random
from datetime import datetime, timezone, timedelta


# ---------------------------------------------------------------------------
# Scenario definitions — each is a realistic traffic pattern
# ---------------------------------------------------------------------------

# Benign patterns: normal web browsing, DNS, internal file shares
BENIGN_SCENARIOS = [
    {
        "name": "normal_web_browsing",
        "src_ip": "192.168.1.{host}",
        "dst_ip": "93.184.216.34",  # example.com
        "src_port_range": (49152, 65535),
        "dst_port": 443,
        "protocol": 6,  # TCP
        "bytes_sent_range": (200, 2000),
        "bytes_recv_range": (1000, 50000),
        "packets_sent_range": (3, 20),
        "packets_recv_range": (5, 50),
        "duration_ms_range": (100, 5000),
        "flag_syn": 1,
        "flag_rst": 0,
    },
    {
        "name": "dns_lookup",
        "src_ip": "192.168.1.{host}",
        "dst_ip": "8.8.8.8",
        "src_port_range": (49152, 65535),
        "dst_port": 53,
        "protocol": 17,  # UDP
        "bytes_sent_range": (40, 100),
        "bytes_recv_range": (60, 300),
        "packets_sent_range": (1, 2),
        "packets_recv_range": (1, 2),
        "duration_ms_range": (5, 50),
        "flag_syn": 0,
        "flag_rst": 0,
    },
    {
        "name": "internal_file_share",
        "src_ip": "192.168.1.{host}",
        "dst_ip": "192.168.1.10",
        "src_port_range": (49152, 65535),
        "dst_port": 445,
        "protocol": 6,  # TCP
        "bytes_sent_range": (500, 5000),
        "bytes_recv_range": (5000, 100000),
        "packets_sent_range": (5, 30),
        "packets_recv_range": (10, 100),
        "duration_ms_range": (200, 10000),
        "flag_syn": 1,
        "flag_rst": 0,
    },
]

# Attack patterns: port scan, brute force, data exfiltration
ATTACK_SCENARIOS = [
    {
        "name": "port_scan",
        "src_ip": "10.0.0.{host}",
        "dst_ip": "192.168.1.{target}",
        "src_port_range": (49152, 65535),
        "dst_port_range": (1, 1024),  # scans many ports
        "protocol": 6,  # TCP
        "bytes_sent_range": (40, 60),
        "bytes_recv_range": (0, 40),
        "packets_sent_range": (1, 2),
        "packets_recv_range": (0, 1),
        "duration_ms_range": (1, 20),
        "flag_syn": 1,
        "flag_rst": 1,  # RST common in scans
    },
    {
        "name": "brute_force_ssh",
        "src_ip": "10.0.0.{host}",
        "dst_ip": "192.168.1.{target}",
        "src_port_range": (49152, 65535),
        "dst_port": 22,
        "protocol": 6,  # TCP
        "bytes_sent_range": (100, 500),
        "bytes_recv_range": (50, 200),
        "packets_sent_range": (3, 10),
        "packets_recv_range": (3, 10),
        "duration_ms_range": (500, 3000),
        "flag_syn": 1,
        "flag_rst": 0,
    },
    {
        "name": "data_exfiltration",
        "src_ip": "192.168.1.{host}",
        "dst_ip": "203.0.113.{target}",  # suspicious external
        "src_port_range": (49152, 65535),
        "dst_port": 443,
        "protocol": 6,  # TCP
        "bytes_sent_range": (50000, 500000),  # unusually large upload
        "bytes_recv_range": (100, 1000),
        "packets_sent_range": (50, 500),
        "packets_recv_range": (5, 20),
        "duration_ms_range": (5000, 30000),
        "flag_syn": 1,
        "flag_rst": 0,
    },
]


def _pick_from_scenario(scenario: dict, base_time: datetime) -> dict:
    """Generate one raw telemetry record from a scenario template."""
    host = random.randint(100, 200)
    target = random.randint(10, 50)

    src_ip = scenario["src_ip"].format(host=host)
    dst_ip = scenario["dst_ip"].format(host=host, target=target) if "{target}" in scenario["dst_ip"] else scenario["dst_ip"].format(host=host)

    # Destination port: fixed or from a range
    if "dst_port" in scenario:
        dst_port = scenario["dst_port"]
    else:
        dst_port = random.randint(*scenario["dst_port_range"])

    return {
        "timestamp": base_time.isoformat(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": random.randint(*scenario["src_port_range"]),
        "dst_port": dst_port,
        "protocol": scenario["protocol"],
        "bytes_sent": random.randint(*scenario["bytes_sent_range"]),
        "bytes_recv": random.randint(*scenario["bytes_recv_range"]),
        "packets_sent": random.randint(*scenario["packets_sent_range"]),
        "packets_recv": random.randint(*scenario["packets_recv_range"]),
        "duration_ms": random.randint(*scenario["duration_ms_range"]),
        "flag_syn": scenario["flag_syn"],
        "flag_rst": scenario["flag_rst"],
        "scenario_name": scenario["name"],  # ground truth label for evaluation
    }


def generate_telemetry(
    n_benign: int = 30,
    n_attack: int = 20,
    seed: int = 42,
) -> list[dict]:
    """
    Generate a list of synthetic raw telemetry records.

    Args:
        n_benign: number of benign events to generate.
        n_attack: number of attack events to generate.
        seed: random seed for reproducibility.

    Returns:
        List of raw telemetry dicts, shuffled, each with a
        'is_attack' ground-truth label (for training/evaluation only).
    """
    rng = random.Random(seed)
    random.seed(seed)  # also seed module-level for _pick_from_scenario

    base_time = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)
    records = []

    # Generate benign events
    for i in range(n_benign):
        scenario = rng.choice(BENIGN_SCENARIOS)
        time_offset = timedelta(seconds=rng.randint(0, 3600))
        record = _pick_from_scenario(scenario, base_time + time_offset)
        record["is_attack"] = 0  # ground truth
        records.append(record)

    # Generate attack events — create clusters to test correlation
    # Port scan burst: same attacker, many events in a short window
    scan_ip = "10.0.0.150"
    scan_target = "192.168.1.20"
    scan_base_time = base_time + timedelta(minutes=15)
    n_scan = min(8, n_attack // 2)
    for i in range(n_scan):
        record = {
            "timestamp": (scan_base_time + timedelta(seconds=i * 2)).isoformat(),
            "src_ip": scan_ip,
            "dst_ip": scan_target,
            "src_port": rng.randint(49152, 65535),
            "dst_port": rng.randint(1, 1024),
            "protocol": 6,
            "bytes_sent": rng.randint(40, 60),
            "bytes_recv": rng.randint(0, 40),
            "packets_sent": rng.randint(1, 2),
            "packets_recv": rng.randint(0, 1),
            "duration_ms": rng.randint(1, 20),
            "flag_syn": 1,
            "flag_rst": 1,
            "scenario_name": "port_scan",
            "is_attack": 1,
        }
        records.append(record)

    # Remaining attacks from random attack scenarios
    remaining = n_attack - n_scan
    for i in range(remaining):
        scenario = rng.choice(ATTACK_SCENARIOS)
        time_offset = timedelta(seconds=rng.randint(0, 3600))
        record = _pick_from_scenario(scenario, base_time + time_offset)
        record["is_attack"] = 1
        records.append(record)

    # Shuffle to simulate arrival order
    rng.shuffle(records)
    return records

