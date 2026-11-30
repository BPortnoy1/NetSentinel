import sys
from pathlib import Path

import pytest
from scapy.all import IP, TCP, UDP, wrpcap

# Import detection.py from the netsentinel folder
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "netsentinel"))

from detection import (
    detect_port_scans,
    detect_traffic_anomalies,
    detect_syn_floods,
)


def save_capture(tmp_path, packets):
    """Write test packets into a temporary PCAP."""
    file_path = tmp_path / "test.pcap"
    wrpcap(str(file_path), packets)
    return str(file_path)


def test_port_scan_detected(tmp_path):
    """20 distinct TCP ports should trigger detection."""
    packets = []

    for i, port in enumerate(range(20, 40)):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(dport=port, flags="S")
        )
        packet.time = 1000 + i * 0.1
        packets.append(packet)

    file_path = save_capture(tmp_path, packets)

    alerts = detect_port_scans(file_path)

    assert len(alerts) == 1
    assert alerts[0]["port_count"] == 10


def test_normal_traffic_not_flagged(tmp_path):
    """A few packets should not trigger any detector."""
    packets = []

    for i in range(5):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(dport=443, flags="A")
        )
        packet.time = 1000 + i
        packets.append(packet)

    file_path = save_capture(tmp_path, packets)

    assert detect_port_scans(file_path) == []
    assert detect_traffic_anomalies(file_path) == []
    assert detect_syn_floods(file_path) == []


def test_syn_flood_detected(tmp_path):
    """120 SYN packets within 10 seconds should be detected."""
    packets = []

    for i in range(120):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(sport=40000 + i, dport=80, flags="S")
        )
        packet.time = 1000 + i * 0.05
        packets.append(packet)

    file_path = save_capture(tmp_path, packets)

    alerts = detect_syn_floods(file_path)

    assert len(alerts) == 1
    assert alerts[0]["syn_count"] == 100


def test_high_traffic_detected(tmp_path):
    """120 UDP packets within 10 seconds should be detected."""
    packets = []

    for i in range(120):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / UDP(sport=50000, dport=53)
        )
        packet.time = 1000 + i * 0.05
        packets.append(packet)

    file_path = save_capture(tmp_path, packets)

    alerts = detect_traffic_anomalies(file_path)

    assert len(alerts) == 1
    assert alerts[0]["packet_count"] == 100


def test_slow_port_scan_not_flagged(tmp_path):
    """20 ports spread over several minutes should not trigger."""
    packets = []

    for i, port in enumerate(range(20, 40)):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(dport=port, flags="S")
        )
        packet.time = 1000 + i * 70
        packets.append(packet)

    file_path = save_capture(tmp_path, packets)

    assert detect_port_scans(file_path) == []