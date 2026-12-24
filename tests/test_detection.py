"""Regression tests using synthetic offline PCAP fixtures only."""

import sys
from pathlib import Path

import pytest
from scapy.all import IP, TCP, UDP, wrpcap

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "netsentinel")
)

from alerts import classify_severity
from detection import (
    detect_port_scans,
    detect_syn_floods,
    detect_traffic_anomalies
)


def capture(tmp_path, kind, events):
    packets = []

    for offset, port in events:
        transport = (
            UDP(dport=port)
            if kind == "udp"
            else TCP(
                dport=port,
                flags="A" if kind == "ack" else "S"
            )
        )

        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / transport
        )

        packet.time = 1000 + offset
        packets.append(packet)

    path = tmp_path / "synthetic.pcap"
    wrpcap(str(path), packets)

    return str(path)


@pytest.mark.parametrize(
    "detector,kind,key,count,severity",
    [
        (detect_port_scans, "syn", "port_count", 10, "MEDIUM"),
        (detect_port_scans, "syn", "port_count", 20, "MEDIUM"),
        (detect_port_scans, "syn", "port_count", 50, "HIGH"),
        (detect_port_scans, "syn", "port_count", 100, "CRITICAL"),

        (detect_syn_floods, "syn", "syn_count", 100, "MEDIUM"),
        (detect_syn_floods, "syn", "syn_count", 120, "MEDIUM"),
        (detect_syn_floods, "syn", "syn_count", 200, "HIGH"),
        (detect_syn_floods, "syn", "syn_count", 500, "CRITICAL"),

        (detect_traffic_anomalies, "udp", "packet_count", 100, "MEDIUM"),
        (detect_traffic_anomalies, "udp", "packet_count", 120, "MEDIUM"),
        (detect_traffic_anomalies, "udp", "packet_count", 500, "HIGH"),
        (detect_traffic_anomalies, "udp", "packet_count", 1000, "CRITICAL"),
    ]
)
def test_peak_count_and_severity(
    tmp_path, detector, kind, key, count, severity
):
    events = [
        (i / 1000, 10000 + i if key == "port_count" else 443)
        for i in range(count)
    ]

    alerts = detector(capture(tmp_path, kind, events))

    assert len(alerts) == 1
    assert alerts[0][key] == count
    assert classify_severity(alerts[0]) == severity


def test_normal_traffic_not_flagged(tmp_path):
    path = capture(
        tmp_path, "ack", [(i, 443) for i in range(5)]
    )

    for detector in (
        detect_port_scans,
        detect_syn_floods,
        detect_traffic_anomalies
    ):
        assert detector(path) == []


def test_slow_port_scan_not_flagged(tmp_path):
    path = capture(
        tmp_path,
        "syn",
        [(i * 70, 10000 + i) for i in range(20)]
    )

    assert detect_port_scans(path) == []


def test_repeated_port_is_not_a_port_scan(tmp_path):
    path = capture(
        tmp_path,
        "syn",
        [(i / 100, 443) for i in range(50)]
    )

    assert detect_port_scans(path) == []


def test_ack_packets_not_counted_as_syn(tmp_path):
    path = capture(
        tmp_path,
        "ack",
        [(i / 100, 10000 + i) for i in range(120)]
    )

    assert detect_port_scans(path) == []
    assert detect_syn_floods(path) == []


@pytest.mark.parametrize(
    "detector,kind,key",
    [
        (detect_traffic_anomalies, "udp", "packet_count"),
        (detect_syn_floods, "syn", "syn_count"),
        (detect_port_scans, "syn", "port_count"),
    ]
)
def test_separate_windows_not_combined(
    tmp_path, detector, kind, key
):
    events = [
        (i / 100, 10000 + i) for i in range(12)
    ]

    events += [
        (120 + i / 100, 20000 + i) for i in range(15)
    ]

    # Reverse the capture order to verify timestamp sorting.
    path = capture(tmp_path, kind, list(reversed(events)))

    alerts = detector(path, threshold=10)

    assert len(alerts) == 1
    assert alerts[0][key] == 15


def test_window_boundary_inclusive(tmp_path):
    path = capture(
        tmp_path,
        "udp",
        [(0, 53), (10, 53), (10.1, 53)]
    )

    alerts = detect_traffic_anomalies(
        path, threshold=2, time_window=10
    )

    assert alerts[0]["packet_count"] == 2