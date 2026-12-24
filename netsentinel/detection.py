"""Offline PCAP threat detection using peak sliding-window counts."""

from collections import Counter, defaultdict, deque
from scapy.all import IP, TCP, PcapReader


def _validate_window(threshold, time_window):
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if time_window <= 0:
        raise ValueError("time_window must be positive")


def _syn_attempts(file_path):
    """Group initial IPv4 TCP SYN attempts by source/destination."""
    groups = defaultdict(list)

    with PcapReader(file_path) as packets:
        for packet in packets:
            if IP not in packet or TCP not in packet:
                continue

            flags = int(packet[TCP].flags)

            if flags & 0x02 and not flags & 0x10:
                pair = (packet[IP].src, packet[IP].dst)

                groups[pair].append(
                    (float(packet.time), int(packet[TCP].dport))
                )

    return groups


def _peak_packet_count(timestamps, time_window):
    """Find the largest count in any inclusive time window."""
    window = deque()
    peak = 0

    for timestamp in sorted(timestamps):
        window.append(timestamp)

        while timestamp - window[0] > time_window:
            window.popleft()

        peak = max(peak, len(window))

    return peak


def _peak_unique_ports(attempts, time_window):
    """Find the largest number of distinct ports in any time window."""
    window = deque()
    counts = Counter()
    peak = 0

    for timestamp, port in sorted(attempts):
        window.append((timestamp, port))
        counts[port] += 1

        while timestamp - window[0][0] > time_window:
            _, expired_port = window.popleft()
            counts[expired_port] -= 1

            if counts[expired_port] == 0:
                del counts[expired_port]

        peak = max(peak, len(counts))

    return peak


def detect_port_scans(file_path, threshold=10, time_window=60):
    _validate_window(threshold, time_window)
    alerts = []

    for (source, destination), attempts in _syn_attempts(file_path).items():
        peak = _peak_unique_ports(attempts, time_window)

        if peak >= threshold:
            alerts.append({
                "type": "Port Scan",
                "source": source,
                "destination": destination,
                "port_count": peak,
                "time_window": time_window
            })

    return alerts


def detect_traffic_anomalies(file_path, threshold=100, time_window=10):
    _validate_window(threshold, time_window)
    traffic = defaultdict(list)

    with PcapReader(file_path) as packets:
        for packet in packets:
            if IP in packet:
                traffic[packet[IP].src].append(float(packet.time))

    alerts = []

    for source, timestamps in traffic.items():
        peak = _peak_packet_count(timestamps, time_window)

        if peak >= threshold:
            alerts.append({
                "type": "High Traffic Volume",
                "source": source,
                "packet_count": peak,
                "time_window": time_window
            })

    return alerts


def detect_syn_floods(file_path, threshold=100, time_window=10):
    _validate_window(threshold, time_window)
    alerts = []

    for (source, destination), attempts in _syn_attempts(file_path).items():
        peak = _peak_packet_count(
            (timestamp for timestamp, _ in attempts),
            time_window
        )

        if peak >= threshold:
            alerts.append({
                "type": "Potential SYN Flood",
                "source": source,
                "destination": destination,
                "syn_count": peak,
                "time_window": time_window
            })

    return alerts