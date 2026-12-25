"""Offline PCAP threat detection."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

from scapy.all import IP, TCP, PcapReader


def _validate_window(threshold, time_window):

    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    if time_window <= 0:
        raise ValueError("Time window must be positive.")


def _format_timestamp(timestamp):

    return datetime.fromtimestamp(
        timestamp,
        tz=timezone.utc
    ).isoformat()


def _syn_attempts(file_path):

    groups = defaultdict(list)

    with PcapReader(file_path) as packets:

        for packet in packets:

            if IP not in packet or TCP not in packet:
                continue

            flags = int(packet[TCP].flags)

            if flags & 0x02 and not flags & 0x10:

                pair = (
                    packet[IP].src,
                    packet[IP].dst
                )

                groups[pair].append((
                    float(packet.time),
                    int(packet[TCP].dport)
                ))

    return groups


def _peak_window(
    events,
    time_window,
    unique_ports=False
):

    window = deque()
    counts = Counter()

    peak = 0
    first_seen = None
    last_seen = None

    for timestamp, value in sorted(events):

        window.append((timestamp, value))

        if unique_ports:
            counts[value] += 1

        while timestamp - window[0][0] > time_window:

            _, expired_value = window.popleft()

            if unique_ports:

                counts[expired_value] -= 1

                if counts[expired_value] == 0:
                    del counts[expired_value]

        current_count = (
            len(counts)
            if unique_ports
            else len(window)
        )

        if current_count > peak:

            peak = current_count
            first_seen = window[0][0]
            last_seen = timestamp

    return peak, first_seen, last_seen


# -------------------------
# Port scan detection
# -------------------------

def detect_port_scans(
    file_path,
    threshold=10,
    time_window=60
):

    _validate_window(threshold, time_window)

    alerts = []

    for (source, destination), attempts in (
        _syn_attempts(file_path).items()
    ):

        peak, first_seen, last_seen = _peak_window(
            attempts,
            time_window,
            unique_ports=True
        )

        if peak >= threshold:

            alerts.append({

                "type": "Port Scan",

                "source": source,

                "destination": destination,

                "port_count": peak,

                "time_window": time_window,

                "first_seen": _format_timestamp(first_seen),

                "last_seen": _format_timestamp(last_seen)

            })

    return alerts


# -------------------------
# SYN flood detection
# -------------------------

def detect_syn_floods(
    file_path,
    threshold=100,
    time_window=10
):

    _validate_window(threshold, time_window)

    alerts = []

    for (source, destination), attempts in (
        _syn_attempts(file_path).items()
    ):

        peak, first_seen, last_seen = _peak_window(
            attempts,
            time_window
        )

        if peak >= threshold:

            alerts.append({

                "type": "Potential SYN Flood",

                "source": source,

                "destination": destination,

                "syn_count": peak,

                "time_window": time_window,

                "first_seen": _format_timestamp(first_seen),

                "last_seen": _format_timestamp(last_seen)

            })

    return alerts


# -------------------------
# Traffic anomaly detection
# -------------------------

def detect_traffic_anomalies(
    file_path,
    threshold=100,
    time_window=10
):

    _validate_window(threshold, time_window)

    traffic = defaultdict(list)

    with PcapReader(file_path) as packets:

        for packet in packets:

            if IP in packet:

                traffic[packet[IP].src].append(
                    (float(packet.time), 0)
                )

    alerts = []

    for source, events in traffic.items():

        peak, first_seen, last_seen = _peak_window(
            events,
            time_window
        )

        if peak >= threshold:

            alerts.append({

                "type": "High Traffic Volume",

                "source": source,

                "packet_count": peak,

                "time_window": time_window,

                "first_seen": _format_timestamp(first_seen),

                "last_seen": _format_timestamp(last_seen)

            })

    return alerts
