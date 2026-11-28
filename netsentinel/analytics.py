from collections import Counter
from datetime import datetime, timezone

import pandas as pd
from scapy.all import PcapReader, IP, IPv6, TCP, UDP


def analyze_traffic(file_path):
    """Summarize IP traffic from a PCAP file."""

    protocols = Counter()
    sources = Counter()
    destinations = set()
    traffic_by_second = Counter()
    total_packets = 0
    ip_packets = 0

    with PcapReader(file_path) as packets:
        for packet in packets:
            total_packets += 1

            if IP not in packet and IPv6 not in packet:
                continue

            ip_packets += 1

            if IP in packet:
                source = packet[IP].src
                destination = packet[IP].dst
            else:
                source = packet[IPv6].src
                destination = packet[IPv6].dst

            sources[source] += 1
            destinations.add(destination)

            if TCP in packet:
                protocols["TCP"] += 1
            elif UDP in packet:
                protocols["UDP"] += 1
            else:
                protocols["Other"] += 1

            second = int(float(packet.time))
            traffic_by_second[second] += 1

    timeline = pd.DataFrame(
        [
            {
                "time": datetime.fromtimestamp(
                    second, tz=timezone.utc
                ),
                "packets": count,
            }
            for second, count in sorted(
                traffic_by_second.items()
            )
        ],
        columns=["time", "packets"],
    )

    protocol_data = pd.DataFrame(
        [
            {"protocol": name, "packets": count}
            for name, count in protocols.items()
        ],
        columns=["protocol", "packets"],
    )

    source_data = pd.DataFrame(
        [
            {"source_ip": ip, "packets": count}
            for ip, count in sources.most_common(10)
        ],
        columns=["source_ip", "packets"],
    )

    return {
        "total_packets": total_packets,
        "ip_packets": ip_packets,
        "unique_sources": len(sources),
        "unique_destinations": len(destinations),
        "timeline": timeline,
        "protocols": protocol_data,
        "top_sources": source_data,
    }
