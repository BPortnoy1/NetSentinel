from collections import defaultdict
from scapy.all import PcapReader, IP, TCP


def detect_port_scans(file_path, threshold=10):
    # Track destination ports contacted by each source IP
    connections = defaultdict(set)

    with PcapReader(file_path) as packets:
        for packet in packets:
            if IP in packet and TCP in packet:
                # Only count initial connection attempts (SYN)
                flags = int(packet[TCP].flags)

                if flags & 0x02 and not flags & 0x10:
                    source = packet[IP].src
                    destination = packet[IP].dst
                    port = packet[TCP].dport

                    connections[(source, destination)].add(port)

    alerts = []

    for (source, destination), ports in connections.items():
        if len(ports) >= threshold:
            alerts.append({
                "source": source,
                "destination": destination,
                "port_count": len(ports)
            })

    return alerts
