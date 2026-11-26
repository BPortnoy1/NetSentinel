from collections import defaultdict, deque
from scapy.all import PcapReader, IP, TCP


def detect_port_scans(file_path, threshold=10, time_window=60):
    # Group SYN packets by source and destination
    connections = defaultdict(list)

    with PcapReader(file_path) as packets:
        for packet in packets:
            if IP in packet and TCP in packet:
                flags = int(packet[TCP].flags)

                # SYN packets without ACK
                if flags & 0x02 and not flags & 0x10:
                    source = packet[IP].src
                    destination = packet[IP].dst
                    port = int(packet[TCP].dport)
                    timestamp = float(packet.time)

                    connections[(source, destination)].append(
                        (timestamp, port)
                    )

    alerts = []

    for (source, destination), attempts in connections.items():
        # Sort packets by capture timestamp
        attempts.sort()

        window = deque()
        port_counts = defaultdict(int)

        for timestamp, port in attempts:
            window.append((timestamp, port))
            port_counts[port] += 1

            # Remove packets older than the time window
            while window and timestamp - window[0][0] > time_window:
                _, old_port = window.popleft()
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

            if len(port_counts) >= threshold:
                alerts.append({
                    "source": source,
                    "destination": destination,
                    "port_count": len(port_counts),
                    "time_window": time_window
                })

                # One alert per source/destination pair
                break

    return alerts