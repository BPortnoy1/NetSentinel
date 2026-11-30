from scapy.all import rdpcap, IP, TCP, UDP


def analyze_pcap(file_path):
    packets = rdpcap(file_path)

    print(f"\nTotal packets captured: {len(packets)}")

    for packet in packets:
        if IP in packet:
            source = packet[IP].src
            destination = packet[IP].dst

            if TCP in packet:
                protocol = "TCP"
            elif UDP in packet:
                protocol = "UDP"
            else:
                protocol = "Other"

            print(
                f"Source: {source} | "
                f"Destination: {destination} | "
                f"Protocol: {protocol}"
            )