from pathlib import Path
from scapy.all import IP, TCP, wrpcap


def generate_test_pcap():
    packets = []

    # Simulate 20 TCP SYN connection attempts to different ports
    for port in range(20, 40):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(sport=50000, dport=port, flags="S")
        )
        packets.append(packet)

    # Save packets without sending them over the network
    output = Path("samples") / "port_scan_test.pcap"
    output.parent.mkdir(parents=True, exist_ok=True)

    wrpcap(str(output), packets)

    print(f"Created {output} with {len(packets)} packets.")


if __name__ == "__main__":
    generate_test_pcap()