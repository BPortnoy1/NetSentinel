from pathlib import Path
from scapy.all import IP, TCP, wrpcap


def generate_syn_test():
    packets = []

    for i in range(120):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(
                sport=40000 + i,
                dport=80,
                flags="S"
            )
        )

        packet.time = 1000 + (i * 0.05)
        packets.append(packet)

    output = Path("samples/syn_flood_test.pcap")
    output.parent.mkdir(parents=True, exist_ok=True)

    wrpcap(str(output), packets)

    print(f"Created {output} with {len(packets)} SYN packets.")


if __name__ == "__main__":
    generate_syn_test()