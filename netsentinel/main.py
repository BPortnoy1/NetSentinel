from parser import analyze_pcap
from detection import (
    detect_port_scans,
    detect_traffic_anomalies,
    detect_syn_floods
)


def main():
    print("================================")
    print("       NetSentinel v0.3")
    print("  Network Security Analyzer")
    print("================================")

    file_path = input("Enter PCAP file path: ").strip().strip('"')

    try:
        analyze_pcap(file_path)

        print("\n--- Security Scan Results ---")

        alerts = detect_port_scans(file_path)

        if alerts:
            for alert in alerts:
                print(
                    f"[ALERT] Possible port scan detected!\n"
                    f"  Source: {alert['source']}\n"
                    f"  Destination: {alert['destination']}\n"
                    f"  Unique ports: {alert['port_count']}\n"
                    f"  Time window: {alert['time_window']} seconds"
                )
        else:
                print("No suspicious port scanning detected.")
        print("\n--- Traffic Anomaly Detection ---")

        anomalies = detect_traffic_anomalies(file_path)

        if anomalies:
            for anomaly in anomalies:
                print(
                    f"[WARNING] High traffic volume detected!\n"
                    f"  Source: {anomaly['source']}\n"
                    f"  Packets: {anomaly['packet_count']}\n"
                    f"  Window: {anomaly['time_window']} seconds"
                )
        else:
            print("No traffic anomalies detected.")
            print("\n--- SYN Flood Detection ---")

        syn_alerts = detect_syn_floods(file_path)

        if syn_alerts:
            for alert in syn_alerts:
                print(
                    f"[ALERT] Potential SYN flood detected!\n"
                    f"  Source: {alert['source']}\n"
                    f"  Destination: {alert['destination']}\n"
                    f"  SYN packets: {alert['syn_count']}\n"
                    f"  Time window: {alert['time_window']} seconds"
                )
        else:
            print("No SYN flood activity detected.")

    except FileNotFoundError:
        print("Error: PCAP file not found.")
    except Exception as error:
        print(f"Error analyzing PCAP: {error}")


if __name__ == "__main__":
    main()
