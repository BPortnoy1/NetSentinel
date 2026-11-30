from parser import analyze_pcap
from detection import (
    detect_port_scans,
    detect_traffic_anomalies,
    detect_syn_floods,
)
from alerts import format_alert
from alerts import classify_severity
from database import initialize_database, save_alert

def main():
    print("================================")
    print("       NetSentinel v0.5")
    print("  Network Security Analyzer")
    print("================================")

    file_path = input(
        "Enter PCAP file path: "
    ).strip().strip('"')

    initialize_database()
    try:
        analyze_pcap(file_path)

        print("\n--- Running Security Detection ---")

        port_scans = detect_port_scans(file_path)

        for alert in port_scans:
            alert["type"] = "Port Scan"

        traffic_alerts = detect_traffic_anomalies(file_path)
        syn_alerts = detect_syn_floods(file_path)

        all_alerts = (
            port_scans
            + traffic_alerts
            + syn_alerts
        )

        print("\n--- Security Alerts ---")

        if all_alerts:
            for alert in all_alerts:
                severity = classify_severity(alert)

                # Display the alert
                print(format_alert(alert))
                print("-" * 40)

                # Save the alert to SQLite
                save_alert(alert, severity)

            print(
                f"\nSaved {len(all_alerts)} alerts to database."
            )
        else:
            print("No suspicious activity detected.")

        print(
            f"\nAnalysis complete. "
            f"Total alerts: {len(all_alerts)}"
        )

    except FileNotFoundError:
        print("Error: PCAP file not found.")
    except Exception as error:
        print(f"Error analyzing PCAP: {error}")


if __name__ == "__main__":
    main()