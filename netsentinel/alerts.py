def classify_severity(alert):
    """
    Assign a severity level based on detection type
    and the observed activity volume.

    These are initial heuristic thresholds.
    """

    alert_type = alert.get("type", "")

    if alert_type == "Potential SYN Flood":
        count = alert.get("syn_count", 0)

        if count >= 500:
            return "CRITICAL"
        elif count >= 200:
            return "HIGH"
        elif count >= 100:
            return "MEDIUM"

        return "LOW"

    if alert_type == "High Traffic Volume":
        count = alert.get("packet_count", 0)

        if count >= 1000:
            return "CRITICAL"
        elif count >= 500:
            return "HIGH"
        elif count >= 100:
            return "MEDIUM"

        return "LOW"

    if alert_type == "Port Scan":
        count = alert.get("port_count", 0)

        if count >= 100:
            return "CRITICAL"
        elif count >= 50:
            return "HIGH"
        elif count >= 10:
            return "MEDIUM"

        return "LOW"

    return "LOW"


def format_alert(alert):
    """Convert a detection result into a readable alert."""

    severity = classify_severity(alert)
    alert_type = alert.get("type", "Unknown Activity")

    lines = [
        f"[{severity}] {alert_type}",
        f"  Source: {alert.get('source', 'Unknown')}"
    ]

    if alert.get("destination"):
        lines.append(
            f"  Destination: {alert['destination']}"
        )

    if "port_count" in alert:
        lines.append(
            f"  Unique ports: {alert['port_count']}"
        )

    if "packet_count" in alert:
        lines.append(
            f"  Packet count: {alert['packet_count']}"
        )

    if "syn_count" in alert:
        lines.append(
            f"  SYN packets: {alert['syn_count']}"
        )

    if "time_window" in alert:
        lines.append(
            f"  Window: {alert['time_window']} seconds"
        )

    return "\n".join(lines)