import json
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from database import (
    initialize_database,
    get_alerts,
    capture_sha256,
    save_capture_alerts,
    get_saved_capture_alerts
)

from analytics import analyze_traffic
from alerts import classify_severity

from detection import (
    detect_port_scans,
    detect_syn_floods,
    detect_traffic_anomalies
)


# -------------------------
# Configuration
# -------------------------

st.set_page_config(
    page_title="NetSentinel",
    page_icon="🛡️",
    layout="wide"
)

SEVERITIES = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
]


# -------------------------
# Capture identification
# -------------------------

def get_capture_identity(pcap_path):

    path = Path(pcap_path).expanduser().resolve(strict=True)

    if not path.is_file():
        raise ValueError("The selected path is not a file.")

    metadata = path.stat()

    return (
        str(path),
        metadata.st_size,
        metadata.st_mtime_ns
    )


# -------------------------
# Threat detection
# -------------------------

def analyze_threats(pcap_path):

    detected_alerts = []

    detected_alerts.extend(
        detect_port_scans(pcap_path)
    )

    detected_alerts.extend(
        detect_syn_floods(pcap_path)
    )

    detected_alerts.extend(
        detect_traffic_anomalies(pcap_path)
    )

    records = []

    for alert_id, alert in enumerate(
        detected_alerts,
        start=1
    ):

        severity = classify_severity(alert).upper()

        count = next(
            (
                alert[key]
                for key in (
                    "port_count",
                    "syn_count",
                    "packet_count"
                )
                if key in alert
            ),
            None
        )

        records.append({

            "id": alert_id,

            "alert_type": alert["type"],

            "severity": severity,

            "source_ip": alert["source"],

            "destination_ip": alert.get("destination"),

            "count": count,

            "time_window": alert.get("time_window"),

            "first_seen": alert["first_seen"],

            "last_seen": alert["last_seen"],

            "details": json.dumps(alert, indent=4)

        })

    severity_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3
    }

    records.sort(
        key=lambda alert: severity_order.get(
            alert["severity"], 4
        )
    )

    return records


# -------------------------
# Traffic visualization
# -------------------------

def render_traffic_analysis(results):

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Packets",
        results["total_packets"]
    )

    col2.metric(
        "Unique Source IPs",
        results["unique_sources"]
    )

    col3.metric(
        "Unique Destination IPs",
        results["unique_destinations"]
    )

    st.divider()

    st.subheader("Network Traffic Over Time")

    if not results["timeline"].empty:

        st.line_chart(
            results["timeline"],
            x="time",
            y="packets"
        )

    else:
        st.info("No IP traffic found in this capture.")

    left, right = st.columns(2)

    with left:

        st.subheader("Protocol Distribution")

        if not results["protocols"].empty:

            st.bar_chart(
                results["protocols"],
                x="protocol",
                y="packets"
            )

        else:
            st.info("No protocol data available.")

    with right:

        st.subheader("Top 10 Source IPs")

        if not results["top_sources"].empty:

            st.bar_chart(
                results["top_sources"],
                x="source_ip",
                y="packets",
                horizontal=True
            )

        else:
            st.info("No source IP data available.")


# -------------------------
# Security visualization
# -------------------------

def render_security_alerts(alerts, section):

    st.subheader("Security Overview")

    if not alerts:

        st.metric("Total Alerts", 0)

        if section == "current":

            st.success(
                "No suspicious activity detected "
                "by the current detection rules."
            )

        else:

            st.info(
                "No historical security alerts found."
            )

        return

    df = pd.DataFrame(alerts)

    df["severity"] = (
        df["severity"]
        .astype(str)
        .str.upper()
    )

    total_alerts = len(df)

    critical_alerts = (
        df["severity"] == "CRITICAL"
    ).sum()

    high_alerts = (
        df["severity"] == "HIGH"
    ).sum()

    medium_alerts = (
        df["severity"] == "MEDIUM"
    ).sum()

    unique_sources = df["source_ip"].nunique()

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric(
        "Total Alerts",
        total_alerts
    )

    col2.metric(
        "Critical",
        int(critical_alerts)
    )

    col3.metric(
        "High",
        int(high_alerts)
    )

    col4.metric(
        "Medium",
        int(medium_alerts)
    )

    col5.metric(
        "Unique Source IPs",
        unique_sources
    )

    st.divider()

    # -------------------------
    # Alert charts
    # -------------------------

    left, right = st.columns(2)

    with left:

        st.subheader("Alerts by Severity")

        severity_counts = (
            df["severity"]
            .value_counts()
            .reindex(SEVERITIES, fill_value=0)
        )

        st.bar_chart(severity_counts)

    with right:

        st.subheader("Alerts by Threat Type")

        threat_counts = (
            df["alert_type"].value_counts()
        )

        st.bar_chart(threat_counts)

    st.divider()

    # -------------------------
    # Alert filtering
    # -------------------------

    st.subheader("Security Alert Log")

    filter_left, filter_right = st.columns(2)

    with filter_left:

        severity_filter = st.multiselect(

            "Filter by severity",

            options=SEVERITIES,

            default=SEVERITIES,

            key=f"{section}_severity_filter"

        )

    with filter_right:

        threat_types = sorted(
            df["alert_type"]
            .dropna()
            .unique()
            .tolist()
        )

        threat_filter = st.multiselect(

            "Filter by threat type",

            options=threat_types,

            default=threat_types,

            key=f"{section}_threat_filter"

        )

    source_filter = st.text_input(

        "Search by source IP",

        placeholder="Enter an IP address",

        key=f"{section}_source_filter"

    )

    filtered_df = df[

        df["severity"].isin(severity_filter)

        & df["alert_type"].isin(threat_filter)

    ].copy()

    if source_filter.strip():

        filtered_df = filtered_df[

            filtered_df["source_ip"]

            .fillna("")

            .astype(str)

            .str.contains(

                source_filter.strip(),

                regex=False,

                na=False

            )

        ]

    if section == "current":

        display_columns = [

            "id",

            "alert_type",

            "severity",

            "source_ip",

            "destination_ip",

            "count",

            "time_window",

            "first_seen",

            "last_seen"

        ]

    else:

        display_columns = [

            "id",

            "capture_name",

            "alert_type",

            "severity",

            "source_ip",

            "destination_ip",

            "count",

            "first_seen",

            "last_seen",

            "analyzed_at",

            "legacy_saved_at"

        ]

    display_columns = [

        column

        for column in display_columns

        if column in filtered_df.columns

    ]

    st.dataframe(

        filtered_df[display_columns],

        use_container_width=True,

        hide_index=True

    )

    st.caption(

        f"Showing {len(filtered_df)} "

        f"of {total_alerts} alerts."

    )

    # -------------------------
    # Detailed alert inspection
    # -------------------------

    st.divider()

    st.subheader("Alert Details")

    if not filtered_df.empty:

        selected_id = st.selectbox(

            "Select an alert",

            filtered_df["id"].tolist(),

            key=f"{section}_selected_alert"

        )

        selected_alert = filtered_df[

            filtered_df["id"] == selected_id

        ].iloc[0]

        severity = selected_alert["severity"]

        message = (

            f"{severity} — "

            f"{selected_alert['alert_type']}"

        )

        if severity == "CRITICAL":

            st.error(message)

        elif severity == "HIGH":

            st.warning(message)

        else:

            st.info(message)

        details = selected_alert["details"]

        try:

            if isinstance(details, str):

                details = json.loads(details)

            st.json(details)

        except (TypeError, ValueError):

            st.write(details)

    else:

        st.info(
            "No alerts match the selected filters."
        )

    # -------------------------
    # Security report exports
    # -------------------------

    st.divider()

    st.subheader("Export Security Reports")

    if not filtered_df.empty:

        csv_data = (

            filtered_df

            .to_csv(index=False)

            .encode("utf-8")

        )

        json_data = filtered_df.to_json(

            orient="records",

            indent=4,

            date_format="iso"

        )

        col1, col2 = st.columns(2)

        with col1:

            st.download_button(

                label="Download CSV Report",

                data=csv_data,

                file_name=f"netsentinel_{section}_alerts.csv",

                mime="text/csv",

                use_container_width=True,

                key=f"{section}_csv_download"

            )

        with col2:

            st.download_button(

                label="Download JSON Report",

                data=json_data,

                file_name=f"netsentinel_{section}_alerts.json",

                mime="application/json",

                use_container_width=True,

                key=f"{section}_json_download"

            )

        st.success(

            f"{len(filtered_df)} alerts ready for export."

        )

    else:

        st.info("No alerts available for export.")


# -------------------------
# Main dashboard
# -------------------------

st.title("🛡️ NetSentinel")

st.caption(
    "Network Security Monitoring & Threat Detection"
)

st.divider()

st.header("Network Traffic Analysis")

pcap_path = st.text_input(

    "PCAP file path",

    value="samples/test.pcap",

    help="Enter a local PCAP file path."

)


# -------------------------
# Execute complete analysis
# -------------------------

if st.button(

    "Analyze Network Traffic",

    type="primary"

):

    st.session_state.pop(
        "analysis_results",
        None
    )

    try:

        with st.spinner(

            "Analyzing network packets and detecting threats..."

        ):

            capture_identity = get_capture_identity(
                pcap_path
            )

            resolved_path = capture_identity[0]

            capture_id = capture_sha256(
                resolved_path
            )

            traffic_results = analyze_traffic(
                resolved_path
            )

            security_alerts = analyze_threats(
                resolved_path
            )

            if (

                get_capture_identity(resolved_path)

                != capture_identity

            ):

                raise RuntimeError(

                    "The capture changed during analysis."

                )

            analysis_time = datetime.now(

                timezone.utc

            ).isoformat()

            save_capture_alerts(

                capture_id=capture_id,

                capture_name=Path(resolved_path).name,

                alerts=security_alerts,

                analyzed_at=analysis_time

            )

            st.session_state["analysis_results"] = {

                "capture_identity": capture_identity,

                "capture_id": capture_id,

                "file_path": resolved_path,

                "traffic": traffic_results,

                "alerts": security_alerts,

                "analysis_time": analysis_time

            }

    except Exception as error:

        st.session_state.pop(

            "analysis_results",

            None

        )

        st.error(

            f"Unable to analyze PCAP: {error}"

        )


# -------------------------
# Validate current results
# -------------------------

analysis = st.session_state.get(
    "analysis_results"
)

current_analysis = None

if analysis is not None:

    try:

        selected_capture = get_capture_identity(

            pcap_path

        )

        if (

            selected_capture

            == analysis["capture_identity"]

        ):

            current_analysis = analysis

    except (OSError, ValueError):

        pass


# -------------------------
# Display traffic results
# -------------------------

if current_analysis is not None:

    st.success(

        f"Analysis complete: "

        f"{Path(current_analysis['file_path']).name}"

    )

    st.caption(

        f"Analyzed at: "

        f"{current_analysis['analysis_time']}"

    )

    render_traffic_analysis(

        current_analysis["traffic"]

    )

else:

    st.info(

        "Select a PCAP file and click "

        "Analyze Network Traffic."

    )


# -------------------------
# Security alert tabs
# -------------------------

st.divider()

st.header("Security Threat Detection")

current_tab, history_tab = st.tabs([

    "Current Capture",

    "Historical Alerts"

])


with current_tab:

    if current_analysis is not None:

        render_security_alerts(

            current_analysis["alerts"],

            section="current"

        )

    else:

        st.info(

            "Analyze the selected PCAP file "

            "to view its security alerts."

        )


with history_tab:

    try:

        initialize_database()

        historical_alerts = [

            dict(alert)

            for alert in get_alerts()

        ]

        for alert in historical_alerts:

            alert["id"] = f"legacy-{alert['id']}"

            alert["legacy_saved_at"] = alert.get(

                "timestamp"

            )

        saved_alerts = get_saved_capture_alerts()

        for alert in saved_alerts:

            alert["id"] = f"capture-{alert['id']}"

        all_alerts = saved_alerts + historical_alerts

        render_security_alerts(

            all_alerts,

            section="history"

        )

    except Exception as error:

        st.error(

            f"Unable to load historical alerts: {error}"

        )
