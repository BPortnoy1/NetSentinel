import json
import pandas as pd
import streamlit as st

from database import initialize_database, get_alerts


st.set_page_config(
    page_title="NetSentinel",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()

st.title("🛡️ NetSentinel")
st.caption("Network Security Monitoring & Threat Detection")

st.divider()

from analytics import analyze_traffic

st.header("Network Traffic Analysis")

pcap_path = st.text_input(
    "PCAP file path",
    value="samples/test.pcap",
    help="Enter a local PCAP file path."
)

if st.button("Analyze Network Traffic", type="primary"):
    try:
        with st.spinner("Analyzing network packets..."):
            st.session_state["traffic_results"] = (
                analyze_traffic(pcap_path)
            )
            st.session_state["analyzed_file"] = pcap_path

    except Exception as error:
        st.session_state.pop("traffic_results", None)
        st.error(f"Unable to analyze PCAP: {error}")

if "traffic_results" in st.session_state:
    results = st.session_state["traffic_results"]

    st.success(
        f"Analysis complete: "
        f"{st.session_state['analyzed_file']}"
    )

    # Network overview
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

    # Traffic timeline
    st.subheader("Network Traffic Over Time")

    if not results["timeline"].empty:
        st.line_chart(
            results["timeline"],
            x="time",
            y="packets"
        )
    else:
        st.info("No IP traffic found in this capture.")

    # Protocol and source visualizations
    left, right = st.columns(2)

    with left:
        st.subheader("Protocol Distribution")

        if not results["protocols"].empty:
            st.bar_chart(
                results["protocols"],
                x="protocol",
                y="packets"
            )

    with right:
        st.subheader("Top 10 Source IPs")

        if not results["top_sources"].empty:
            st.bar_chart(
                results["top_sources"],
                x="source_ip",
                y="packets",
                horizontal=True
            )

st.divider()

# Load saved security alerts
alerts = get_alerts()

if not alerts:
    st.info(
        "No security alerts found. "
        "Run NetSentinel on a PCAP file first."
    )
    st.stop()

df = pd.DataFrame(alerts)

# -------------------------
# Security overview
# -------------------------

st.subheader("Security Overview")

total_alerts = len(df)

critical_alerts = (
    df["severity"] == "CRITICAL"
).sum()

high_alerts = (
    df["severity"] == "HIGH"
).sum()

unique_sources = df["source_ip"].nunique()

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Alerts", total_alerts)
col2.metric("Critical Alerts", int(critical_alerts))
col3.metric("High Alerts", int(high_alerts))
col4.metric("Unique Source IPs", unique_sources)

st.divider()

# -------------------------
# Alert visualizations
# -------------------------

left, right = st.columns(2)

with left:
    st.subheader("Alerts by Severity")

    severity_counts = (
        df["severity"].value_counts()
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

severity_filter = st.multiselect(
    "Filter by severity",
    options=[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ],
    default=[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ]
)

filtered_df = df[
    df["severity"].isin(severity_filter)
]

display_columns = [
    "timestamp",
    "alert_type",
    "severity",
    "source_ip",
    "destination_ip"
]

st.dataframe(
    filtered_df[display_columns],
    use_container_width=True,
    hide_index=True
)

# -------------------------
# Detailed alert inspection
# -------------------------

st.divider()
st.subheader("Alert Details")

if not filtered_df.empty:
    selected_id = st.selectbox(
        "Select an alert",
        filtered_df["id"].tolist()
    )

    selected_alert = filtered_df[
        filtered_df["id"] == selected_id
    ].iloc[0]

    st.json(
        json.loads(selected_alert["details"])
    )
else:
    st.info("No alerts match the selected filters.")

# -------------------------
# Export Security Reports
# -------------------------

st.divider()
st.header("Export Security Reports")

st.write(
    "Download security alerts for further analysis "
    "or incident investigation."
)

# Use the currently filtered security alerts
export_df = filtered_df.copy()

if not export_df.empty:

    # Export as CSV
    csv_data = export_df.to_csv(index=False).encode("utf-8")

    # Export as JSON
    json_data = export_df.to_json(
        orient="records",
        indent=4,
        date_format="iso"
    )

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            label="Download CSV Report",
            data=csv_data,
            file_name="netsentinel_alerts.csv",
            mime="text/csv",
            use_container_width=True
        )

    with col2:
        st.download_button(
            label="Download JSON Report",
            data=json_data,
            file_name="netsentinel_alerts.json",
            mime="application/json",
            use_container_width=True
        )

    st.success(
        f"{len(export_df)} alerts ready for export."
    )

else:
    st.info(
        "No alerts available for export. "
        "Adjust the filters or analyze a PCAP file."
    )
