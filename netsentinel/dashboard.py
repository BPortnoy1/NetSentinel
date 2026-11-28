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