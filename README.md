# 🛡️ NetSentinel

### Python Network Traffic Analyzer & Threat Detection System

NetSentinel is a Python-based cybersecurity project
that analyzes PCAP network captures, identifies
potentially suspicious traffic, and visualizes
security findings through a Streamlit dashboard.

## Dashboard Preview

![NetSentinel Dashboard](screenshots/dashboard.png)

![NetSentinel Security](screenshots/security.png)

## Features

- PCAP traffic analysis using Scapy
- TCP port-scan detection
- Time-based sliding-window analysis
- High traffic-volume detection
- Potential SYN-flood detection
- Alert severity classification
- SQLite security alert storage
- Interactive Streamlit dashboard
- Network traffic visualization
- CSV and JSON report exports
- Automated testing with pytest

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| Scapy | Network packet analysis |
| Streamlit | Interactive dashboard |
| Pandas | Data processing |
| SQLite | Alert database |
| pytest | Automated tests |
| Git/GitHub | Version control |

## Installation

Clone the repository:

```bash
git clone https://github.com/BPortnoy1/NetSentinel.git
cd NetSentinel
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

### Analyze a PCAP File

```bash
python netsentinel/main.py
```

Enter the path to a PCAP file when prompted.

### Launch the Dashboard

```bash
python -m streamlit run netsentinel/dashboard.py
```

Open http://localhost:8501 in your browser.

### Run Automated Tests

```bash
python -m pytest tests/ -v
```

## Detection Methods

### TCP Port Scanning

Identifies sources attempting connections to
multiple destination ports within a configurable
time window.

### Traffic Volume Anomalies

Flags unusually high packet counts from a
single source IP within a short time window.

### Potential SYN Floods

Detects bursts of TCP SYN packets directed
toward a destination IP address.

These detection methods are heuristic and
may produce false positives.

## Security and Privacy

NetSentinel analyzes locally supplied packet
captures. It does not perform active network
scanning or send attack traffic.

Packet captures and local SQLite databases
should not be committed to public repositories
because they may contain sensitive information.

## Project Status

Version 1.0 — Portfolio release candidate.

## Disclaimer

NetSentinel is an educational network security
analysis tool. Its alerts are indicators for
investigation, not definitive proof of malicious
activity.