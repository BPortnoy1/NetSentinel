import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "netsentinel.db"


def initialize_database():
    """Create the security alerts table if it doesn't exist."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                details TEXT NOT NULL
            )
        """)


def save_alert(alert, severity):
    """Save a security alert to the SQLite database."""

    timestamp = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO alerts (
                timestamp,
                alert_type,
                severity,
                source_ip,
                destination_ip,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                alert.get("type", "Unknown"),
                severity,
                alert.get("source"),
                alert.get("destination"),
                json.dumps(alert),
            ),
        )


def get_alerts():
    """Retrieve all saved alerts, newest first."""

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            "SELECT * FROM alerts ORDER BY id DESC"
        ).fetchall()

    return [dict(row) for row in rows]