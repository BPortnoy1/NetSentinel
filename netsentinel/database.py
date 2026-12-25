# -------------------------
# Persistent capture storage
# -------------------------

import sqlite3
import hashlib

from pathlib import Path
from contextlib import closing
from uuid import uuid4


CAPTURE_DB_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "capture_alerts.sqlite3"
)


def capture_sha256(pcap_path):
    """Generate a unique content fingerprint for a PCAP."""

    sha256 = hashlib.sha256()

    with open(pcap_path, "rb") as capture:

        for chunk in iter(
            lambda: capture.read(1024 * 1024),
            b""
        ):

            sha256.update(chunk)

    return sha256.hexdigest()


def _open_capture_database():

    CAPTURE_DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        CAPTURE_DB_PATH,
        timeout=15
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")

    connection.executescript("""

        CREATE TABLE IF NOT EXISTS analyzed_captures (

            capture_id TEXT PRIMARY KEY,

            capture_name TEXT NOT NULL,

            first_analyzed_at TEXT NOT NULL,

            last_analyzed_at TEXT NOT NULL

        );

        CREATE TABLE IF NOT EXISTS capture_alerts (

            id INTEGER PRIMARY KEY,

            capture_id TEXT NOT NULL,

            alert_type TEXT NOT NULL,

            severity TEXT NOT NULL,

            source_ip TEXT NOT NULL,

            destination_ip TEXT NOT NULL DEFAULT '',

            event_count INTEGER,

            time_window REAL,

            first_seen TEXT NOT NULL,

            last_seen TEXT NOT NULL,

            analyzed_at TEXT NOT NULL,

            details TEXT NOT NULL,

            run_id TEXT NOT NULL,

            FOREIGN KEY (capture_id)
                REFERENCES analyzed_captures(capture_id),

            UNIQUE (
                capture_id,
                alert_type,
                source_ip,
                destination_ip
            )

        );

        CREATE INDEX IF NOT EXISTS idx_capture_severity
            ON capture_alerts(severity);

        CREATE INDEX IF NOT EXISTS idx_capture_source
            ON capture_alerts(source_ip);

    """)

    return connection


def save_capture_alerts(
    capture_id,
    capture_name,
    alerts,
    analyzed_at
):
    """Save the latest analysis without duplicating alerts."""

    run_id = uuid4().hex

    with closing(_open_capture_database()) as connection:

        with connection:

            connection.execute("""

                INSERT INTO analyzed_captures (

                    capture_id,
                    capture_name,
                    first_analyzed_at,
                    last_analyzed_at

                )

                VALUES (?, ?, ?, ?)

                ON CONFLICT(capture_id)
                DO UPDATE SET

                    capture_name = excluded.capture_name,

                    last_analyzed_at = excluded.last_analyzed_at

            """, (

                capture_id,

                capture_name,

                analyzed_at,

                analyzed_at

            ))

            for alert in alerts:

                connection.execute("""

                    INSERT INTO capture_alerts (

                        capture_id,
                        alert_type,
                        severity,
                        source_ip,
                        destination_ip,
                        event_count,
                        time_window,
                        first_seen,
                        last_seen,
                        analyzed_at,
                        details,
                        run_id

                    )

                    VALUES (
                        ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?
                    )

                    ON CONFLICT (

                        capture_id,
                        alert_type,
                        source_ip,
                        destination_ip

                    )

                    DO UPDATE SET

                        severity = excluded.severity,

                        event_count = excluded.event_count,

                        time_window = excluded.time_window,

                        first_seen = excluded.first_seen,

                        last_seen = excluded.last_seen,

                        analyzed_at = excluded.analyzed_at,

                        details = excluded.details,

                        run_id = excluded.run_id

                """, (

                    capture_id,

                    alert["alert_type"],

                    alert["severity"],

                    alert["source_ip"],

                    alert.get("destination_ip") or "",

                    alert.get("count"),

                    alert.get("time_window"),

                    alert["first_seen"],

                    alert["last_seen"],

                    analyzed_at,

                    alert["details"],

                    run_id

                ))

            # Remove outdated results from earlier analyses
            # of this same capture.

            connection.execute("""

                DELETE FROM capture_alerts

                WHERE capture_id = ?

                AND run_id <> ?

            """, (capture_id, run_id))


def get_saved_capture_alerts():

    with closing(_open_capture_database()) as connection:

        rows = connection.execute("""

            SELECT

                a.id,

                a.capture_id,

                c.capture_name,

                a.alert_type,

                a.severity,

                a.source_ip,

                NULLIF(a.destination_ip, '')
                    AS destination_ip,

                a.event_count AS count,

                a.time_window,

                a.first_seen,

                a.last_seen,

                a.analyzed_at,

                a.details

            FROM capture_alerts AS a

            JOIN analyzed_captures AS c

                ON c.capture_id = a.capture_id

            ORDER BY a.first_seen DESC

        """).fetchall()

    return [dict(row) for row in rows]