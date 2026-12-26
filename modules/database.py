
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "socmind.db"

VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                hostname TEXT,
                alert_json TEXT NOT NULL,
                rule_analysis_json TEXT,
                gemini_analysis_json TEXT,
                comparison_json TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN',
                analyst_notes TEXT,
                analyst_severity TEXT,
                severity_override_reason TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        # Safe migration for databases created by earlier versions.
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        if "analyst_severity" not in columns:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN analyst_severity TEXT"
            )

        if "severity_override_reason" not in columns:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN severity_override_reason TEXT"
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_updates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                note TEXT NOT NULL,
                actor TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(event_id) REFERENCES incidents(event_id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                action TEXT NOT NULL,
                old_value TEXT,
                new_value TEXT,
                reason TEXT,
                actor TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(event_id) REFERENCES incidents(event_id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_status
            ON incidents(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_source_ip
            ON incidents(source_ip)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_audit_event
            ON incident_audit(event_id)
        """)


def save_incident(alert, analysis):
    now = utc_now()

    rule_analysis = analysis.get("rule_based")
    gemini_analysis = analysis.get("gemini")
    comparison = analysis.get("comparison")

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO incidents (
                event_id,
                event_type,
                username,
                source_ip,
                hostname,
                alert_json,
                rule_analysis_json,
                gemini_analysis_json,
                comparison_json,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(event_id) DO UPDATE SET
                alert_json = excluded.alert_json,
                rule_analysis_json = excluded.rule_analysis_json,
                gemini_analysis_json = excluded.gemini_analysis_json,
                comparison_json = excluded.comparison_json,
                updated_at = excluded.updated_at
        """, (
            alert["event_id"],
            alert["event_type"],
            alert.get("username"),
            alert.get("source_ip"),
            alert.get("system"),
            json.dumps(alert),
            json.dumps(rule_analysis) if rule_analysis else None,
            json.dumps(gemini_analysis) if gemini_analysis else None,
            json.dumps(comparison) if comparison else None,
            now,
            now,
        ))

    return get_incident(alert["event_id"])


def get_incident(event_id):
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM incidents WHERE event_id = ?",
            (event_id,),
        ).fetchone()

    if row is None:
        return None

    result = dict(row)

    for field in (
        "alert_json",
        "rule_analysis_json",
        "gemini_analysis_json",
        "comparison_json",
    ):
        result[field] = (
            json.loads(result[field])
            if result[field] is not None
            else None
        )

    return result


def list_incidents(limit=50):
    limit = max(1, min(int(limit), 100))

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT event_id, event_type, username, source_ip,
                   hostname, status, analyst_severity,
                   created_at, updated_at
            FROM incidents
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def update_incident_status(event_id, new_status, actor="analyst"):
    new_status = new_status.upper()

    if new_status not in VALID_STATUSES:
        raise ValueError("Invalid incident status")

    now = utc_now()

    with get_connection() as connection:
        row = connection.execute(
            "SELECT status FROM incidents WHERE event_id = ?",
            (event_id,),
        ).fetchone()

        if row is None:
            return None

        old_status = row["status"]

        if old_status != new_status:
            connection.execute(
                """
                UPDATE incidents
                SET status = ?, updated_at = ?
                WHERE event_id = ?
                """,
                (new_status, now, event_id),
            )

            connection.execute("""
                INSERT INTO incident_audit (
                    event_id, action, old_value,
                    new_value, reason, actor, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                event_id,
                "STATUS_CHANGED",
                old_status,
                new_status,
                None,
                actor,
                now,
            ))

    return get_incident(event_id)


def add_incident_note(event_id, note, actor="analyst"):
    note = note.strip()

    if not note:
        raise ValueError("Note cannot be empty")

    now = utc_now()

    with get_connection() as connection:
        exists = connection.execute(
            "SELECT event_id FROM incidents WHERE event_id = ?",
            (event_id,),
        ).fetchone()

        if exists is None:
            return None

        connection.execute("""
            INSERT INTO incident_updates (
                event_id, note, actor, created_at
            )
            VALUES (?, ?, ?, ?)
        """, (event_id, note, actor, now))

        connection.execute("""
            UPDATE incidents
            SET analyst_notes = CASE
                WHEN analyst_notes IS NULL OR analyst_notes = ''
                THEN ?
                ELSE analyst_notes || char(10) || ?
            END,
            updated_at = ?
            WHERE event_id = ?
        """, (note, note, now, event_id))

        connection.execute("""
            INSERT INTO incident_audit (
                event_id, action, old_value,
                new_value, reason, actor, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            "NOTE_ADDED",
            None,
            note,
            None,
            actor,
            now,
        ))

    return get_incident_notes(event_id)


def get_incident_notes(event_id):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, event_id, note, actor, created_at
            FROM incident_updates
            WHERE event_id = ?
            ORDER BY id ASC
        """, (event_id,)).fetchall()

    return [dict(row) for row in rows]


def override_incident_severity(
    event_id,
    severity,
    reason,
    actor="analyst",
):
    severity = severity.upper()
    reason = reason.strip()

    if severity not in VALID_SEVERITIES:
        raise ValueError("Invalid severity")

    if not reason:
        raise ValueError("A reason is required for severity override")

    now = utc_now()

    with get_connection() as connection:
        row = connection.execute(
            "SELECT analyst_severity FROM incidents WHERE event_id = ?",
            (event_id,),
        ).fetchone()

        if row is None:
            return None

        old_severity = row["analyst_severity"]

        connection.execute("""
            UPDATE incidents
            SET analyst_severity = ?,
                severity_override_reason = ?,
                updated_at = ?
            WHERE event_id = ?
        """, (severity, reason, now, event_id))

        connection.execute("""
            INSERT INTO incident_audit (
                event_id, action, old_value,
                new_value, reason, actor, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            "SEVERITY_OVERRIDDEN",
            old_severity,
            severity,
            reason,
            actor,
            now,
        ))

    return get_incident(event_id)


def get_incident_audit(event_id):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, event_id, action, old_value,
                   new_value, reason, actor, created_at
            FROM incident_audit
            WHERE event_id = ?
            ORDER BY id DESC
        """, (event_id,)).fetchall()

    return [dict(row) for row in rows]
