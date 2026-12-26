
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules import database


class TestIncidentManagement(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"

        self.patcher = patch.object(database, "DB_PATH", self.db_path)
        self.patcher.start()

        database.initialize_database()

        self.alert = {
            "event_id": "IM-001",
            "event_type": "failed_login",
            "username": "admin",
            "source_ip": "203.0.113.45",
            "system": "linux-server-01",
        }

        self.analysis = {
            "rule_based": {"severity": "HIGH"},
            "gemini": {"severity": "MEDIUM"},
            "comparison": {"severity_agreement": False},
        }

        database.save_incident(self.alert, self.analysis)

    def tearDown(self):
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_update_status(self):
        result = database.update_incident_status(
            "IM-001", "INVESTIGATING"
        )

        self.assertEqual(result["status"], "INVESTIGATING")

    def test_invalid_status(self):
        with self.assertRaises(ValueError):
            database.update_incident_status(
                "IM-001", "INVALID"
            )

    def test_add_note(self):
        notes = database.add_incident_note(
            "IM-001", "Reviewed authentication logs."
        )

        self.assertEqual(len(notes), 1)
        self.assertEqual(
            notes[0]["note"],
            "Reviewed authentication logs."
        )

    def test_empty_note_rejected(self):
        with self.assertRaises(ValueError):
            database.add_incident_note("IM-001", "   ")

    def test_severity_override(self):
        result = database.override_incident_severity(
            "IM-001",
            "CRITICAL",
            "Analyst confirmed additional evidence."
        )

        self.assertEqual(result["analyst_severity"], "CRITICAL")
        self.assertEqual(
            result["severity_override_reason"],
            "Analyst confirmed additional evidence."
        )

        # Original engine results must remain unchanged.
        self.assertEqual(
            result["rule_analysis_json"]["severity"],
            "HIGH"
        )

        self.assertEqual(
            result["gemini_analysis_json"]["severity"],
            "MEDIUM"
        )

    def test_severity_override_requires_reason(self):
        with self.assertRaises(ValueError):
            database.override_incident_severity(
                "IM-001", "HIGH", " "
            )

    def test_audit_history(self):
        database.update_incident_status(
            "IM-001", "INVESTIGATING"
        )

        database.add_incident_note(
            "IM-001", "Analyst reviewed event."
        )

        database.override_incident_severity(
            "IM-001",
            "CRITICAL",
            "Additional evidence confirmed."
        )

        audit = database.get_incident_audit("IM-001")

        self.assertEqual(len(audit), 3)

        actions = {item["action"] for item in audit}

        self.assertIn("STATUS_CHANGED", actions)
        self.assertIn("NOTE_ADDED", actions)
        self.assertIn("SEVERITY_OVERRIDDEN", actions)


if __name__ == "__main__":
    unittest.main()
