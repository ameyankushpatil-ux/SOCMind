
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules import database


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"

        self.patcher = patch.object(database, "DB_PATH", self.db_path)
        self.patcher.start()

        database.initialize_database()

    def tearDown(self):
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_database_initialization(self):
        with database.get_connection() as connection:
            row = connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name='incidents'"
            ).fetchone()

        self.assertIsNotNone(row)

    def test_save_and_retrieve_incident(self):
        alert = {
            "event_id": "TEST-001",
            "event_type": "failed_login",
            "username": "admin",
            "source_ip": "203.0.113.45",
            "system": "linux-server-01",
        }

        analysis = {
            "rule_based": {"severity": "HIGH"},
            "gemini": {"severity": "MEDIUM"},
            "comparison": {"severity_agreement": False},
        }

        database.save_incident(alert, analysis)

        result = database.get_incident("TEST-001")

        self.assertIsNotNone(result)
        self.assertEqual(result["event_id"], "TEST-001")
        self.assertEqual(
            result["rule_analysis_json"]["severity"], "HIGH"
        )
        self.assertEqual(
            result["gemini_analysis_json"]["severity"], "MEDIUM"
        )

    def test_duplicate_event_id_does_not_create_duplicate(self):
        alert = {
            "event_id": "TEST-002",
            "event_type": "failed_login",
            "username": "admin",
            "source_ip": "203.0.113.45",
            "system": "linux-server-01",
        }

        analysis = {
            "rule_based": {"severity": "HIGH"},
            "gemini": None,
            "comparison": None,
        }

        database.save_incident(alert, analysis)
        database.save_incident(alert, analysis)

        results = database.list_incidents()

        self.assertEqual(len(results), 1)


if __name__ == "__main__":
    unittest.main()
