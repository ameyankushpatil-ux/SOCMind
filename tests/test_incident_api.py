
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import app
from modules import database


client = TestClient(app)


class TestIncidentAPI(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "api_test.db"

        self.patcher = patch.object(
            database, "DB_PATH", self.db_path
        )
        self.patcher.start()

        database.initialize_database()

        alert = {
            "event_id": "API-IM-001",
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

    def tearDown(self):
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_update_status(self):
        response = client.patch(
            "/api/v1/incidents/API-IM-001/status",
            json={
                "status": "INVESTIGATING",
                "actor": "test-analyst",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["incident"]["status"],
            "INVESTIGATING",
        )

    def test_add_note(self):
        response = client.post(
            "/api/v1/incidents/API-IM-001/notes",
            json={
                "note": "Reviewed authentication logs.",
                "actor": "test-analyst",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total_notes"], 1)

    def test_override_severity(self):
        response = client.patch(
            "/api/v1/incidents/API-IM-001/severity",
            json={
                "severity": "CRITICAL",
                "reason": "Additional evidence confirmed.",
                "actor": "test-analyst",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["incident"]["analyst_severity"],
            "CRITICAL",
        )

    def test_get_audit_history(self):
        client.patch(
            "/api/v1/incidents/API-IM-001/status",
            json={"status": "INVESTIGATING"},
        )

        response = client.get(
            "/api/v1/incidents/API-IM-001/audit"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["total_audit_entries"],
            1,
        )

    def test_unknown_incident_status(self):
        response = client.patch(
            "/api/v1/incidents/UNKNOWN/status",
            json={"status": "RESOLVED"},
        )

        self.assertEqual(response.status_code, 404)

    def test_invalid_status_rejected(self):
        response = client.patch(
            "/api/v1/incidents/API-IM-001/status",
            json={"status": "INVALID"},
        )

        self.assertEqual(response.status_code, 422)

    def test_severity_override_requires_reason(self):
        response = client.patch(
            "/api/v1/incidents/API-IM-001/severity",
            json={
                "severity": "CRITICAL",
                "reason": " "
            },
        )

        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
