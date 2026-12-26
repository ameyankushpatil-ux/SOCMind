import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import app
from modules import database


client = TestClient(app)


class TestSOCMindAPI(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "api_test.db"

        self.patcher = patch.object(
            database,
            "DB_PATH",
            self.db_path,
        )
        self.patcher.start()

        database.initialize_database()

    def tearDown(self):
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_health(self):
        response = client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "healthy")

    def test_rule_based_analysis(self):
        payload = {
            "alerts": [
                {
                    "event_id": "API-001",
                    "event_type": "failed_login",
                    "username": "admin",
                    "source_ip": "203.0.113.45",
                    "failed_attempts": 25,
                    "time_window_minutes": 2,
                    "system": "linux-server-01",
                }
            ]
        }

        response = client.post(
            "/api/v1/analyze?engine=rules",
            json=payload,
        )

        self.assertEqual(response.status_code, 200)

        result = response.json()

        self.assertEqual(result["total_alerts"], 1)
        self.assertEqual(
            result["results"][0]["rule_based"]["severity"],
            "HIGH",
        )

        stored = database.get_incident("API-001")
        self.assertIsNotNone(stored)
        self.assertEqual(stored["status"], "OPEN")

    def test_missing_required_field(self):
        payload = {
            "alerts": [
                {
                    "event_id": "API-002",
                    "event_type": "failed_login",
                    "username": "admin",
                    "source_ip": "203.0.113.45",
                }
            ]
        }

        response = client.post(
            "/api/v1/analyze?engine=rules",
            json=payload,
        )

        self.assertEqual(response.status_code, 422)

    def test_empty_alert_batch(self):
        response = client.post(
            "/api/v1/analyze",
            json={"alerts": []},
        )

        self.assertEqual(response.status_code, 422)

    def test_list_incidents(self):
        alert = {
            "event_id": "API-003",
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

        response = client.get("/api/v1/incidents")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total_incidents"], 1)

    def test_get_incident_details(self):
        alert = {
            "event_id": "API-004",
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

        response = client.get("/api/v1/incidents/API-004")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["event_id"], "API-004")

    def test_unknown_incident(self):
        response = client.get("/api/v1/incidents/UNKNOWN-999")

        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
