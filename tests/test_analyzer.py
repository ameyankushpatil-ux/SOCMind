
import unittest

from modules.mock_analyzer import analyze_alert


class TestAnalyzer(unittest.TestCase):

    def test_high_severity(self):
        alert = {
            "event_id": "TEST-001",
            "event_type": "failed_login",
            "username": "admin",
            "source_ip": "203.0.113.45",
            "failed_attempts": 25,
            "time_window_minutes": 2,
            "system": "linux-server"
        }

        result = analyze_alert(alert)

        self.assertEqual(result["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
