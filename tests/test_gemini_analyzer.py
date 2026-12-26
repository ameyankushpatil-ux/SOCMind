import unittest
from unittest.mock import patch

from modules.gemini_analyzer import (
    analyze_alert_with_gemini,
    validate_ai_report,
)


class TestGeminiAnalyzer(unittest.TestCase):

    def setUp(self):
        self.valid_report = {
            "severity": "HIGH",
            "summary": "Repeated failed login attempts",
            "findings": ["25 failed login attempts were observed"],
            "mitre_attack": [
                {
                    "technique_id": "T1110",
                    "technique_name": "Brute Force",
                    "reason": "Repeated authentication failures",
                }
            ],
            "recommended_actions": [
                "Review authentication logs"
            ],
            "confidence": 0.90,
            "evidence": [
                "failed_attempts=25",
                "time_window_minutes=2",
            ],
        }

    def test_valid_report(self):
        result = validate_ai_report(
            self.valid_report,
            "SOC-001",
        )

        self.assertEqual(result["event_id"], "SOC-001")
        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual(result["confidence"], 0.90)

    def test_invalid_severity(self):
        report = self.valid_report.copy()
        report["severity"] = "EXTREME"

        with self.assertRaises(ValueError):
            validate_ai_report(report, "SOC-001")

    def test_invalid_confidence(self):
        report = self.valid_report.copy()
        report["confidence"] = 1.5

        with self.assertRaises(ValueError):
            validate_ai_report(report, "SOC-001")

    def test_missing_field(self):
        report = self.valid_report.copy()
        del report["evidence"]

        with self.assertRaises(ValueError):
            validate_ai_report(report, "SOC-001")

    def test_missing_api_key(self):
        alert = {
            "event_id": "SOC-TEST",
            "event_type": "failed_login",
        }

        with patch.dict(
            "os.environ",
            {"GEMINI_API_KEY": ""},
        ):
            with self.assertRaises(RuntimeError):
                analyze_alert_with_gemini(alert)


if __name__ == "__main__":
    unittest.main()
