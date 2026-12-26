import json
from modules.gemini_analyzer import analyze_alert_with_gemini

alert = {
    "event_id": "SOC-001",
    "event_type": "failed_login",
    "username": "admin",
    "source_ip": "203.0.113.45",
    "failed_attempts": 25,
    "time_window_minutes": 2,
    "system": "linux-server-01"
}

print("Starting Gemini SOC investigation...")

try:
    report = analyze_alert_with_gemini(alert)

    print("\n===== SOCMIND INVESTIGATION REPORT =====")
    print(json.dumps(report, indent=4))

    with open("data/SOC-001_gemini_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("\nReport saved successfully.")

except Exception as error:
    print("\nInvestigation failed.")
    print("Error type:", type(error).__name__)
    print("Error:", str(error))
