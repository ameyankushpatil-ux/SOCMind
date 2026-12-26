
def analyze_alert(alert):
    """
    Simulate a SOC analyst's initial triage.
    This is rule-based logic, NOT a real Claude response.
    """

    event_type = alert.get("event_type")
    attempts = alert.get("failed_attempts", 0)
    time_window = alert.get("time_window_minutes", 0)

    if event_type == "failed_login" and attempts >= 20:
        severity = "HIGH"
        finding = "Possible brute-force login activity"
        recommendation = (
            "Review authentication logs, verify the source, "
            "and investigate whether any login succeeded."
        )

    elif event_type == "failed_login" and attempts >= 5:
        severity = "MEDIUM"
        finding = "Repeated failed login attempts"
        recommendation = (
            "Check whether the activity is expected and "
            "review related authentication events."
        )

    elif event_type == "successful_login":
        severity = "INFO"
        finding = "Successful login event"
        recommendation = (
            "Verify the login against the user's normal "
            "access pattern."
        )

    else:
        severity = "LOW"
        finding = "No matching detection rule"
        recommendation = "Review the event if additional context is available."

    return {
        "event_id": alert["event_id"],
        "severity": severity,
        "finding": finding,
        "evidence": {
            "username": alert["username"],
            "source_ip": alert["source_ip"],
            "failed_attempts": attempts,
            "time_window_minutes": time_window
        },
        "recommendation": recommendation,
        "analysis_engine": "Rule-based mock (not Claude)"
    }
