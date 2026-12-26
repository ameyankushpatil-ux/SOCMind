
import json
from pathlib import Path


def load_alerts(file_path):
    """Load and validate security alerts from a JSON file."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Alert file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        alerts = json.load(file)

    if not isinstance(alerts, list):
        raise ValueError("Expected a JSON list of alerts")

    required_fields = [
        "event_id",
        "event_type",
        "username",
        "source_ip",
        "system"
    ]

    for index, alert in enumerate(alerts):
        if not isinstance(alert, dict):
            raise ValueError(f"Alert {index} must be an object")

        for field in required_fields:
            if field not in alert:
                raise ValueError(
                    f"Alert {index} is missing: {field}"
                )

    return alerts
