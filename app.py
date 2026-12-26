import argparse
import json
from pathlib import Path

from modules.log_parser import load_alerts
from modules.mock_analyzer import analyze_alert
from modules.gemini_analyzer import analyze_alert_with_gemini


BASE_DIR = Path(__file__).resolve().parent


def analyze_one_alert(alert, engine):
    result = {
        "event_id": alert["event_id"],
        "rule_based": None,
        "gemini": None,
        "comparison": None,
    }

    if engine in ("rules", "both"):
        result["rule_based"] = analyze_alert(alert)

    if engine in ("gemini", "both"):
        try:
            result["gemini"] = analyze_alert_with_gemini(alert)
        except Exception as exc:
            result["gemini"] = {
                "status": "failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            }

    if engine == "both":
        rule_severity = result["rule_based"]["severity"]
        ai_result = result["gemini"]

        if ai_result and "severity" in ai_result:
            ai_severity = ai_result["severity"]

            result["comparison"] = {
                "rule_severity": rule_severity,
                "gemini_severity": ai_severity,
                "severity_agreement": rule_severity == ai_severity,
                "note": (
                    "Severity disagreement requires human analyst review."
                    if rule_severity != ai_severity
                    else "Both engines returned the same severity."
                ),
            }
        else:
            result["comparison"] = {
                "rule_severity": rule_severity,
                "gemini_severity": None,
                "severity_agreement": None,
                "note": "Gemini analysis unavailable.",
            }

    return result


def main():
    parser = argparse.ArgumentParser(
        description="SOCMind AI SOC Investigation Application"
    )

    parser.add_argument(
        "--engine",
        choices=["rules", "gemini", "both"],
        default="rules",
        help="Select analysis engine (default: rules)",
    )

    parser.add_argument(
        "--input",
        default="data/sample_alerts.json",
        help="Path to input JSON alerts",
    )

    parser.add_argument(
        "--output",
        default="reports.json",
        help="Path to save investigation reports",
    )

    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.is_absolute():
        input_path = BASE_DIR / input_path

    if not output_path.is_absolute():
        output_path = BASE_DIR / output_path

    alerts = load_alerts(input_path)

    print("\n====================================")
    print("           SOCMIND")
    print("     AI SOC Investigation")
    print("====================================")
    print(f"Analysis engine: {args.engine.upper()}")
    print(f"Alerts loaded: {len(alerts)}")
    print("------------------------------------")

    reports = []

    for alert in alerts:
        print(f"\nInvestigating: {alert['event_id']}")

        report = analyze_one_alert(alert, args.engine)
        reports.append(report)

        if report["rule_based"]:
            print(
                "Rule-based severity:",
                report["rule_based"]["severity"],
            )

        if report["gemini"]:
            if "severity" in report["gemini"]:
                print(
                    "Gemini severity:",
                    report["gemini"]["severity"],
                )
                print(
                    "Gemini summary:",
                    report["gemini"]["summary"],
                )
            else:
                print(
                    "Gemini error:",
                    report["gemini"]["error"],
                )

        if report["comparison"]:
            print(
                "Severity agreement:",
                report["comparison"]["severity_agreement"],
            )

        print("------------------------------------")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(reports, file, indent=4, ensure_ascii=False)

    print("\n====================================")
    print("Investigation completed.")
    print(f"Reports saved: {output_path}")
    print("====================================")


if __name__ == "__main__":
    main()
