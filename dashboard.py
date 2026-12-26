
import requests
import streamlit as st
import pandas as pd

st.set_page_config(
    page_title="SOCMind | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("🛡️ SOCMind")
st.caption("AI-powered Security Operations and Incident Investigation Platform")

# --------------------------------------------------
# API CONFIGURATION
# --------------------------------------------------

st.sidebar.header("Backend Configuration")

API_URL = st.sidebar.text_input(
    "SOCMind API URL",
    value="http://127.0.0.1:8000",
).rstrip("/")


def api_request(method, endpoint, payload=None):
    url = f"{API_URL}{endpoint}"

    try:
        response = requests.request(
            method=method,
            url=url,
            json=payload,
            timeout=30,
        )

        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text

            return None, f"API error {response.status_code}: {detail}"

        return response.json(), None

    except requests.exceptions.ConnectionError:
        return None, "Cannot connect to SOCMind API. Is FastAPI running?"

    except requests.exceptions.Timeout:
        return None, "API request timed out."

    except requests.exceptions.RequestException as exc:
        return None, str(exc)


if st.sidebar.button("🔄 Refresh dashboard", use_container_width=True):
    st.rerun()


# --------------------------------------------------
# API HEALTH
# --------------------------------------------------

health, health_error = api_request("GET", "/health")

if health_error:
    st.error(health_error)
    st.info(
        "Start the backend in another terminal using: "
        "venv/bin/uvicorn api:app --host 127.0.0.1 --port 8000"
    )
    st.stop()

st.sidebar.success("Backend connected")


# --------------------------------------------------
# LOAD INCIDENTS
# --------------------------------------------------

data, error = api_request(
    "GET",
    "/api/v1/incidents?limit=100",
)

if error:
    st.error(error)
    st.stop()

incidents = data.get("incidents", [])

# --------------------------------------------------
# OVERVIEW METRICS
# --------------------------------------------------

total = len(incidents)

open_count = sum(
    item["status"] == "OPEN" for item in incidents
)

investigating_count = sum(
    item["status"] == "INVESTIGATING" for item in incidents
)

resolved_count = sum(
    item["status"] == "RESOLVED" for item in incidents
)

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total incidents", total)
col2.metric("Open", open_count)
col3.metric("Investigating", investigating_count)
col4.metric("Resolved", resolved_count)

st.divider()


# --------------------------------------------------
# INCIDENT QUEUE
# --------------------------------------------------

st.subheader("📋 Incident Queue")

if incidents:
    df = pd.DataFrame(incidents)

    display_columns = [
        "event_id",
        "event_type",
        "username",
        "source_ip",
        "hostname",
        "status",
        "analyst_severity",
        "created_at",
    ]

    st.dataframe(
        df[display_columns],
        use_container_width=True,
        hide_index=True,
    )

    event_ids = [item["event_id"] for item in incidents]

    selected_event = st.selectbox(
        "Select an incident to investigate",
        event_ids,
    )

    st.divider()

    # --------------------------------------------------
    # INCIDENT DETAILS
    # --------------------------------------------------

    details, detail_error = api_request(
        "GET",
        f"/api/v1/incidents/{selected_event}",
    )

    if detail_error:
        st.error(detail_error)
        st.stop()

    st.subheader(f"🔍 Investigation: {selected_event}")

    left, right = st.columns(2)

    with left:
        st.markdown("**Original Security Alert**")
        st.json(details.get("alert_json"))

    with right:
        st.markdown("**Incident Information**")

        st.write("Status:", details.get("status"))
        st.write("Username:", details.get("username"))
        st.write("Source IP:", details.get("source_ip"))
        st.write("Hostname:", details.get("hostname"))

        st.write(
            "Analyst severity:",
            details.get("analyst_severity") or "Not overridden",
        )

        st.write(
            "Override reason:",
            details.get("severity_override_reason") or "None",
        )

    st.divider()

    # --------------------------------------------------
    # ANALYSIS RESULTS
    # --------------------------------------------------

    st.subheader("🤖 Security Analysis")

    rule_data = details.get("rule_analysis_json")
    gemini_data = details.get("gemini_analysis_json")
    comparison = details.get("comparison_json")

    rule_col, ai_col = st.columns(2)

    with rule_col:
        st.markdown("**Rule-based Analysis**")

        if rule_data:
            st.metric(
                "Rule severity",
                rule_data.get("severity", "UNKNOWN"),
            )
            st.write(rule_data.get("finding", "No finding"))
            st.write("Recommendation:")
            st.write(rule_data.get("recommendation", "None"))
        else:
            st.info("Rule analysis not available.")

    with ai_col:
        st.markdown("**Gemini AI Analysis**")

        if gemini_data:
            st.metric(
                "Gemini severity",
                gemini_data.get("severity", "UNKNOWN"),
            )

            st.write(gemini_data.get("summary", "No summary"))

            st.write("Confidence:", gemini_data.get("confidence"))

            st.write("Findings:")
            for finding in gemini_data.get("findings", []):
                st.write(f"• {finding}")

        else:
            st.info("Gemini analysis not available.")

    if comparison:
        st.warning(
            "Severity agreement: "
            + str(comparison.get("severity_agreement"))
        )

        st.write(comparison.get("note", ""))

    # --------------------------------------------------
    # MITRE ATT&CK
    # --------------------------------------------------

    if gemini_data:
        st.subheader("🎯 MITRE ATT&CK Mapping")

        techniques = gemini_data.get("mitre_attack", [])

        if techniques:
            for technique in techniques:
                st.markdown(
                    f"**{technique.get('technique_id')} — "
                    f"{technique.get('technique_name')}**"
                )
                st.write(technique.get("reason", ""))
        else:
            st.info("No MITRE mapping available.")

        with st.expander("AI recommended actions"):
            for action in gemini_data.get(
                "recommended_actions", []
            ):
                st.write(f"• {action}")

    st.divider()

    # --------------------------------------------------
    # ANALYST WORKSPACE
    # --------------------------------------------------

    st.subheader("👨‍💻 Analyst Workspace")

    status_col, severity_col = st.columns(2)

    with status_col:
        st.markdown("**Update incident status**")

        with st.form("status_form"):
            new_status = st.selectbox(
                "Incident status",
                ["OPEN", "INVESTIGATING", "RESOLVED"],
                index=[
                    "OPEN",
                    "INVESTIGATING",
                    "RESOLVED",
                ].index(details["status"]),
            )

            status_actor = st.text_input(
                "Analyst identifier",
                value="analyst",
                key="status_actor",
            )

            status_submit = st.form_submit_button(
                "Update status"
            )

        if status_submit:
            result, err = api_request(
                "PATCH",
                f"/api/v1/incidents/{selected_event}/status",
                {
                    "status": new_status,
                    "actor": status_actor,
                },
            )

            if err:
                st.error(err)
            else:
                st.success("Incident status updated.")
                st.rerun()

    with severity_col:
        st.markdown("**Analyst severity override**")

        with st.form("severity_form"):
            new_severity = st.selectbox(
                "Approved severity",
                ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            )

            reason = st.text_area(
                "Reason for override",
                placeholder="Explain the evidence supporting this severity.",
            )

            severity_actor = st.text_input(
                "Analyst identifier",
                value="analyst",
                key="severity_actor",
            )

            severity_submit = st.form_submit_button(
                "Save severity override"
            )

        if severity_submit:
            result, err = api_request(
                "PATCH",
                f"/api/v1/incidents/{selected_event}/severity",
                {
                    "severity": new_severity,
                    "reason": reason,
                    "actor": severity_actor,
                },
            )

            if err:
                st.error(err)
            else:
                st.success("Severity override saved.")
                st.rerun()

    st.markdown("**Investigation Notes**")

    with st.form("notes_form"):
        note = st.text_area(
            "Add investigation findings",
            placeholder="Record what you discovered...",
        )

        note_actor = st.text_input(
            "Analyst identifier",
            value="analyst",
            key="note_actor",
        )

        note_submit = st.form_submit_button("Save investigation note")

    if note_submit:
        result, err = api_request(
            "POST",
            f"/api/v1/incidents/{selected_event}/notes",
            {
                "note": note,
                "actor": note_actor,
            },
        )

        if err:
            st.error(err)
        else:
            st.success("Investigation note saved.")
            st.rerun()

    # --------------------------------------------------
    # AUDIT HISTORY
    # --------------------------------------------------

    st.divider()
    st.subheader("📜 Investigation Audit History")

    audit_data, audit_error = api_request(
        "GET",
        f"/api/v1/incidents/{selected_event}/audit",
    )

    if audit_error:
        st.error(audit_error)
    elif audit_data.get("audit"):
        st.dataframe(
            audit_data["audit"],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No audit activity recorded yet.")

    # --------------------------------------------------
    # INVESTIGATION NOTES
    # --------------------------------------------------

    with st.expander("View all investigation notes"):
        notes_data, notes_error = api_request(
            "GET",
            f"/api/v1/incidents/{selected_event}/notes",
        )

        if notes_error:
            st.error(notes_error)
        elif notes_data.get("notes"):
            for item in notes_data["notes"]:
                st.markdown(
                    f"**{item['actor']} — {item['created_at']}**"
                )
                st.write(item["note"])
        else:
            st.info("No investigation notes.")

else:
    st.info(
        "No incidents found. Submit a security alert through "
        "the SOCMind API to get started."
    )


st.divider()

st.caption(
    "SOCMind v0.3.0 | Local SOC Investigation Platform | "
    "Rule-based Detection + Gemini AI"
)
