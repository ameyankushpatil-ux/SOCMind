# SOCMind

### AI-Assisted Security Operations and Incident Investigation Platform

SOCMind is a modular Security Operations platform designed to collect,
analyze, investigate and manage security alerts from multiple sources.
It combines rule-based security analysis with AI-assisted investigation
to help security analysts understand alerts, prioritize incidents and
maintain an investigation history.

The platform is designed around a centralized workflow: security
telemetry enters through log sources and integrations, gets normalized
and analyzed, and is presented to analysts through an
incident-management dashboard.

> **Project status:** Alpha / active development. The current
> implementation includes a working analysis engine, Gemini integration,
> FastAPI backend, SQLite incident storage, analyst workflows and
> Streamlit dashboard. The complete platform architecture is documented
> here; individual integrations and capabilities are identified by their
> implementation status.

------------------------------------------------------------------------

## 1. Project Objectives

SOCMind aims to provide a unified security operations workflow with the
following objectives:

-   Centralize security alerts from different endpoint, network and
    application sources.
-   Normalize incoming security events into a consistent structure.
-   Apply rule-based analysis to identify suspicious activity.
-   Use AI to assist with alert interpretation and investigation.
-   Map relevant findings to MITRE ATT&CK techniques.
-   Maintain an incident queue with severity and status tracking.
-   Allow analysts to add investigation notes and override severity with
    justification.
-   Maintain an audit history of analyst actions.
-   Provide APIs for integrations and automation.
-   Offer a dashboard for security monitoring and investigation.

## 2. Platform Capabilities

### Implemented and tested

  Component             Current capability
  --------------------- -------------------------------------------
  Alert input           Load structured JSON alerts
  Rule analysis         Deterministic demonstration rules
  AI analysis           Gemini-based alert analysis
  Analysis comparison   Compare rule and AI results
  Backend API           FastAPI REST endpoints
  Incident storage      SQLite database
  Incident queue        List and inspect stored incidents
  Incident status       Update incident status
  Analyst notes         Add and retrieve investigation notes
  Severity override     Set analyst severity with a reason
  Audit history         Record application-level incident changes
  Dashboard             Streamlit analyst interface
  Automated tests       Pytest test suite

### Complete platform design

The complete SOCMind design includes these functional areas:

1.  **Telemetry collection:** endpoint, network, security appliance and
    application telemetry.
2.  **Log-source integration:** Windows, Linux, firewalls, IDS/IPS, APIs
    and external security platforms.
3.  **Ingestion and normalization:** receive, validate and standardize
    incoming events.
4.  **Detection and analysis:** rule-based detections and AI-assisted
    interpretation.
5.  **Threat context:** MITRE ATT&CK mapping and contextual enrichment.
6.  **Incident management:** incident creation, prioritization,
    assignment and lifecycle tracking.
7.  **Analyst workspace:** investigation details, notes, severity
    decisions and audit history.
8.  **Reporting:** investigation summaries and operational reporting.
9.  **Integration layer:** APIs and automation interfaces for external
    security tools.
10. **Platform administration:** configuration, access control and
    operational monitoring.

A component being part of the design does not imply that its integration
is already implemented.

## 3. Architecture Overview

``` mermaid
flowchart TD
    A["Security Telemetry Sources"] --> B["Collection and Integration Layer"]
    B --> C["Ingestion API"]
    C --> D["Parsing and Normalization"]
    D --> E["Detection and Analysis"]
    E --> F["Rule-Based Analysis"]
    E --> G["AI-Assisted Analysis"]
    F --> H["Analysis Results"]
    G --> H
    H --> I["Incident Management"]
    I --> J["Database"]
    I --> K["SOCMind Dashboard"]
    K --> L["Analyst Investigation"]
    L --> I
    I --> M["Reports and Integrations"]
```

## 4. Technology Stack

  Area                   Technology
  ---------------------- -------------------
  Programming language   Python
  Backend API            FastAPI
  API server             Uvicorn
  Dashboard              Streamlit
  Data processing        Pandas
  Database               SQLite
  AI integration         Google Gemini API
  Configuration          python-dotenv
  HTTP communication     Requests / HTTPX
  Testing                Pytest
  Version control        Git

## 5. Repository Structure

``` text
SOCMind/
├── api.py
├── app.py
├── dashboard.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── LICENSE
│
├── data/
│   └── sample_alerts.json
│
├── modules/
│   ├── database.py
│   ├── gemini_analyzer.py
│   ├── log_parser.py
│   └── mock_analyzer.py
│
├── tests/
│   ├── test_analyzer.py
│   ├── test_api.py
│   ├── test_database.py
│   ├── test_gemini_analyzer.py
│   ├── test_incident_api.py
│   └── test_incident_management.py
│
└── docs/
    ├── architecture.md
    └── screenshots/
        ├── dashboard-overview.png
        └── incident-investigation.png
```

## 6. Installation

### Requirements

-   Linux server or development machine
-   Python 3.10 or later
-   pip
-   Internet connectivity for Gemini API access
-   A Gemini API key for AI-assisted analysis

### Clone the repository

``` bash
git clone https://github.com/YOUR_USERNAME/SOCMind.git
cd SOCMind
```

### Create a virtual environment

``` bash
python3 -m venv venv
source venv/bin/activate
```

### Install dependencies

``` bash
pip install --upgrade pip
pip install -r requirements.txt
```

## 7. Configuration

Create your local environment file:

``` bash
cp .env.example .env
nano .env
```

Configure the required values:

``` env
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
GEMINI_MODEL=YOUR_SUPPORTED_GEMINI_MODEL
AI_PROVIDER=gemini
```

Use a model identifier supported by your Google AI account.

**Security:** Never commit `.env`, API keys, database files or other
secrets to GitHub. The `.env.example` file contains placeholders only.

## 8. Running SOCMind

### Run rule-based analysis

``` bash
python app.py --engine rules
```

### Run Gemini-assisted analysis

``` bash
python app.py --engine gemini
```

### Run both analysis engines

``` bash
python app.py --engine both
```

### Start the backend API

``` bash
uvicorn api:app --host 127.0.0.1 --port 8000
```

The API is intentionally bound to localhost in this example. Do not
expose the current unauthenticated API directly to the public internet.

API documentation:

-   Swagger UI: http://127.0.0.1:8000/docs
-   Health check: http://127.0.0.1:8000/health

### Start the dashboard

In another terminal, activate the virtual environment and run:

``` bash
streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8501
```

For remote access, use an SSH tunnel from your workstation:

``` bash
ssh -L 8501:127.0.0.1:8501 server@YOUR_SERVER_IP
```

Then open:

http://localhost:8501

## 9. Dashboard Screenshots

### SOCMind Dashboard Overview

![SOCMind Dashboard Overview](docs/screenshots/dashboard-overview.png)

### Incident Investigation Workspace

![SOCMind Incident Investigation](docs/screenshots/incident-investigation.png)

## 10. API Reference

The current API includes the following endpoints:

  -----------------------------------------------------------------------------------------
  Method                  Endpoint                                  Purpose
  ----------------------- ----------------------------------------- -----------------------
  GET                     `/health`                                 Backend health check

  POST                    `/api/v1/analyze`                         Analyze submitted
                                                                    alerts

  GET                     `/api/v1/incidents`                       List incidents

  GET                     `/api/v1/incidents/{event_id}`            Retrieve incident
                                                                    details

  PATCH                   `/api/v1/incidents/{event_id}/status`     Update incident status

  POST                    `/api/v1/incidents/{event_id}/notes`      Add an analyst note

  GET                     `/api/v1/incidents/{event_id}/notes`      Retrieve incident notes

  PATCH                   `/api/v1/incidents/{event_id}/severity`   Override analyst
                                                                    severity

  GET                     `/api/v1/incidents/{event_id}/audit`      Retrieve incident audit
                                                                    history
  -----------------------------------------------------------------------------------------

Interactive API documentation is available at `/docs` when the backend
is running.

## 11. Testing

Run the automated test suite:

``` bash
pytest -v
```

The latest recorded test run passed **30 tests**. Run the tests again
against your current checkout to verify its state.

## 12. Security Considerations and Limitations

SOCMind is an actively developed security operations project, not a
production-certified SIEM or SOAR replacement.

Important current limitations:

-   The current API does not implement authentication or role-based
    access control.
-   The current audit history is application-level logging, not
    tamper-proof evidence storage.
-   The rule analyzer contains demonstration logic and should not be
    treated as a complete production detection engine.
-   AI findings can be inaccurate or incomplete and must be reviewed by
    an analyst.
-   The current database is SQLite and is intended for development and
    lab use.
-   The current input workflow supports structured JSON alerts; complete
    endpoint and network-source integrations must be evaluated
    individually.
-   Production deployment requires additional hardening, access control,
    secure secret management, monitoring, backup and recovery
    procedures.

Do not use AI output as the sole basis for containment, blocking or
other high-impact security actions.

## 13. Development and Contribution

Contributions, testing feedback, detection ideas and architecture
improvements are welcome.

When contributing:

1.  Create a branch for your change.
2.  Keep secrets and real customer telemetry out of the repository.
3.  Add or update automated tests.
4.  Run the test suite before submitting changes.
5.  Document new API endpoints and integrations.

## 14. License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

## 15. Disclaimer

SOCMind is intended for educational, research, lab and authorized
security operations use. Only collect and analyze telemetry from systems
and environments for which you have permission. The maintainers are not
responsible for misuse or damage arising from deployment or use of this
software.
