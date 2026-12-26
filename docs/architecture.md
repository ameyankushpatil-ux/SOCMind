# SOCMind --- System Architecture

**Document version:** 1.0\
**Project version:** 0.3.0\
**Status:** Architecture and implementation reference

------------------------------------------------------------------------

## 1. Introduction

SOCMind is designed as a modular security operations and incident
investigation platform. Its purpose is to bring security telemetry,
detection logic, AI-assisted analysis and analyst workflows into one
system.

The architecture separates telemetry collection, ingestion,
normalization, analysis, incident management, storage and presentation.

This document describes the complete target architecture and
distinguishes implemented components from components that still require
implementation.

## 2. Architectural Principles

1.  Modular components with clearly defined responsibilities.
2.  Centralized incident management.
3.  Support for different security telemetry formats.
4.  Separation of deterministic detection and AI interpretation.
5.  Human analyst review for important security decisions.
6.  API-based communication between platform components.
7.  Secure handling of credentials and security telemetry.
8.  Traceability of incident changes and analyst actions.
9.  Extensibility for additional integrations and data sources.

## 3. High-Level Architecture

``` mermaid
flowchart TB
    subgraph Sources["Security Data Sources"]
        WIN["Windows Endpoints"]
        LIN["Linux Endpoints"]
        NET["Firewalls and Network Devices"]
        IDS["IDS / IPS"]
        APP["Applications and APIs"]
        EXT["External Security Platforms"]
    end

    subgraph Collection["Collection and Integration"]
        AGENT["Endpoint Collection Agents"]
        SYSLOG["Syslog Receivers"]
        APIIN["API Connectors"]
    end

    subgraph Core["SOCMind Core Platform"]
        INGEST["Ingestion API"]
        PARSE["Parsing and Normalization"]
        DETECT["Detection Engine"]
        RULE["Rule-Based Analysis"]
        AI["AI-Assisted Analysis"]
        CONTEXT["Threat Context and ATT&CK Mapping"]
    end

    subgraph Management["Incident Management"]
        QUEUE["Incident Queue"]
        WORKFLOW["Analyst Workflow"]
        AUDIT["Audit History"]
        REPORT["Reporting"]
    end

    DB[("SOCMind Database")]
    UI["SOCMind Dashboard"]

    WIN --> AGENT
    LIN --> AGENT
    NET --> SYSLOG
    IDS --> SYSLOG
    APP --> APIIN
    EXT --> APIIN

    AGENT --> INGEST
    SYSLOG --> INGEST
    APIIN --> INGEST

    INGEST --> PARSE
    PARSE --> DETECT
    DETECT --> RULE
    DETECT --> AI
    RULE --> CONTEXT
    AI --> CONTEXT
    CONTEXT --> QUEUE

    QUEUE --> DB
    WORKFLOW --> DB
    AUDIT --> DB
    REPORT --> DB

    QUEUE --> UI
    WORKFLOW --> UI
    REPORT --> UI
    UI --> WORKFLOW
```

## 4. Architecture Components

### 4.1 Telemetry Sources

SOCMind is designed to accept security events from multiple
environments.

  -----------------------------------------------------------------------
  Source                  Example telemetry       Collection approach
  ----------------------- ----------------------- -----------------------
  Windows                 Security Event Logs,    Windows agent or
                          Sysmon                  forwarding

  Linux                   Authentication logs,    Linux agent or syslog
                          system logs

  Firewall                Allow, deny and traffic Syslog or API
                          events

  IDS / IPS               Alerts and detection    Syslog or API
                          events

  Applications            Authentication and      API or log forwarding
                          application events

  Cloud services          Identity, audit and     Provider APIs
                          security events

  Existing SIEM           Alerts and offenses     API integration
  -----------------------------------------------------------------------

Each integration must define its supported event formats, authentication
requirements, collection method and error-handling behavior.

**Implementation status:** Structured JSON alert input is implemented.
The listed source integrations are part of the complete architecture and
should not be assumed to be operational until independently implemented
and tested.

### 4.2 Endpoint Collection Layer

The intended endpoint collection layer provides source-specific
collection mechanisms.

#### Windows collection

Expected responsibilities:

-   Read configured Windows event channels.
-   Support Security and Sysmon event sources.
-   Convert events into a structured format.
-   Include endpoint identity and event metadata.
-   Forward events securely to the SOCMind ingestion service.
-   Handle temporary network failures and retry behavior.

#### Linux collection

Expected responsibilities:

-   Collect configured authentication and system logs.
-   Support common Linux log formats.
-   Identify host and event metadata.
-   Forward events to the ingestion service.
-   Handle file rotation and temporary connectivity failures.

#### Endpoint agent security requirements

-   Authenticated communication.
-   Protected configuration.
-   Restricted service permissions.
-   Input validation.
-   Controlled resource usage.
-   Safe update and uninstall procedures.
-   No execution of arbitrary commands received from untrusted sources.

**Implementation status:** Complete Windows and Linux endpoint agents
are not part of the verified current implementation.

### 4.3 Network and Security Appliance Integration

Network telemetry is intended to enter through supported syslog
receivers or API connectors.

Potential sources:

-   Firewalls
-   IDS and IPS platforms
-   Network security appliances
-   Proxy services
-   DNS security platforms
-   VPN gateways

The integration layer should preserve original event information while
mapping common fields such as source IP, destination IP, ports,
protocol, action, timestamp and device identity.

**Implementation status:** Dedicated production-ready syslog and
appliance connectors have not been verified.

### 4.4 Ingestion API

The ingestion layer receives structured events from approved sources.

Responsibilities:

-   Accept incoming alert data.
-   Validate required fields.
-   Reject malformed payloads.
-   Preserve source metadata.
-   Assign or validate event identifiers.
-   Pass events to parsing and analysis.
-   Return useful errors for failed requests.

The existing FastAPI backend provides an analysis endpoint and
incident-management endpoints.

### 4.5 Parsing and Normalization

Normalization converts different source formats into a consistent
internal event representation.

A normalized event should support fields such as:

  Field               Description
  ------------------- ------------------------------------
  event_id            Unique event identifier
  timestamp           Event occurrence time
  source_type         Type of originating source
  hostname            Originating endpoint or device
  username            Associated account, when available
  source_ip           Source network address
  destination_ip      Destination network address
  event_type          Event classification
  event_description   Original or normalized description
  raw_event           Original event payload
  severity            Source or initial severity

Optional fields should remain optional. Missing information must not be
invented during normalization.

**Implementation status:** JSON alert loading and parsing are
implemented. A comprehensive multi-vendor normalization framework
remains to be developed.

### 4.6 Detection and Analysis Engine

SOCMind separates deterministic detection from AI-assisted
interpretation.

#### Rule-based analysis

Responsibilities:

-   Evaluate configured detection conditions.
-   Identify suspicious event patterns.
-   Assign rule-based severity.
-   Produce repeatable analysis results.

The current demonstration rules include failed-login thresholds and
successful-login classification. These are sample rules, not a complete
production detection library.

#### AI-assisted analysis

The Gemini integration is intended to:

-   Interpret structured alert information.
-   Summarize suspicious activity.
-   Explain possible security significance.
-   Suggest investigation steps.
-   Identify relevant MITRE ATT&CK techniques when supported by
    evidence.
-   Return structured analysis for the dashboard.

AI-generated findings are advisory. They must not be treated as
confirmed detections without analyst validation.

#### Analysis comparison

When both engines are enabled, SOCMind can compare rule-based and
AI-generated results. The platform should preserve both outputs
independently rather than silently allowing an AI result to overwrite
deterministic detection results.

**Implementation status:** Rule-based demonstration analysis, Gemini
analysis and comparison are implemented.

### 4.7 Threat Context and MITRE ATT&CK

The architecture includes mapping security findings to the MITRE ATT&CK
framework.

The mapping layer should:

-   Associate relevant behavior with ATT&CK tactics and techniques.
-   Preserve technique identifiers and names.
-   Include supporting evidence.
-   Distinguish confirmed observations from hypotheses.
-   Avoid mapping a technique solely because an AI model suggested it.

**Implementation status:** ATT&CK information is represented in the
analysis and dashboard workflow. A comprehensive validated mapping
engine is not yet established.

### 4.8 Incident Management

The incident-management layer organizes analyzed events into records
that analysts can investigate.

Core responsibilities:

-   Incident creation and retrieval.
-   Incident status tracking.
-   Severity management.
-   Analyst notes.
-   Severity overrides with justification.
-   Incident history and audit records.

The current implementation stores incidents in SQLite and supports
status changes, notes, analyst severity overrides and audit-history
retrieval.

The current status workflow should be extended with explicit lifecycle
rules, assignment and access controls before production use.

### 4.9 Database Layer

The current database is SQLite.

The existing schema includes:

-   `incidents`
-   `incident_updates`
-   `incident_audit`

The incident records retain alert information and analysis results.
Analyst updates and audit entries are stored separately.

The architecture should eventually support database migrations, backup
and recovery, retention policies and stronger audit protections.

### 4.10 Dashboard

The Streamlit dashboard provides the current analyst interface.

Current functionality includes:

-   Backend connectivity display.
-   Incident queue.
-   Incident investigation view.
-   Rule and AI analysis results.
-   MITRE ATT&CK information.
-   Status updates.
-   Severity overrides.
-   Analyst notes.
-   Audit history.

The dashboard communicates with the FastAPI backend.

### 4.11 Reporting and Integrations

The complete platform design includes:

-   Incident investigation summaries.
-   Analysis results.
-   Severity and status reporting.
-   Integration APIs.
-   Automated workflow interfaces.

Reporting and external integrations should use controlled access and
preserve the original evidence.

**Implementation status:** The current application supports analysis
output and incident retrieval. A complete reporting and external
automation framework has not been verified.

## 5. End-to-End Data Flow

``` mermaid
sequenceDiagram
    participant S as Security Source
    participant C as Collector / Connector
    participant A as SOCMind API
    participant P as Parser
    participant D as Analysis Engines
    participant I as Incident Management
    participant DB as Database
    participant U as Analyst Dashboard

    S->>C: Generate security event
    C->>A: Forward structured event
    A->>P: Validate and process event
    P->>D: Normalized event
    D->>D: Rule-based and/or AI analysis
    D->>I: Analysis results
    I->>DB: Store incident and results
    U->>A: Request incident queue
    A->>DB: Retrieve incidents
    DB-->>U: Incident records
    U->>A: Submit analyst update
    A->>DB: Save update and audit entry
```

This sequence represents the intended complete workflow. The currently
verified workflow begins with structured JSON input rather than all
source types shown in the diagram.

## 6. API Architecture

The current backend is implemented with FastAPI.

  -----------------------------------------------------------------------------------------
  Method                  Endpoint                                  Function
  ----------------------- ----------------------------------------- -----------------------
  GET                     `/health`                                 Health check

  POST                    `/api/v1/analyze`                         Analyze alerts

  GET                     `/api/v1/incidents`                       List incidents

  GET                     `/api/v1/incidents/{event_id}`            Incident details

  PATCH                   `/api/v1/incidents/{event_id}/status`     Change incident status

  POST                    `/api/v1/incidents/{event_id}/notes`      Add analyst note

  GET                     `/api/v1/incidents/{event_id}/notes`      Retrieve notes

  PATCH                   `/api/v1/incidents/{event_id}/severity`   Override severity

  GET                     `/api/v1/incidents/{event_id}/audit`      Retrieve audit history
  -----------------------------------------------------------------------------------------

The interactive API documentation is available at `/docs` while the API
server is running.

## 7. Security Architecture

Security controls required for a production deployment include:

### Identity and access

-   User authentication.
-   Role-based access control.
-   Separate analyst and administrator permissions.
-   Service identities for agents and connectors.
-   Session management and access revocation.

### Communications

-   TLS for remote agent and API communication.
-   Authenticated source connections.
-   Secure certificate and credential management.
-   Network segmentation.

### Data protection

-   Secret management outside source code.
-   Restricted database and configuration permissions.
-   Defined retention and deletion policies.
-   Protected backups.
-   Sensitive-data minimization.

### Audit and accountability

-   Record analyst identity.
-   Record changes to incident status and severity.
-   Record timestamps and reasons.
-   Protect audit records against unauthorized modification.
-   Establish retention and review procedures.

### AI safety

-   Treat incoming logs and event descriptions as untrusted data.
-   Do not follow instructions embedded in event content.
-   Validate AI output against a defined schema.
-   Preserve original event evidence.
-   Require analyst approval for consequential response actions.

**Current limitation:** The existing API does not implement
authentication or RBAC. The current audit history is application-level
and is not tamper-proof. The API should remain bound to localhost or an
appropriately protected private environment until access controls are
implemented.

## 8. Deployment Architecture

### Current lab deployment

The verified development setup uses:

-   Ubuntu Server.
-   Python virtual environment.
-   FastAPI and Uvicorn.
-   Streamlit.
-   SQLite.
-   Gemini API configuration.

The API and dashboard can run as separate local processes.

### Complete deployment design

A more complete deployment can separate the following services:

1.  API service.
2.  Dashboard service.
3.  Database service.
4.  Event ingestion service.
5.  Endpoint collection services.
6.  Network and external integration services.
7.  Analysis workers.
8.  Monitoring and backup services.

Containerization and service orchestration can be introduced as
deployment requirements are implemented and tested.

## 9. Testing Strategy

  -----------------------------------------------------------------------
  Test category                       Objective
  ----------------------------------- -----------------------------------
  Unit tests                          Validate individual modules

  API tests                           Validate endpoint behavior

  Database tests                      Validate persistence and migrations

  AI tests                            Validate response parsing and error
                                      handling

  Integration tests                   Validate communication between
                                      components

  Security tests                      Validate authentication,
                                      authorization and input handling

  End-to-end tests                    Validate the complete
                                      event-to-investigation workflow

  Performance tests                   Measure ingestion and analysis
                                      capacity
  -----------------------------------------------------------------------

The current test suite has previously passed 30 tests. This is a
historical result and should be revalidated against the current
repository.

## 10. Implementation Status

  Component                            Status
  ------------------------------------ ----------------------------
  Python application structure         Implemented
  JSON alert parsing                   Implemented
  Demonstration rule analyzer          Implemented
  Gemini integration                   Implemented and tested
  Rule and AI comparison               Implemented
  FastAPI backend                      Implemented
  SQLite persistence                   Implemented
  Incident queue and details           Implemented
  Status management                    Implemented
  Analyst notes                        Implemented
  Severity override                    Implemented
  Application-level audit history      Implemented
  Streamlit dashboard                  Implemented
  Windows endpoint agent               Not verified as integrated
  Linux endpoint agent                 Not verified as integrated
  Syslog ingestion                     Not verified
  Firewall and IDS/IPS connectors      Not verified
  Cloud and external SIEM connectors   Not verified
  Comprehensive ATT&CK mapping         Not verified
  Authentication and RBAC              Not implemented
  Tamper-resistant audit storage       Not implemented
  Production deployment hardening      Not completed

## 11. Design Limitations

The current implementation is a development foundation, not a
production-ready SIEM or SOAR replacement.

In particular:

-   The demonstration detection rules have limited coverage.
-   AI analysis may produce incorrect conclusions.
-   Structured JSON input does not provide universal log-source support.
-   SQLite is suitable for the current lab implementation but has
    limitations for larger deployments.
-   The API currently lacks user authentication and authorization.
-   Audit records are not protected against privileged modification.
-   External integrations require independent implementation and
    validation.

## 12. Conclusion

SOCMind combines security event analysis, AI-assisted investigation and
analyst-focused incident management in a modular architecture.

The current release establishes the foundational analysis, API, database
and dashboard workflow. The complete architecture provides the design
basis for extending the platform to endpoint telemetry, network security
sources, external integrations and production-grade security controls.
