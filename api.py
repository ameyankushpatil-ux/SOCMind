
from contextlib import asynccontextmanager
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator
from fastapi import FastAPI, HTTPException, Query

from app import analyze_one_alert
from modules.database import (
    initialize_database,
    save_incident,
    get_incident,
    list_incidents,
    update_incident_status,
    add_incident_note,
    get_incident_notes,
    override_incident_severity,
    get_incident_audit,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="SOCMind API",
    description="AI-powered SOC investigation and incident management",
    version="0.3.0",
    lifespan=lifespan,
)


class AlertBatch(BaseModel):
    alerts: list[dict[str, Any]] = Field(
        min_length=1,
        max_length=50,
    )


class StatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED"]
    actor: str = Field(default="analyst", min_length=1, max_length=100)



class NoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=5000)
    actor: str = Field(default="analyst", min_length=1, max_length=100)

    @field_validator("note")
    @classmethod
    def validate_note(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Note cannot contain only whitespace")

        return value


class SeverityOverride(BaseModel):
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    reason: str = Field(min_length=1, max_length=2000)
    actor: str = Field(default="analyst", min_length=1, max_length=100)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Severity override reason is required")

        return value

REQUIRED_FIELDS = {
    "event_id",
    "event_type",
    "username",
    "source_ip",
    "system",
}


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "application": "SOCMind",
        "version": "0.3.0",
    }


@app.post("/api/v1/analyze")
def analyze_batch(
    batch: AlertBatch,
    engine: Literal["rules", "gemini", "both"] = "rules",
):
    results = []

    for index, alert in enumerate(batch.alerts):
        missing = REQUIRED_FIELDS - alert.keys()

        if missing:
            raise HTTPException(
                status_code=422,
                detail={
                    "alert_index": index,
                    "missing_fields": sorted(missing),
                },
            )

        try:
            result = analyze_one_alert(alert, engine)
            save_incident(alert, result)
            results.append(result)

        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail={
                    "alert_index": index,
                    "error": type(exc).__name__,
                    "message": str(exc),
                },
            ) from exc

    return {
        "status": "completed",
        "engine": engine,
        "total_alerts": len(results),
        "results": results,
    }


@app.get("/api/v1/incidents")
def get_all_incidents(
    limit: int = Query(default=50, ge=1, le=100),
):
    incidents = list_incidents(limit)

    return {
        "total_incidents": len(incidents),
        "incidents": incidents,
    }


@app.get("/api/v1/incidents/{event_id}")
def get_incident_details(event_id: str):
    incident = get_incident(event_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return incident


@app.patch("/api/v1/incidents/{event_id}/status")
def change_incident_status(
    event_id: str,
    update: StatusUpdate,
):
    try:
        result = update_incident_status(
            event_id,
            update.status,
            update.actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return {
        "message": "Incident status updated",
        "incident": result,
    }


@app.post("/api/v1/incidents/{event_id}/notes")
def create_incident_note(
    event_id: str,
    note_data: NoteCreate,
):
    try:
        notes = add_incident_note(
            event_id,
            note_data.note,
            note_data.actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if notes is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return {
        "message": "Investigation note added",
        "total_notes": len(notes),
        "notes": notes,
    }


@app.get("/api/v1/incidents/{event_id}/notes")
def get_notes(event_id: str):
    if get_incident(event_id) is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    notes = get_incident_notes(event_id)

    return {
        "event_id": event_id,
        "total_notes": len(notes),
        "notes": notes,
    }


@app.patch("/api/v1/incidents/{event_id}/severity")
def change_incident_severity(
    event_id: str,
    override: SeverityOverride,
):
    try:
        result = override_incident_severity(
            event_id,
            override.severity,
            override.reason,
            override.actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return {
        "message": "Analyst severity override saved",
        "incident": result,
    }


@app.get("/api/v1/incidents/{event_id}/audit")
def get_audit_history(event_id: str):
    if get_incident(event_id) is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    audit = get_incident_audit(event_id)

    return {
        "event_id": event_id,
        "total_audit_entries": len(audit),
        "audit": audit,
    }
