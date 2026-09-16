from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .config import ANALYZER_PATH, DATA_DIR, DATABASE_TARGET, MAX_UPLOAD_BYTES, ML_SERVICE_URL, RULES_PATH
from .detection import detect, load_rules
from .incidents import correlate
from .risk import calculate
from .storage import Store, utc_now
from .summaries import summarize


class ActionDecision(BaseModel):
    action: str = Field(min_length=1, max_length=120)
    approver: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=2000)


app = FastAPI(title="ThreatLens API", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
store = Store(DATABASE_TARGET)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid flow JSONL at line {line_number}: {exc}") from exc
            if row.get("schema_version") != "1.0":
                raise ValueError("unsupported flow schema version")
            rows.append(row)
    return rows


def _prediction_batch(flows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    body = json.dumps({"flows": flows}).encode()
    request = urllib.request.Request(f"{ML_SERVICE_URL}/predict-batch", data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
        return {item.get("flow_id"): item for item in payload.get("predictions", []) if item.get("flow_id")}
    except (urllib.error.URLError, TimeoutError, ValueError):
        return {}


def _stats(flows: list[dict[str, Any]], alerts: list[dict[str, Any]], incidents: list[dict[str, Any]]) -> dict[str, Any]:
    protocols = Counter(str(flow.get("protocol", "unknown")) for flow in flows)
    severity = Counter(str(alert.get("severity", "informational")) for alert in alerts)
    return {
        "flow_count": len(flows), "alert_count": len(alerts), "incident_count": len(incidents),
        "total_packets": sum(int(flow.get("total_packets", 0)) for flow in flows),
        "total_bytes": sum(int(flow.get("total_bytes", 0)) for flow in flows),
        "protocol_distribution": dict(protocols), "alert_severity_distribution": dict(severity),
        "top_sources": Counter(flow.get("source_ip", "") for flow in flows).most_common(10),
        "top_destinations": Counter(flow.get("destination_ip", "") for flow in flows).most_common(10),
    }


def _run_analysis(analysis_id: str, input_path: Path) -> None:
    output_dir = DATA_DIR / "analyses" / analysis_id
    output_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = output_dir / "flows.jsonl"
    csv_path = output_dir / "flows.csv"
    try:
        store.update_analysis(analysis_id, "running")
        command = [ANALYZER_PATH, str(input_path), "--jsonl", str(jsonl_path), "--csv", str(csv_path)]
        completed = subprocess.run(command, check=True, capture_output=True, text=True, shell=False, timeout=900)
        flows = _read_jsonl(jsonl_path)
        rules = load_rules(RULES_PATH)
        alerts = detect(flows, rules)
        predictions = _prediction_batch(flows)
        for flow in flows:
            related = [alert for alert in alerts if flow.get("flow_id") in alert.get("related_flow_ids", [])]
            risk = calculate(related, predictions.get(flow.get("flow_id")))
            flow.update({key: risk[key] for key in ("final_risk_score", "severity", "rule_contribution", "classifier_contribution", "anomaly_contribution")})
            flow["risk_components"] = risk["components"]
            flow["uncertainty"] = risk["uncertainty"]
        incidents = correlate(alerts, flows, int(rules.get("thresholds", {}).get("incident_window_seconds", 300)))
        for incident in incidents:
            incident["summary"] = summarize(incident)
        stats = _stats(flows, alerts, incidents)
        store.put_many("flows", analysis_id, flows, "flow_id")
        store.put_many("alerts", analysis_id, alerts, "alert_id")
        store.put_many("incidents", analysis_id, incidents, "incident_id")
        store.update_analysis(analysis_id, "completed", stats)
        # Keep subprocess diagnostics available without exposing payloads in the API.
        (output_dir / "analyzer.log").write_text(completed.stdout[-10000:], encoding="utf-8")
    except Exception as exc:  # the job status is the user-visible error boundary
        store.update_analysis(analysis_id, "failed", error=str(exc))
    finally:
        try:
            input_path.unlink(missing_ok=True)
        except OSError:
            pass


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "threatlens-api", "version": "1.0"}


@app.post("/api/analyses", status_code=202)
async def create_analysis(background_tasks: BackgroundTasks, file: UploadFile = File(...)) -> dict[str, Any]:
    name = Path(file.filename or "capture.pcap").name
    if Path(name).suffix.lower() not in {".pcap", ".cap"}:
        raise HTTPException(400, "only classic PCAP files (.pcap/.cap) are accepted")
    input_dir = DATA_DIR / "uploads"
    input_dir.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(prefix="capture-", suffix=".pcap", dir=input_dir)
    os.close(fd)
    input_path = Path(raw_path)
    total = 0
    try:
        with input_path.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "upload exceeds configured size limit")
                output.write(chunk)
    except Exception:
        input_path.unlink(missing_ok=True)
        raise
    analysis_id = store.create_analysis(name)
    background_tasks.add_task(_run_analysis, analysis_id, input_path)
    return {"id": analysis_id, "status": "queued", "source_name": name, "created_at": utc_now()}


@app.get("/api/analyses/{analysis_id}")
def get_analysis(analysis_id: str) -> dict[str, Any]:
    result = store.analysis(analysis_id)
    if result is None:
        raise HTTPException(404, "analysis not found")
    return result


@app.get("/api/analyses")
def list_analyses() -> list[dict[str, Any]]:
    return store.analyses()


@app.get("/api/analyses/{analysis_id}/stats")
def get_stats(analysis_id: str) -> dict[str, Any]:
    result = store.analysis(analysis_id)
    if result is None:
        raise HTTPException(404, "analysis not found")
    return result["stats"]


def _all_records(table: str, analysis_id: str | None) -> list[dict[str, Any]]:
    if analysis_id:
        return store.records(table, analysis_id)
    analyses = []
    for analysis_id in store.analysis_ids():
        analyses.extend(store.records(table, analysis_id))
    return analyses


@app.get("/api/flows")
def list_flows(analysis_id: str | None = None, query: str | None = Query(default=None), limit: int = Query(default=500, le=5000)) -> list[dict[str, Any]]:
    rows = _all_records("flows", analysis_id)
    if query:
        rows = [row for row in rows if query.lower() in json.dumps(row).lower()]
    return rows[:limit]


@app.get("/api/flows/{flow_id}")
def get_flow(flow_id: str, analysis_id: str | None = None) -> dict[str, Any]:
    rows = _all_records("flows", analysis_id)
    result = next((row for row in rows if row.get("flow_id") == flow_id), None)
    if result is None:
        raise HTTPException(404, "flow not found")
    return result


@app.get("/api/alerts")
def list_alerts(analysis_id: str | None = None, severity: str | None = None, limit: int = Query(default=500, le=5000)) -> list[dict[str, Any]]:
    rows = _all_records("alerts", analysis_id)
    if severity:
        rows = [row for row in rows if row.get("severity") == severity]
    return rows[:limit]


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str, analysis_id: str | None = None) -> dict[str, Any]:
    result = next((row for row in _all_records("alerts", analysis_id) if row.get("alert_id") == alert_id), None)
    if result is None:
        raise HTTPException(404, "alert not found")
    return result


@app.get("/api/incidents")
def list_incidents(analysis_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
    rows = _all_records("incidents", analysis_id)
    return [row for row in rows if not status or row.get("status") == status]


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str, analysis_id: str | None = None) -> dict[str, Any]:
    result = next((row for row in _all_records("incidents", analysis_id) if row.get("incident_id") == incident_id), None)
    if result is None:
        raise HTTPException(404, "incident not found")
    return result


def _decide(incident_id: str, decision: ActionDecision, approved: bool, analysis_id: str | None) -> dict[str, Any]:
    rows = _all_records("incidents", analysis_id)
    incident = next((row for row in rows if row.get("incident_id") == incident_id), None)
    if incident is None:
        raise HTTPException(404, "incident not found")
    if decision.action not in {"Monitor the source", "Add IP to simulated blocklist", "Isolate host in simulation", "Request analyst investigation", "Export firewall-rule suggestion"}:
        raise HTTPException(400, "unsupported simulated action")
    audit = {"proposed_action": decision.action, "evidence": incident.get("evidence", []), "requesting_component": "ThreatLens API", "approver": decision.approver, "decision": "approved" if approved else "rejected", "timestamp": utc_now(), "simulated_result": "recorded_only", "note": decision.note}
    incident["approval_status"] = "approved" if approved else "rejected"
    incident["last_action"] = audit
    # The analysis id is required to persist a decision; with a single result infer it.
    resolved_analysis = analysis_id or store.incident_analysis_id(incident_id)
    if resolved_analysis:
        store.put_many("incidents", resolved_analysis, [incident], "incident_id")
    store.put_action(incident_id, audit)
    return audit


@app.post("/api/incidents/{incident_id}/approve-action")
def approve_action(incident_id: str, decision: ActionDecision, analysis_id: str | None = None) -> dict[str, Any]:
    return _decide(incident_id, decision, True, analysis_id)


@app.post("/api/incidents/{incident_id}/reject-action")
def reject_action(incident_id: str, decision: ActionDecision, analysis_id: str | None = None) -> dict[str, Any]:
    return _decide(incident_id, decision, False, analysis_id)


@app.get("/api/models/metrics")
def model_metrics() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[2] / "ml" / "metrics" / "pending.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"status": "pending"}
