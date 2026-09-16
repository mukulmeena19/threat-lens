from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from .config import OPENAI_MODEL


def deterministic_summary(incident: dict[str, Any]) -> str:
    alerts = ", ".join(incident.get("associated_alert_ids", [])) or "no alerts"
    techniques = ", ".join(incident.get("mitre_attack_mappings", [])) or "none mapped"
    return (
        f"ThreatLens observed {len(incident.get('associated_alert_ids', []))} alert(s) "
        f"between {incident.get('first_observed_timestamp')} and {incident.get('last_observed_timestamp')}. "
        f"The incident is {incident.get('incident_id')} with severity {incident.get('severity')}. "
        f"Evidence references {alerts}; mapped MITRE techniques: {techniques}. "
        "This summary is limited to recorded flow and alert evidence. Uncertainty remains "
        "because packet payloads, attribution, and analyst validation are not available. "
        "Recommended next steps are to review the referenced flows, validate the source "
        "and destination entities, and preserve the PCAP for analyst investigation."
    )


def summarize(incident: dict[str, Any]) -> str:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return deterministic_summary(incident)
    evidence = {k: incident.get(k) for k in ("incident_id", "severity", "associated_alert_ids", "associated_flow_ids", "timeline", "mitre_attack_mappings", "evidence")}
    prompt = "Summarize only this structured cybersecurity evidence. Do not invent facts, change severity, or recommend actions outside investigation steps. State uncertainty. Evidence JSON:\n" + json.dumps(evidence, sort_keys=True)
    body = json.dumps({"model": OPENAI_MODEL, "input": prompt, "max_output_tokens": 350}).encode()
    request = urllib.request.Request("https://api.openai.com/v1/responses", data=body, headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
        text = payload.get("output_text")
        return text.strip() if isinstance(text, str) and text.strip() else deterministic_summary(incident)
    except Exception:
        return deterministic_summary(incident)

