from __future__ import annotations

from collections import defaultdict
from typing import Any


def correlate(alerts: list[dict[str, Any]], flows: list[dict[str, Any]], window_seconds: int = 300) -> list[dict[str, Any]]:
    flow_map = {f.get("flow_id"): f for f in flows}
    incidents: list[dict[str, Any]] = []
    for alert in alerts:
        alert_flows = [flow_map[fid] for fid in alert.get("related_flow_ids", []) if fid in flow_map]
        entities = {alert.get("source", ""), alert.get("destination", "")}
        timestamp = float(alert.get("evidence", {}).get("timestamp", 0) or 0)
        target = None
        for incident in incidents:
            same_entity = bool(entities.intersection(incident["source_and_target_entities"]))
            close = abs(timestamp - incident["last_observed_timestamp"]) <= window_seconds
            related = alert.get("mitre_technique") in incident["mitre_attack_mappings"]
            if same_entity and (close or related):
                target = incident
                break
        if target is None:
            target = {
                "incident_id": f"incident-{len(incidents) + 1:06d}",
                "title": alert.get("rule_name", "Security incident"), "status": "open",
                "first_observed_timestamp": timestamp, "last_observed_timestamp": timestamp,
                "severity": alert.get("severity", "informational"), "associated_alert_ids": [],
                "associated_flow_ids": [], "source_and_target_entities": sorted(x for x in entities if x),
                "timeline": [], "mitre_attack_mappings": [], "evidence": [],
                "recommended_defensive_actions": ["Request analyst investigation", "Monitor the source"],
                "analyst_notes": "", "approval_status": "not_requested", "summary": "",
            }
            incidents.append(target)
        target["associated_alert_ids"].append(alert["alert_id"])
        target["associated_flow_ids"].extend(alert.get("related_flow_ids", []))
        target["associated_flow_ids"] = sorted(set(target["associated_flow_ids"]))
        target["source_and_target_entities"] = sorted(set(target["source_and_target_entities"]).union(entities))
        target["first_observed_timestamp"] = min(target["first_observed_timestamp"], timestamp)
        target["last_observed_timestamp"] = max(target["last_observed_timestamp"], timestamp)
        target["severity"] = max((target["severity"], alert.get("severity", "informational")), key=lambda x: {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(x, 0))
        technique = alert.get("mitre_technique")
        if technique and technique not in target["mitre_attack_mappings"]:
            target["mitre_attack_mappings"].append(technique)
        target["timeline"].append({"timestamp": timestamp, "alert_id": alert["alert_id"], "description": alert.get("description", "")})
        target["evidence"].append({"alert_id": alert["alert_id"], "rule_id": alert.get("rule_id"), "evidence": alert.get("evidence", {})})
    for incident in incidents:
        incident["timeline"].sort(key=lambda x: x["timestamp"])
        incident["mitre_attack_mappings"].sort()
    return incidents

