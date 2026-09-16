from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any


SEVERITY_SCORE = {"informational": 10, "low": 25, "medium": 50, "high": 75, "critical": 95}
TECHNIQUES = {
    "horizontal_port_scan": "T1046",
    "vertical_port_scan": "T1046",
    "syn_flood_like": "T1498.001",
    "failed_tcp_connections": "T1046",
    "dns_query_frequency": "T1071.004",
    "upload_ratio": "T1041",
    "blocked_entity": "T1071",
}


def load_rules(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _alert(rule_id: str, rule_name: str, severity: str, confidence: float, flow_ids: list[str],
           source: str, destination: str, description: str, evidence: dict[str, Any]) -> dict[str, Any]:
    return {
        "alert_id": "",
        "timestamp": evidence.get("timestamp", ""),
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "confidence": round(max(0.0, min(1.0, confidence)), 4),
        "source": source,
        "destination": destination,
        "related_flow_ids": flow_ids,
        "description": description,
        "evidence": evidence,
        "mitre_technique": TECHNIQUES.get(rule_id, "T1595"),
        "detector_version": "rules-1.0",
    }


def detect(flows: list[dict[str, Any]], config: dict[str, Any]) -> list[dict[str, Any]]:
    thresholds = config.get("thresholds", {})
    blocked_ips = set(config.get("blocked_ips", []))
    blocked_domains = {str(x).lower() for x in config.get("blocked_domains", [])}
    alerts: list[dict[str, Any]] = []
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for flow in flows:
        by_source[flow.get("source_ip", "")].append(flow)
        by_pair[(flow.get("source_ip", ""), flow.get("destination_ip", ""))].append(flow)

    for source, group in by_source.items():
        by_port: dict[int, list[dict[str, Any]]] = defaultdict(list)
        by_destination: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for flow in group:
            by_port[int(flow.get("destination_port", 0))].append(flow)
            by_destination[flow.get("destination_ip", "")].append(flow)
        for port, port_flows in by_port.items():
            destinations = sorted(by_destination_key for by_destination_key in {
                f.get("destination_ip", "") for f in port_flows
            } if by_destination_key)
            if len(destinations) >= int(thresholds.get("horizontal_scan_unique_destinations", 5)):
                alerts.append(_alert(
                    "horizontal_port_scan", "Horizontal port scan", "high", min(1.0, len(destinations) / 20),
                    [f["flow_id"] for f in port_flows], source, f"port:{port}",
                    f"Source contacted {len(destinations)} destinations on port {port}.",
                    {"unique_destinations": destinations, "destination_count": len(destinations),
                     "port": port, "timestamp": port_flows[0].get("start_ts_sec", "")},
                ))
        failed = [f for f in group if int(f.get("tcp_syn_count", 0)) > 0 and int(f.get("tcp_ack_count", 0)) == 0]
        if len(failed) >= int(thresholds.get("failed_connections", 5)):
            alerts.append(_alert(
                "failed_tcp_connections", "Repeated failed TCP connections", "medium", .8,
                [f["flow_id"] for f in failed], source, "multiple destinations",
                f"Source created {len(failed)} TCP flows without an ACK response.",
                {"failed_flow_count": len(failed), "timestamp": failed[0].get("start_ts_sec", "")},
            ))
        dns_total = sum(int(f.get("dns_query_count", 0)) for f in group)
        if dns_total >= int(thresholds.get("dns_queries_per_source", 20)):
            alerts.append(_alert(
                "dns_query_frequency", "Abnormally high DNS-query frequency", "medium", .75,
                [f["flow_id"] for f in group if int(f.get("dns_query_count", 0)) > 0], source, "DNS",
                f"Source generated {dns_total} DNS queries across its observed flows.",
                {"dns_query_count": dns_total, "queried_domains": sorted({d for f in group for d in f.get("queried_domains", [])}), "timestamp": group[0].get("start_ts_sec", "")},
            ))
        destinations = sorted({f.get("destination_ip", "") for f in group if f.get("destination_ip")})
        for destination in destinations:
            pair = by_pair[(source, destination)]
            ports = sorted({int(f.get("destination_port", 0)) for f in pair})
            if len(ports) >= int(thresholds.get("vertical_scan_unique_ports", 8)):
                alerts.append(_alert(
                    "vertical_port_scan", "Vertical port scan", "high", min(1.0, len(ports) / 30),
                    [f["flow_id"] for f in pair], source, destination,
                    f"Source probed {len(ports)} ports on {destination}.",
                    {"unique_ports": ports, "port_count": len(ports), "timestamp": pair[0].get("start_ts_sec", "")},
                ))

    for flow in flows:
        syn = int(flow.get("tcp_syn_count", 0))
        ack = int(flow.get("tcp_ack_count", 0))
        ack_ratio = ack / syn if syn else 1.0
        if syn >= int(thresholds.get("syn_flood_syn_count", 20)) and ack_ratio <= float(thresholds.get("syn_flood_ack_ratio_max", .25)):
            alerts.append(_alert(
                "syn_flood_like", "SYN-flood-like behavior", "high", .9, [flow["flow_id"]],
                flow.get("source_ip", ""), flow.get("destination_ip", ""),
                f"Observed {syn} SYNs with an ACK/SYN ratio of {ack_ratio:.3f}.",
                {"syn_count": syn, "ack_count": ack, "ack_syn_ratio": round(ack_ratio, 4),
                 "timestamp": flow.get("start_ts_sec", "")},
            ))
        ratio = float(flow.get("upload_to_download_ratio", 0.0))
        if ratio >= float(thresholds.get("upload_download_ratio", 10.0)):
            alerts.append(_alert(
                "upload_ratio", "Suspiciously large outbound upload ratio", "medium", .7, [flow["flow_id"]],
                flow.get("source_ip", ""), flow.get("destination_ip", ""),
                f"Forward bytes were {ratio:.2f} times backward bytes.",
                {"upload_to_download_ratio": ratio, "forward_bytes": flow.get("forward_bytes", 0),
                 "backward_bytes": flow.get("backward_bytes", 0), "timestamp": flow.get("start_ts_sec", "")},
            ))
        domains = {str(x).lower() for x in flow.get("queried_domains", []) + flow.get("http_hosts", []) + flow.get("tls_sni_values", [])}
        if flow.get("destination_ip") in blocked_ips or domains.intersection(blocked_domains):
            matches = sorted(domains.intersection(blocked_domains))
            alerts.append(_alert(
                "blocked_entity", "Connection to configured blocked entity", "critical", 1.0, [flow["flow_id"]],
                flow.get("source_ip", ""), flow.get("destination_ip", ""),
                "Flow matched a configured blocked IP or domain.",
                {"blocked_ip_match": flow.get("destination_ip") in blocked_ips, "blocked_domains": matches,
                 "timestamp": flow.get("start_ts_sec", "")},
            ))

    for index, alert in enumerate(alerts, 1):
        alert["alert_id"] = f"alert-{index:06d}"
    return alerts
