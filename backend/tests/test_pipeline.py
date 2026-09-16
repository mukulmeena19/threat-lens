import unittest

from app.detection import detect
from app.incidents import correlate
from app.risk import calculate


def flow(flow_id, source, destination, port=443, packets=2, syn=1, ack=1, ratio=1.0):
    return {
        "flow_id": flow_id, "source_ip": source, "destination_ip": destination,
        "destination_port": port, "total_packets": packets, "tcp_syn_count": syn,
        "tcp_ack_count": ack, "upload_to_download_ratio": ratio, "queried_domains": [],
        "http_hosts": [], "tls_sni_values": [], "start_ts_sec": 100,
    }


class PipelineTests(unittest.TestCase):
    def test_detections_have_evidence(self):
        flows = [flow(f"f{i}", "10.0.0.1", f"10.0.0.{i + 2}") for i in range(5)]
        flows.append(flow("upload", "10.0.0.2", "10.0.0.9", ratio=12.0))
        config = {"thresholds": {"horizontal_scan_unique_destinations": 5, "upload_download_ratio": 10, "failed_connections": 5}, "blocked_ips": ["10.0.0.9"], "blocked_domains": []}
        alerts = detect(flows, config)
        rule_ids = {alert["rule_id"] for alert in alerts}
        self.assertIn("horizontal_port_scan", rule_ids)
        self.assertIn("upload_ratio", rule_ids)
        self.assertIn("blocked_entity", rule_ids)
        self.assertTrue(all(alert["evidence"] for alert in alerts))

    def test_risk_does_not_turn_anomaly_into_attack_type(self):
        risk = calculate([], {"predicted_class": "anomalous", "class_probabilities": {"anomalous": .9}, "anomaly_score": .9})
        self.assertEqual(risk["classification"], "anomalous")
        self.assertEqual(risk["severity"], "anomalous")
        attack_risk = calculate([{"severity": "high", "confidence": 1.0}], None)
        self.assertGreater(attack_risk["final_risk_score"], 0)

    def test_incident_correlation_is_deterministic(self):
        flows = [flow("f1", "10.0.0.1", "10.0.0.2"), flow("f2", "10.0.0.1", "10.0.0.3")]
        alerts = [{"alert_id": "a1", "rule_name": "one", "severity": "medium", "source": "10.0.0.1", "destination": "10.0.0.2", "related_flow_ids": ["f1"], "mitre_technique": "T1046", "description": "evidence", "evidence": {"timestamp": 100}}, {"alert_id": "a2", "rule_name": "two", "severity": "high", "source": "10.0.0.1", "destination": "10.0.0.3", "related_flow_ids": ["f2"], "mitre_technique": "T1046", "description": "evidence", "evidence": {"timestamp": 120}}]
        incidents = correlate(alerts, flows)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["severity"], "high")
        self.assertEqual(incidents[0]["associated_alert_ids"], ["a1", "a2"])

    def test_source_aggregates_failed_connections_and_dns(self):
        flows = [flow(f"failed-{i}", "10.0.0.8", f"10.0.0.{i + 20}", syn=1, ack=0) for i in range(5)]
        flows.extend({**flow(f"dns-{i}", "10.0.0.8", "8.8.8.8", port=53), "dns_query_count": 5} for i in range(4))
        config = {"thresholds": {"failed_connections": 5, "dns_queries_per_source": 20, "horizontal_scan_unique_destinations": 99, "vertical_scan_unique_ports": 99}, "blocked_ips": [], "blocked_domains": []}
        alerts = detect(flows, config)
        self.assertIn("failed_tcp_connections", {alert["rule_id"] for alert in alerts})
        self.assertIn("dns_query_frequency", {alert["rule_id"] for alert in alerts})


if __name__ == "__main__":
    unittest.main()
