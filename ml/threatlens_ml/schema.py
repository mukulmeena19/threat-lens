from __future__ import annotations

from typing import Any

SCHEMA_VERSION = "1.0"
FEATURE_NAMES = [
    "protocol", "source_port", "destination_port", "duration_seconds", "forward_packets",
    "backward_packets", "forward_bytes", "backward_bytes", "total_packets", "total_bytes",
    "packet_length_min", "packet_length_max", "packet_length_mean", "packet_length_stddev",
    "packets_per_second", "bytes_per_second", "inter_arrival_count", "inter_arrival_min",
    "inter_arrival_max", "inter_arrival_mean", "inter_arrival_stddev", "tcp_syn_count",
    "tcp_ack_count", "tcp_fin_count", "tcp_rst_count", "dns_query_count", "upload_to_download_ratio",
]
FORBIDDEN_INPUT_FIELDS = {"flow_id", "source_ip", "destination_ip", "schema_version", "start_ts_sec", "start_ts_usec", "end_ts_sec", "end_ts_usec", "label", "attack_type"}


def flow_to_features(flow: dict[str, Any]) -> dict[str, float]:
    return {name: float(flow.get(name, 0.0)) for name in FEATURE_NAMES}


def validate_features(features: dict[str, Any], version: str = SCHEMA_VERSION) -> dict[str, float]:
    if version != SCHEMA_VERSION:
        raise ValueError(f"unsupported feature schema version: {version}")
    missing = [name for name in FEATURE_NAMES if name not in features]
    if missing:
        raise ValueError(f"missing required features: {', '.join(missing)}")
    if FORBIDDEN_INPUT_FIELDS.intersection(features):
        raise ValueError("identifier, timestamp, or label fields cannot be model inputs")
    result = {name: float(features[name]) for name in FEATURE_NAMES}
    if any(value != value or value in (float("inf"), float("-inf")) for value in result.values()):
        raise ValueError("features must be finite")
    return result

