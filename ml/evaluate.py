from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from threatlens_ml.schema import FEATURE_NAMES
from threatlens_ml.train import load_rows


def metrics(expected: list[bool], predicted: list[bool]) -> dict[str, float]:
    tp = sum(a and b for a, b in zip(expected, predicted)); fp = sum((not a) and b for a, b in zip(expected, predicted))
    fn = sum(a and (not b) for a, b in zip(expected, predicted)); tn = sum((not a) and (not b) for a, b in zip(expected, predicted))
    precision = tp / (tp + fp) if tp + fp else 0.0; recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0}


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare rule-only, ML-only, hybrid, and correlated hybrid modes")
    parser.add_argument("dataset", type=Path); parser.add_argument("--rules", type=Path, default=Path("backend/rules.json")); parser.add_argument("--model", type=Path, default=Path("ml/models/model.joblib")); parser.add_argument("--output", type=Path, default=Path("ml/metrics/evaluation.json"))
    args = parser.parse_args(); rows = load_rows(args.dataset)
    if not rows or "label" not in rows[0]: raise SystemExit("dataset needs a label column")
    expected = [str(row["label"]).lower() not in {"normal", "benign", "0"} for row in rows]
    from app.detection import detect, load_rules
    from app.incidents import correlate
    flows = []
    for index, row in enumerate(rows):
        flow = {name: row.get(name, 0) for name in row}; flow.setdefault("flow_id", f"eval-{index:06d}"); flows.append(flow)
    start = time.perf_counter(); alerts = detect(flows, load_rules(args.rules)); rule_positive = [any(flow["flow_id"] in a["related_flow_ids"] for a in alerts) for flow in flows]; rule_latency = (time.perf_counter() - start) / max(1, len(flows))
    correlated_incidents = correlate(alerts, flows)
    correlated_ids = {flow_id for incident in correlated_incidents for flow_id in incident.get("associated_flow_ids", [])}
    correlated_positive = [flow["flow_id"] in correlated_ids for flow in flows]
    result: dict[str, Any] = {"dataset": str(args.dataset), "sample_count": len(rows), "rule_only": {**metrics(expected, rule_positive), "detection_latency_seconds_per_flow": rule_latency}, "ml_only": None, "hybrid": None, "hybrid_with_incident_correlation": {**metrics(expected, correlated_positive), "incident_count": len(correlated_incidents), "incident_reduction_ratio": 1 - len(correlated_incidents) / len(alerts) if alerts else 0.0}, "status": "partial"}
    if args.model.exists():
        try:
            import joblib
            import numpy as np
            bundle = joblib.load(args.model); matrix = np.asarray([[float(row[name]) for name in FEATURE_NAMES] for row in rows]); start = time.perf_counter(); predicted = [str(x).lower() not in {"normal", "benign", "0"} for x in bundle["model"].predict(matrix)]; latency = (time.perf_counter() - start) / max(1, len(rows)); result["ml_only"] = {**metrics(expected, predicted), "prediction_latency_seconds_per_flow": latency}; hybrid = [a or b for a, b in zip(rule_positive, predicted)]; result["hybrid"] = metrics(expected, hybrid); result["hybrid_with_incident_correlation"].update(metrics(expected, hybrid)); result["status"] = "complete"
        except ImportError:
            result["ml_error"] = "install ml/requirements.txt to run model evaluation"
    args.output.parent.mkdir(parents=True, exist_ok=True); args.output.write_text(json.dumps(result, indent=2), encoding="utf-8"); print(json.dumps(result, indent=2))


if __name__ == "__main__": main()
