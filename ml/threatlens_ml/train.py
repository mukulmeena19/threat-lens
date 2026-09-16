from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path
from typing import Any

from .schema import FEATURE_NAMES, SCHEMA_VERSION, flow_to_features


def load_rows(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def validate_dataset(rows: list[dict[str, Any]], label_field: str) -> None:
    if not rows:
        raise ValueError("dataset is empty")
    missing = [name for name in FEATURE_NAMES if name not in rows[0]]
    if missing:
        raise ValueError(f"dataset missing features: {', '.join(missing)}")
    if label_field not in rows[0]:
        raise ValueError(f"label field not found: {label_field}")
    leakage = {key for key in rows[0] if key in {"flow_id", "source_ip", "destination_ip", "timestamp", "start_ts_sec", "end_ts_sec", label_field}}
    if leakage - {label_field}:
        raise ValueError(f"leakage-prone fields present in model input: {sorted(leakage - {label_field})}")
    seen = set()
    duplicates = 0
    for row in rows:
        signature = tuple(row.get(name, "") for name in FEATURE_NAMES) + (row.get(label_field, ""),)
        if signature in seen:
            duplicates += 1
        seen.add(signature)
    if duplicates:
        raise ValueError(f"duplicate rows detected: {duplicates}")


def train(dataset: Path, output: Path, label_field: str, seed: int) -> dict[str, Any]:
    try:
        import joblib
        import numpy as np
        from sklearn.ensemble import IsolationForest, RandomForestClassifier
        from sklearn.metrics import classification_report, confusion_matrix, f1_score, roc_auc_score
        from sklearn.model_selection import train_test_split
    except ImportError as exc:
        raise RuntimeError("ML training requires ml/requirements.txt dependencies") from exc
    random.seed(seed)
    np.random.seed(seed)
    rows = load_rows(dataset)
    validate_dataset(rows, label_field)
    X = np.asarray([[float(row[name]) for name in FEATURE_NAMES] for row in rows], dtype=float)
    y = np.asarray([row[label_field] for row in rows])
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=.2, random_state=seed, stratify=y)
    classifier = RandomForestClassifier(n_estimators=200, random_state=seed, class_weight="balanced_subsample", n_jobs=-1)
    classifier.fit(X_train, y_train)
    predicted = classifier.predict(X_test)
    report = classification_report(y_test, predicted, output_dict=True, zero_division=0)
    anomaly = IsolationForest(n_estimators=200, contamination="auto", random_state=seed)
    anomaly.fit(X_train)
    output.mkdir(parents=True, exist_ok=True)
    bundle = {"model": classifier, "anomaly_model": anomaly, "schema_version": SCHEMA_VERSION, "feature_names": FEATURE_NAMES, "model_version": "rf-if-1.0", "metadata": {"dataset": str(dataset), "seed": seed, "class_distribution": {str(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))}, "metrics": {"classification_report": report, "macro_f1": f1_score(y_test, predicted, average="macro"), "weighted_f1": f1_score(y_test, predicted, average="weighted"), "confusion_matrix": confusion_matrix(y_test, predicted).tolist()}}}
    try:
        bundle["metadata"]["roc_auc"] = roc_auc_score(y_test, classifier.predict_proba(X_test), multi_class="ovr")
    except ValueError:
        bundle["metadata"]["roc_auc"] = None
    joblib.dump(bundle, output / "model.joblib")
    (output / "schema.json").write_text(json.dumps({"schema_version": SCHEMA_VERSION, "feature_names": FEATURE_NAMES, "forbidden_fields": sorted({"flow_id", "source_ip", "destination_ip", "label"})}, indent=2), encoding="utf-8")
    return bundle["metadata"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Train ThreatLens Random Forest and Isolation Forest models")
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--output", type=Path, default=Path("models"))
    parser.add_argument("--label-field", default="label")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    print(json.dumps(train(args.dataset, args.output, args.label_field, args.seed), indent=2, default=str))


if __name__ == "__main__":
    main()

