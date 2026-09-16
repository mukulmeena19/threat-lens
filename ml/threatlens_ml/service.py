from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .schema import FEATURE_NAMES, SCHEMA_VERSION, validate_features


MODEL_DIR = Path(os.getenv("THREATLENS_MODEL_DIR", Path(__file__).resolve().parents[1] / "models"))
app = FastAPI(title="ThreatLens ML service", version="1.0")
bundle: dict[str, Any] | None = None


class FlowRequest(BaseModel):
    flow_id: str | None = None
    schema_version: str = SCHEMA_VERSION
    features: dict[str, float] = Field(default_factory=dict)


class BatchRequest(BaseModel):
    flows: list[dict[str, Any]]


def _load() -> None:
    global bundle
    try:
        import joblib
        path = MODEL_DIR / "model.joblib"
        if path.exists():
            bundle = joblib.load(path)
    except Exception:
        bundle = None


def _heuristic(features: dict[str, float]) -> tuple[str, dict[str, float], float, list[dict[str, Any]]]:
    ratio = features.get("upload_to_download_ratio", 0.0)
    syn = features.get("tcp_syn_count", 0.0)
    packets = max(features.get("total_packets", 1.0), 1.0)
    anomaly = min(1.0, max(0.0, .35 * min(1.0, ratio / 20) + .35 * min(1.0, syn / 50) + .3 * min(1.0, features.get("packets_per_second", 0.0) / 100)))
    label = "anomalous" if anomaly >= .7 else "normal"
    probabilities = {"normal": round(1 - anomaly, 4), "anomalous": round(anomaly, 4)}
    top = sorted(((name, abs(value)) for name, value in features.items()), key=lambda pair: pair[1], reverse=True)[:5]
    return label, probabilities, anomaly, [{"feature": name, "value": value, "method": "magnitude_heuristic"} for name, value in top]


def predict(request: FlowRequest) -> dict[str, Any]:
    try:
        features = validate_features(request.features, request.schema_version)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if bundle:
        model = bundle["model"]
        anomaly_model = bundle["anomaly_model"]
        vector = [[features[name] for name in FEATURE_NAMES]]
        predicted = str(model.predict(vector)[0])
        probabilities = {str(label): float(prob) for label, prob in zip(model.classes_, model.predict_proba(vector)[0])}
        raw = float(-anomaly_model.score_samples(vector)[0])
        anomaly = max(0.0, min(1.0, (raw + 1.0) / 2.0))
        importances = getattr(model, "feature_importances_", [0.0] * len(FEATURE_NAMES))
        top = [{"feature": FEATURE_NAMES[index], "value": features[FEATURE_NAMES[index]], "importance": float(importances[index]), "method": "random_forest_global_importance"} for index in sorted(range(len(FEATURE_NAMES)), key=lambda item: importances[item], reverse=True)[:5]]
        version = bundle.get("model_version", "rf-if-1.0")
    else:
        predicted, probabilities, anomaly, top = _heuristic(features)
        version = "heuristic-fallback-1.0"
    return {"flow_id": request.flow_id, "predicted_class": predicted, "class_probabilities": probabilities, "confidence": max(probabilities.values()), "anomaly_score": anomaly, "model_version": version, "feature_schema_version": SCHEMA_VERSION, "top_contributing_features": top}


_load()


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "threatlens-ml", "model_loaded": bundle is not None}


@app.get("/model-info")
def model_info() -> dict[str, Any]:
    return {"model_version": bundle.get("model_version") if bundle else "heuristic-fallback-1.0", "feature_schema_version": SCHEMA_VERSION, "feature_names": FEATURE_NAMES, "model_loaded": bundle is not None, "metadata": bundle.get("metadata", {}) if bundle else {"status": "no trained model; fallback is not a trained classifier"}}


@app.post("/predict-flow")
def predict_flow(request: FlowRequest) -> dict[str, Any]:
    return predict(request)


@app.post("/predict-batch")
def predict_batch(request: BatchRequest) -> dict[str, Any]:
    results = []
    for item in request.flows:
        flow_id = item.get("flow_id")
        version = item.get("schema_version", SCHEMA_VERSION)
        features = {name: item.get(name, 0.0) for name in FEATURE_NAMES}
        results.append(predict(FlowRequest(flow_id=flow_id, schema_version=version, features=features)))
    return {"predictions": results}
