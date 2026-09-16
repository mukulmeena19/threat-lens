from __future__ import annotations

from typing import Any


SEVERITY = (("critical", 90), ("high", 70), ("medium", 45), ("low", 20), ("informational", 0))


def severity_for_score(score: float) -> str:
    for label, threshold in SEVERITY:
        if score >= threshold:
            return label
    return "informational"


def calculate(alerts: list[dict[str, Any]], prediction: dict[str, Any] | None = None,
              weights: dict[str, float] | None = None) -> dict[str, Any]:
    weights = weights or {"rule": .5, "classifier": .3, "anomaly": .2}
    rule_score = max((max(0, {"informational": 10, "low": 25, "medium": 50, "high": 75, "critical": 95}.get(a.get("severity", "informational"), 0)) * float(a.get("confidence", 0)) for a in alerts), default=0.0)
    classifier_score = 0.0
    anomaly_score = 0.0
    classification = None
    if prediction:
        classification = prediction.get("predicted_class")
        if classification and str(classification).lower() not in {"normal", "benign", "anomalous"}:
            classifier_score = 100 * float(prediction.get("class_probabilities", {}).get(classification, prediction.get("confidence", 0)))
        anomaly_score = max(0.0, min(100.0, float(prediction.get("anomaly_score", 0.0)) * 100))
    final = max(0.0, min(100.0, weights["rule"] * rule_score + weights["classifier"] * classifier_score + weights["anomaly"] * anomaly_score))
    if not alerts and classification == "anomalous" and anomaly_score >= 70:
        label = "anomalous"
    else:
        label = severity_for_score(final)
    return {
        "final_risk_score": round(final, 3), "severity": label,
        "rule_contribution": round(weights["rule"] * rule_score, 3),
        "classifier_contribution": round(weights["classifier"] * classifier_score, 3),
        "anomaly_contribution": round(weights["anomaly"] * anomaly_score, 3),
        "components": {"rule_score": round(rule_score, 3), "classifier_score": round(classifier_score, 3), "anomaly_score": round(anomaly_score, 3)},
        "uncertainty": "high" if prediction is None else ("medium" if not alerts else "low"),
        "classification": classification,
    }

