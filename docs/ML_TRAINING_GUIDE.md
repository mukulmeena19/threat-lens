# ML training guide

Install the isolated dependencies and run the generic CSV adapter:

```powershell
python -m pip install -r ml\requirements.txt
python -m threatlens_ml.train data\flows.csv --label-field label --output ml\models --seed 42
```

Set `PYTHONPATH=ml` on Windows or `export PYTHONPATH=ml` on Unix. The trainer runs
duplicate detection and rejects identifier/timestamp/label leakage before splitting.
It trains a balanced Random Forest classifier and an Isolation Forest anomaly model,
then writes `model.joblib` and `schema.json` with metadata and metrics. A public
dataset result is not evidence of live-traffic generalisation; evaluate on a separate,
representative capture where possible.

Run the inference service with `uvicorn threatlens_ml.service:app --app-dir ml --port 8001`.
Without a trained model it exposes a clearly labelled heuristic fallback so local API
development remains functional; fallback output must not be reported as ML accuracy.
