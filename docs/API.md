# API documentation

Start the API with `uvicorn app.main:app --app-dir backend --reload --port 8000`.

The service provides `GET /health`, `POST /api/analyses` (multipart PCAP upload),
`GET /api/analyses/{id}`, and `GET /api/analyses/{id}/stats`. Flow, alert, and incident
queries are available at `/api/flows`, `/api/alerts`, and `/api/incidents`, each with
an optional `analysis_id`; detail endpoints use the corresponding ID. Model metrics
are returned by `GET /api/models/metrics`.

`POST /api/incidents/{id}/approve-action` and `/reject-action` require `action`,
`approver`, and optional `note`. The accepted actions are monitor, simulated blocklist,
simulated host isolation, analyst investigation, and firewall-rule suggestion. Every
decision records evidence, approver, timestamp, decision, and simulated result. No
endpoint changes an operating-system firewall.
