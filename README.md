# ThreatLens

ThreatLens is an offline-first network investigation platform that turns classic PCAP captures into explainable flows, deterministic alerts, hybrid risk scores, correlated incidents, and an analyst-facing SOC dashboard.

The system is designed as an investigation aid rather than an autonomous enforcement system:

- packet parsing and flow construction run locally in C++17;
- deterministic rules produce structured evidence;
- optional machine learning adds classifier and anomaly signals;
- FastAPI persists versioned evidence and exposes the investigation API;
- the React dashboard supports triage, review, and simulated approval workflows;
- summaries are evidence-grounded and fall back to deterministic text.

> ThreatLens is for authorized defensive analysis. A rule match or anomaly score is a lead for investigation, not proof of compromise.

## Contents

- [Why ThreatLens](#why-threatlens)
- [Capabilities](#capabilities)
- [Architecture](#architecture)
- [End-to-end data flow](#end-to-end-data-flow)
- [Repository layout](#repository-layout)
- [Native C++ flow engine](#native-c-flow-engine)
- [Flow identity and schema](#flow-identity-and-schema)
- [Detection and incident correlation](#detection-and-incident-correlation)
- [Hybrid risk scoring](#hybrid-risk-scoring)
- [ML service and training](#ml-service-and-training)
- [Backend API and persistence](#backend-api-and-persistence)
- [Dashboard](#dashboard)
- [Security and threat model](#security-and-threat-model)
- [Quick start](#quick-start)
- [Docker Compose](#docker-compose)
- [API reference](#api-reference)
- [Testing](#testing)
- [Configuration](#configuration)
- [Datasets and evaluation](#datasets-and-evaluation)
- [Limitations](#limitations)
- [Ethics](#ethics)
- [Troubleshooting](#troubleshooting)
- [Development notes](#development-notes)
- [Status and licensing](#status-and-licensing)

## Why ThreatLens

PCAP files contain valuable evidence, but packet-level data is inconvenient for triage. Analysts need a workflow that can answer:

1. What communications occurred?
2. Which behaviors look suspicious?
3. Which flows belong to the same incident?
4. Why did the system assign this severity?
5. What action is being proposed, and what evidence supports it?

ThreatLens separates those questions into inspectable stages. The C++ layer extracts stable flow facts efficiently. The backend applies deterministic rules and combines optional ML signals. The incident layer preserves evidence and relationships. The dashboard exposes the result without hiding uncertainty.

## Capabilities

### Capture processing

- Reads classic PCAP files.
- Parses Ethernet, IPv4, TCP, and UDP headers.
- Extracts directional packet and byte counts.
- Tracks TCP flags and flow state.
- Extracts selected HTTP Host, DNS query, and TLS SNI values.
- Produces versioned JSONL and CSV flow exports.
- Uses inactivity expiration and a maximum active-flow bound.

### Detection

The current rule engine can identify:

- horizontal scans;
- vertical scans;
- repeated failed TCP connections;
- SYN-flood-like behavior;
- high-frequency DNS activity;
- unusually high upload-to-download ratios;
- configured blocked IPs and domains.

Every alert contains structured evidence, related flow IDs, entities, severity, confidence, and a detector version.

### Investigation workflow

- Group related alerts into incidents using shared entities, time proximity, or shared MITRE technique.
- Show flow, alert, and incident evidence in the dashboard.
- Calculate a hybrid risk score from rules, classifier output, and anomaly output.
- Generate a deterministic summary or an optional evidence-grounded LLM summary.
- Record approve/reject decisions as simulated audit actions.

## Architecture

~~~text
                         Analyst browser
                              |
                    React / Vite dashboard
                              |
                         REST / JSON
                              |
                     FastAPI analysis API
                 +------------+-------------+
                 |                          |
          SQLite / SQLAlchemy          ML service
                 |                    classifier + anomaly
                 |                          |
                 +------------+-------------+
                              |
                       C++ flow analyzer
                              |
             classic PCAP -> flows.jsonl / flows.csv
~~~

The Docker Compose topology has three services:

| Service | Responsibility | Default port |
|---|---|---:|
| dashboard | React static assets and Nginx reverse proxy | 8080 |
| api | Uploads, background analysis, detection, persistence, incidents | 8000 |
| ml | Optional batch prediction and model loading | 8001 |

The API can run without the ML service. Prediction failures are handled as an unavailable ML signal; deterministic analysis continues and uncertainty is exposed.

### Design principles

#### Evidence before inference

The flow record is the canonical unit passed between the native analyzer, rule engine, ML projection, persistence layer, and UI. This makes it possible to trace an alert back to exact flows and structured fields.

#### Deterministic baseline

Rules and incident correlation are deterministic. Given the same flow records and rules, they produce the same alert and incident results. This provides a stable baseline for testing and comparing optional ML configurations.

#### Versioned boundaries

Flow records use schema version 1.0. The ML projection explicitly excludes identifiers, timestamps, labels, and other leakage-prone fields. The API stores serialized records with analysis IDs so results remain grouped by capture.

#### Bounded processing

The native flow tracker has inactivity expiration and a maximum active-flow bound. The API limits upload size, uses a timeout for the analyzer subprocess, and removes its temporary input file after processing.

## End-to-end data flow

~~~text
1. Analyst uploads .pcap or .cap
2. FastAPI validates extension and size
3. Upload is written to a generated temporary path
4. FastAPI starts the C++ analyzer with shell=False
5. Analyzer writes versioned JSONL and CSV flow exports
6. API validates JSONL schema_version == 1.0
7. Rule engine creates alerts with evidence and MITRE mappings
8. ML service optionally returns classifier/anomaly predictions
9. Risk engine combines available signals per flow
10. Incident correlator groups related alerts
11. Summary generator produces deterministic or optional LLM text
12. SQLAlchemy persists flows, alerts, incidents, and analysis stats
13. Dashboard polls status and renders the investigation
~~~

The API creates an analysis record before the background task starts. The record transitions through queued, running, completed, or failed. Analyzer output is retained in the configured data directory as a bounded log excerpt for troubleshooting.

## Repository layout

~~~text
.
├── CMakeLists.txt
├── docker-compose.yml
├── generate_test_pcap.py
├── test_dpi.pcap
├── output.pcap
├── backend/
│   ├── app/
│   │   ├── config.py
│   │   ├── detection.py
│   │   ├── incidents.py
│   │   ├── main.py
│   │   ├── risk.py
│   │   ├── storage.py
│   │   └── summaries.py
│   ├── rules.json
│   ├── requirements.txt
│   └── tests/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── ALERT_INCIDENT_SCHEMAS.md
│   ├── DATASET_PREPARATION.md
│   ├── ETHICS.md
│   ├── EVALUATION.md
│   ├── FLOW_FEATURE_SCHEMA.md
│   ├── LIMITATIONS.md
│   ├── ML_TRAINING_GUIDE.md
│   ├── TESTING.md
│   └── THREAT_MODEL.md
├── frontend/
│   └── src/
├── include/
│   └── C++ headers for parsing, flow tracking, DPI, and export
├── ml/
│   ├── threatlens_ml/
│   ├── tests/
│   └── metrics/
└── src/
    └── C++ implementations and command-line entry points
~~~

## Native C++ flow engine

The primary flow analyzer is built as the threatlens_analyzer executable and the reusable threatlens_flow static library.

### Build targets

The CMake project uses C++17 and builds several targets:

| Target | Purpose |
|---|---|
| threatlens_flow | Reusable flow feature and export library |
| threatlens_analyzer | PCAP-to-JSONL/CSV analyzer used by the API |
| flow_tests | CTest coverage for flow identity, parsing, features, and export |
| packet_analyzer | Packet summary-oriented command-line target |
| dpi_engine | Legacy/full DPI processing target |
| dpi_engine_mt | Multi-threaded DPI target |
| dpi_simple | Simplified DPI target |

The flow path is intentionally kept free of a third-party JSON dependency. It writes JSONL and CSV using the project’s own escaping and serialization logic.

### Packet parsing

The parser handles:

- Ethernet frames;
- IPv4 headers;
- TCP headers and flags;
- UDP headers;
- protocol-specific payload inspection where enough bytes are available.

The current parser is portable about network byte order and validates lengths before reading fields. The supported capture scope is classic PCAP and IPv4. PCAPNG, IPv6, VLAN interpretation, IP fragment reassembly, and packet-loss reconstruction are outside the current implementation.

### Canonical flow identity

For TCP and UDP, a flow key contains protocol and two endpoint pairs: IPv4 address plus port. The two endpoints are sorted for identity, so packets in either direction map to the same flow.

The first packet that creates a flow establishes the human-facing source and destination direction. Subsequent reverse-direction packets update backward counters.

This distinction matters:

- canonical endpoints make lookup and aggregation stable;
- first-seen direction preserves an intuitive source/destination view;
- forward and backward statistics remain directional;
- the same connection is not double-counted merely because packets travel both ways.

### Streaming statistics

The tracker updates packet-length and inter-arrival statistics incrementally using Welford-style moments. It does not retain every packet length in memory to calculate mean and standard deviation.

Each active flow is finalized when it expires after the configured inactivity timeout, is evicted to respect the active-flow limit, or is flushed at capture end. The default tracker configuration is a 30-second inactivity timeout and a 100,000-flow active bound.

## Flow identity and schema

Flow exports use schema version 1.0. The canonical field documentation is in docs/FLOW_FEATURE_SCHEMA.md.

### Identity and timing

Typical fields include:

- flow_id;
- schema_version;
- protocol;
- source and destination IP/port;
- start and end timestamps;
- duration;
- forward and backward direction markers.

### Volume and rate

The analyzer records:

- forward and backward packet counts;
- forward and backward byte counts;
- total packets and bytes;
- packets per second;
- bytes per second;
- upload-to-download ratio.

When backward bytes are zero, the ratio is defined as zero rather than emitting an infinite or non-finite value.

### Packet statistics

The exported statistics include minimum, maximum, mean, and standard deviation for packet length and inter-arrival time. Numerical outputs are expected to remain finite.

### Protocol and application indicators

The flow record may include:

- TCP SYN, ACK, FIN, and RST counts;
- DNS query count and query values;
- HTTP Host values;
- TLS SNI values;
- application classification;
- flow state;
- protocol-specific metadata.

The C++ application classifier maps selected SNI patterns to names such as Google, Facebook, YouTube, Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub, and Cloudflare. Unknown TLS SNI values are treated as HTTPS rather than being forced into a more specific label.

### ML projection

The ML service uses a fixed numeric projection. It includes protocol and transport/volume/statistical features such as:

- source and destination ports;
- duration;
- directional counts and bytes;
- total counts and bytes;
- packet-length statistics;
- packet and byte rates;
- inter-arrival statistics;
- TCP flag counts;
- DNS query count;
- upload-to-download ratio.

The projection deliberately excludes:

- flow_id;
- source and destination IP addresses;
- schema_version;
- start and end timestamps;
- labels and attack-type fields.

This prevents identifiers and dataset metadata from becoming accidental predictors.

## Detection and incident correlation

### Rule configuration

Rules are loaded from backend/rules.json. The current thresholds are:

| Rule | Default threshold |
|---|---:|
| horizontal scan unique destinations | 5 |
| vertical scan unique ports | 8 |
| SYN flood SYN count | 20 |
| SYN flood maximum ACK/SYN ratio | 0.25 |
| failed connections | 5 |
| DNS queries per source | 20 |
| upload/download ratio | 10.0 |
| scan window | 60 seconds |
| incident window | 300 seconds |

The configuration also supports blocked IP and blocked-domain lists.

### Detection semantics

The rule engine groups flows by source and by source/destination combinations, then evaluates the configured thresholds:

- A horizontal scan observes many unique destinations for a source and port.
- A vertical scan observes many unique destination ports for a source/destination pair.
- Failed connections count SYN-bearing flows without an ACK.
- DNS frequency sums DNS query activity by source.
- A SYN-flood-like flow combines high SYN count with a low ACK/SYN ratio.
- Upload behavior uses the directional byte ratio.
- Blocked indicators match configured destination IPs or extracted domain values.

Rule matches receive a severity score mapping:

| Severity | Base score |
|---|---:|
| informational | 10 |
| low | 25 |
| medium | 50 |
| high | 75 |
| critical | 95 |

Confidence is bounded to [0, 1]. Alert IDs are deterministic within an analysis, such as alert-000001. Alerts carry exact evidence fields rather than only a free-text explanation.

### MITRE mappings

| Behavior | Technique |
|---|---|
| scan and failed-connection activity | T1046 |
| SYN-flood-like behavior | T1498.001 |
| suspicious DNS activity | T1071.004 |
| unusual upload behavior | T1041 |
| configured blocked indicators | T1071 |

These mappings are contextual tags, not proof that a technique occurred.

### Incident correlation

Incidents are built from alerts. The correlator can join alerts when they share an entity and occur within the configured incident window, or share a MITRE technique.

Entities include sources, destinations, and other evidence-derived identifiers. Incident timelines are sorted, severity is promoted to the highest associated alert severity, and associated alert/flow IDs are retained. The incident schema includes evidence, recommendations, notes, MITRE techniques, and summary fields.

## Hybrid risk scoring

The risk engine combines three components:

- rule score: maximum alert severity score multiplied by alert confidence;
- classifier score: abnormal-class probability multiplied by 100, when available;
- anomaly score: anomaly probability or normalized anomaly score multiplied by 100, when available.

Default weights are:

| Component | Weight |
|---|---:|
| rules | 0.50 |
| classifier | 0.30 |
| anomaly | 0.20 |

The final score is clamped to [0, 100]. A flow with no alert can still be labeled anomalous when its anomaly score crosses the high threshold. Missing predictions are not silently treated as benign; the output includes uncertainty:

- high when prediction is unavailable;
- medium when no alert exists;
- low when alerts are present.

The UI shows the score, label, contributions, and model availability so an analyst can distinguish a rule-backed result from a model-only result.

## ML service and training

The ML package is optional. It exposes a FastAPI service with a batch prediction endpoint and can operate in heuristic fallback mode when trained artifacts are absent.

### Inference

The service loads artifacts from ml/models by default, configurable through THREATLENS_MODEL_DIR. A prediction contains classifier and anomaly information where models are available. The built-in heuristic uses a bounded combination of upload ratio, SYN count, and packet rate.

The service is not allowed to see raw packet payloads through the normal flow schema. It receives the numeric feature projection described above.

### Training

The training guide supports generic labeled flow CSV input. The training path:

1. loads and validates the feature columns;
2. rejects duplicate rows;
3. rejects forbidden identifiers and leakage-prone fields;
4. separates labels from features;
5. performs a stratified train/test split where possible;
6. trains a Random Forest classifier;
7. trains an Isolation Forest anomaly model;
8. writes a model bundle and schema metadata.

The default classifier uses 200 trees, balanced subsampling, and parallel workers. The anomaly model uses 200 estimators.

### Evaluation discipline

The repository does not claim public accuracy or live generalization. ml/metrics/pending.json is intentionally a pending or placeholder metrics source until a dataset-specific evaluation is run.

The evaluation plan calls for rule-only, ML-only, hybrid, and hybrid-plus-incident comparisons using precision, recall, F1, false-positive rate, latency, throughput, memory, and incident-reduction measures.

## Backend API and persistence

The FastAPI application is in backend/app/main.py. It owns the upload lifecycle, analyzer subprocess, detection, ML enrichment, correlation, summaries, persistence, and REST API.

### Upload safety

The upload path:

- accepts only .pcap and .cap;
- uses the basename only for the displayed source name;
- writes to a generated temporary file;
- streams in 1 MiB chunks;
- enforces THREATLENS_MAX_UPLOAD_BYTES;
- invokes the analyzer with an argument list and shell=False;
- applies a 900-second subprocess timeout;
- removes the temporary capture in a finally block.

The API stores generated analysis data separately from the uploaded filename. The frontend never supplies a shell command.

### Storage model

The default store is SQLite through SQLAlchemy. The schema has tables for:

- analyses;
- flows;
- alerts;
- incidents;
- actions.

Flow, alert, and incident payloads are stored as JSON blobs keyed by analysis ID and object ID. Writes use a lock and update-on-conflict behavior so repeated enrichment does not create duplicate records.

### Summaries

The deterministic summary includes incident identity, severity, associated IDs, timeline, MITRE mappings, and evidence. If OPENAI_API_KEY is present, the optional summary path sends selected structured evidence to the OpenAI Responses API using the configured model. Failures fall back to deterministic text.

The summary path is constrained by design:

- it does not receive raw PCAP bytes;
- it does not define detection labels;
- it does not approve actions;
- it is not required for analysis completion.

## Dashboard

The frontend is a Vite React application in frontend/.

It provides:

- a dark SOC-style dashboard;
- explicit demo mode with a built-in 27-flow scenario;
- real API mode with analysis history;
- upload and polling of background analyses;
- metric cards for flows, packets, alerts, and incidents;
- filters for severity and status;
- flow, alert, and incident tables;
- evidence and risk details;
- model metric display;
- approve/reject controls for simulated actions.

The demo mode is explicitly labeled. Its fixture is not presented as a benchmark or attack result.

### Frontend development behavior

Vite runs on port 5173 and proxies /api and /health to 127.0.0.1:8000. The production Nginx configuration serves built static files, proxies API routes to the api service, and falls back to the SPA entry point for client-side routes.

Node.js 20 or newer is expected by the project configuration.

## Security and threat model

ThreatLens treats the following as untrusted:

- uploaded classic PCAP files;
- packet lengths and protocol fields;
- extracted strings such as hostnames and SNI values;
- generated flow records;
- browser-supplied action text.

The documented trust boundary is:

~~~text
Analyst browser
      -> FastAPI upload and action endpoints
      -> C++ analyzer / ML service
      -> stored evidence
      -> dashboard rendering
~~~

### Threats addressed

- malformed packet lengths: validated before field access;
- oversized uploads: bounded by configuration;
- path traversal: stored filenames are reduced to basenames and temp paths are generated;
- command injection: analyzer execution uses an argument list with shell=False;
- resource exhaustion: upload, analyzer timeout, active-flow bound, and inactivity expiration;
- hostile strings: JSON/CSV escaping and structured evidence boundaries;
- unsafe enforcement: action endpoints record simulated outcomes only.

### Deployment considerations

The Compose setup is a development and demonstration deployment. It enables broad CORS in the API and does not provide authentication, authorization, tenant isolation, or production secret management. Put the API behind an authenticated gateway before exposing it beyond a trusted lab network.

The simulated action Add IP to simulated blocklist does not change a firewall, router, host, or cloud control. It creates an audit record with simulated_result: recorded_only.

## Quick start

### Prerequisites

- CMake 3.16 or newer;
- a C++17 compiler;
- Python 3.10 or newer;
- Node.js 20 or newer for the dashboard;
- optional Docker Desktop for the Compose path.

### Build the native analyzer

From the repository root:

~~~powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build --output-on-failure
~~~

On Windows, the executable is normally:

~~~powershell
build\threatlens_analyzer.exe
~~~

Run the checked-in sample capture:

~~~powershell
build\threatlens_analyzer.exe test_dpi.pcap --jsonl build\flows.jsonl --csv build\flows.csv
~~~

The sample is useful for smoke testing. Repository documentation records expected demo properties such as 77 packets, zero parse errors, and 27 flows; these are fixture expectations, not attack-detection performance claims.

### Install backend dependencies

~~~powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
~~~

Start the API:

~~~powershell
uvicorn app.main:app --app-dir backend --port 8000
~~~

The health endpoint is available at http://127.0.0.1:8000/health.

### Install ML dependencies

~~~powershell
python -m pip install -r ml\requirements.txt
uvicorn threatlens_ml.service:app --app-dir ml --port 8001
~~~

The API continues to operate if this service is unavailable, but model-backed risk components will be missing.

### Start the dashboard

~~~powershell
cd frontend
npm install
npm run dev
~~~

Open http://127.0.0.1:5173.

## Docker Compose

Build and start all services:

~~~powershell
docker compose up --build
~~~

Open:

- dashboard: http://127.0.0.1:8080
- API: http://127.0.0.1:8000
- ML: http://127.0.0.1:8001

The API container stores SQLite data at /data/threatlens.sqlite3, backed by the threatlens-data named volume. The API reaches the ML service at http://ml:8001.

Stop the stack:

~~~powershell
docker compose down
~~~

The named volume is retained by this command. Remove it only when you explicitly want to discard stored analysis data.

## API reference

The OpenAPI document is available from FastAPI at /docs and /openapi.json when the API is running.

### Health and model status

| Method | Route | Purpose |
|---|---|---|
| GET | /health | Return API service health and version |
| GET | /api/models/metrics | Return pending or evaluated model metrics |

The health response has the shape:

~~~json
{"status":"ok","service":"threatlens-api","version":"1.0"}
~~~

### Analyses

| Method | Route | Purpose |
|---|---|---|
| POST | /api/analyses | Upload a capture and queue analysis |
| GET | /api/analyses | List analysis history |
| GET | /api/analyses/{analysis_id} | Read one analysis |
| GET | /api/analyses/{analysis_id}/stats | Read analysis statistics |

The upload endpoint returns HTTP 202 with the analysis ID, status, source name, and creation time.

### Flows

| Method | Route | Purpose |
|---|---|---|
| GET | /api/flows | List flows, optionally scoped by analysis, query, and limit |
| GET | /api/flows/{flow_id} | Read a flow detail |

The list limit defaults to 500 and is capped at 5000.

### Alerts

| Method | Route | Purpose |
|---|---|---|
| GET | /api/alerts | List alerts, optionally filtered by analysis and severity |
| GET | /api/alerts/{alert_id} | Read alert detail |

### Incidents and actions

| Method | Route | Purpose |
|---|---|---|
| GET | /api/incidents | List incidents, optionally filtered by analysis and status |
| GET | /api/incidents/{incident_id} | Read incident detail |
| POST | /api/incidents/{incident_id}/approve | Record a simulated approval |
| POST | /api/incidents/{incident_id}/reject | Record a simulated rejection |

Action requests contain action, approver, and an optional note.

Allowed actions are:

- Monitor the source
- Add IP to simulated blocklist
- Isolate host in simulation
- Request analyst investigation
- Export firewall-rule suggestion

Every decision records the proposed action, evidence, requesting component, approver, decision, timestamp, note, and simulated_result: recorded_only.

## Testing

### Native tests

~~~powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build --output-on-failure
~~~

The flow tests cover canonical bidirectional identity, TCP flags, rates and duration, inactivity expiration, maximum active-flow behavior, malformed and empty input, HTTP and DNS extraction, and JSONL/CSV export.

### Backend tests

~~~powershell
python -m pytest backend/tests -q
~~~

Backend coverage focuses on pipeline and schema behavior, including safe synthetic fixtures.

### ML tests

~~~powershell
python -m pytest ml/tests -q
~~~

The schema tests verify that identifiers are not projected into ML features and that forbidden fields such as source_ip are rejected.

### Frontend build

~~~powershell
cd frontend
npm run build
~~~

The build command runs TypeScript compilation followed by Vite production bundling.

### Docker configuration

~~~powershell
docker compose config
~~~

This validates Compose interpolation and service configuration without starting the stack.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| THREATLENS_DATA_DIR | backend/data | Generated analysis files and logs |
| THREATLENS_DATABASE_URL | unset | SQLAlchemy database URL |
| THREATLENS_DATABASE | unset | Alternate database target |
| THREATLENS_MAX_UPLOAD_BYTES | 262144000 | Maximum upload size |
| THREATLENS_ANALYZER_PATH | build/threatlens_analyzer(.exe) | Native analyzer executable |
| THREATLENS_ML_URL | http://127.0.0.1:8001 | ML service base URL |
| THREATLENS_OPENAI_MODEL | gpt-4.1-mini | Optional summary model |
| OPENAI_API_KEY | unset | Enables optional LLM summaries |
| THREATLENS_MODEL_DIR | ml/models | ML artifact directory |

The backend also reads rules from backend/rules.json and resolves the platform-appropriate analyzer executable name.

## Datasets and evaluation

The repository includes guidance for adapting flow datasets such as CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15, and local flow exports.

Before training:

- remove identifiers, addresses, timestamps, labels, and capture-specific split indicators from the feature matrix;
- ensure the label is not duplicated into a feature column;
- check for duplicate rows;
- avoid mixing related flows from the same capture across train and test without a deliberate split strategy;
- map source labels to a documented task definition;
- record class balance and preprocessing decisions.

Evaluation should report data source, split strategy, feature schema version, model configuration, and uncertainty. A single accuracy number is insufficient for an alerting system with imbalanced data and changing traffic distributions.

## Limitations

The current implementation has important boundaries:

- classic PCAP only;
- IPv4 only;
- no PCAPNG support;
- no IPv6 support;
- no VLAN-aware parsing;
- no IP fragment reassembly;
- heuristic HTTP, DNS, and TLS extraction;
- thresholds are configurable baselines, not universal truth;
- ML fallback is not a validated production detector;
- no authentication, authorization, or tenant isolation in the demonstration API;
- dashboard actions are simulation-only;
- no guarantee that encrypted traffic can be semantically classified;
- public metrics are pending until a dataset-specific evaluation is run.

A flow-level result can be useful without being complete. Missing packets, NAT, proxies, encryption, short captures, and capture placement can all change the available evidence.

## Ethics

Use ThreatLens only on captures and systems you are authorized to inspect.

Recommended practices:

- minimize capture retention and access;
- redact or restrict sensitive identifiers when possible;
- document capture source, time range, and collection purpose;
- treat alerts and anomalies as leads requiring review;
- preserve the exact evidence used for a decision;
- separate simulated recommendations from real controls;
- require human approval before any operational change;
- do not send raw packet payloads to an external model;
- document model provenance and evaluation conditions.

Read the repository ethics and threat-model documents before adapting the pipeline to real incident-response data.

## Troubleshooting

### Analyzer executable not found

Build the native target and verify the configured path:

~~~powershell
cmake --build build --config Release
Get-Item build\threatlens_analyzer.exe
~~~

If the executable is elsewhere, set THREATLENS_ANALYZER_PATH to its absolute path.

### API starts but uploads fail

Check that the file extension is .pcap or .cap, the capture is below THREATLENS_MAX_UPLOAD_BYTES, the analyzer can read the capture directly, the backend data directory is writable, and the analyzer timeout has not been exceeded.

### ML predictions are missing

Confirm the ML service is listening on the configured URL. Missing ML output is supported; the API should still produce deterministic alerts and mark model-backed uncertainty.

### Dashboard shows no live data

Confirm that the API is running on port 8000 and that the Vite proxy or Nginx upstream points to the correct host. Use explicit demo mode when reviewing the frontend without a backend.

### No alerts appear

A clean or very small capture may not cross the configured thresholds. Inspect the flow export first, then review backend/rules.json. The safe synthetic fixture tests pipeline behavior and is not expected to represent a malicious capture.

## Development notes

The project contains both the current flow-analysis path and older/full DPI targets. The flow path used by the API is the important integration boundary:

~~~text
src/flow_features.cpp
src/flow_export.cpp
src/pcap_reader.cpp
src/packet_parser.cpp
src/sni_extractor.cpp
        |
        v
threatlens_flow
        |
        v
threatlens_analyzer
        |
        v
backend/app/main.py
~~~

When changing the flow schema:

1. update the C++ record and exporters;
2. update docs/FLOW_FEATURE_SCHEMA.md;
3. update the backend reader and tests;
4. update the ML projection and schema tests;
5. update frontend assumptions;
6. rerun native, backend, ML, frontend, and Compose checks.

When changing detection logic, preserve exact evidence fields and update the alert/incident schema documentation. When changing risk weights or thresholds, record the rationale and evaluate false-positive behavior on a known fixture.

## Status and licensing

The repository does not currently present a complete public license statement in its project materials. Treat the code as an active research/demo codebase and confirm the repository licensing terms before redistribution.

ThreatLens is a functional end-to-end prototype with a deterministic baseline, optional ML enrichment, evidence persistence, and a dashboard workflow. It should be hardened, authenticated, evaluated on representative authorized data, and reviewed by incident-response practitioners before production deployment.
