# ThreatLens phased implementation plan

The work is intentionally staged so each phase builds and tests before the next one
begins.

1. **Completed milestone one:** repository inspection, baseline workflow, canonical
   bidirectional flows, statistical/protocol features, timeout and memory bounds,
   versioned JSONL/CSV export, unit tests, README, and safe synthetic-PCAP demo.
2. **Completed rule detection:** configurable rule interface and tests for scans, SYN floods,
   failed connections, DNS frequency, upload ratio, and blocked entities.
3. **Completed ML feature/training pipeline:** strict schema, dataset adapters, leakage checks,
   reproducible Random Forest and Isolation Forest training/evaluation.
4. **Completed inference service:** typed FastAPI health/model/predict endpoints and truthful
   feature explanations.
5. **Completed hybrid risk:** normalized configurable rule/classifier/anomaly contributions with
   explicit uncertainty and documented thresholds.
6. **Completed incident correlation:** deterministic temporal/entity/category grouping and MITRE
   mappings before any learned correlation is considered.
7. **Completed backend/persistence:** portable SQL repository, safe upload/job handling, REST
   endpoints, and progress polling.
8. **Completed SOC dashboard:** React/TypeScript traffic, flow, alert, incident, evidence, and
   model views with distinct evidence provenance and separate demo mode.
9. **Completed evidence-grounded summaries:** structured-evidence prompt boundary plus a
   deterministic template fallback when no LLM key is configured.
10. **Completed approval-based simulation:** audit-logged, explicit analyst approval for simulated
    block/isolation/firewall suggestions.

## Baseline architecture and technical debt

The existing engine is useful and remains independent, but its threaded headers assume
working standard-library threading support and several extractor paths still have
known abbreviated/heuristic parsing. The flow milestone avoids a rewrite and adds a
single-threaded, testable seam above the existing parser. Later integration should
address parser completeness, PCAP error reporting, and shared structured logging.

## Evaluation policy

Rule-only, ML-only, hybrid, and correlated-hybrid results will be measured only after
those phases have executable experiments. Until then, all performance and detection
metrics are **pending**; no public-dataset score is treated as live-traffic
generalisation evidence.
