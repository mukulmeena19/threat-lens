# Evaluation methodology

The evaluation harness must run four comparable modes over the same labelled flow set:
rule-only, ML-only, hybrid, and hybrid plus deterministic incident correlation. Record
precision, recall, macro/weighted F1, false-positive rate, detection latency, flow
throughput, peak memory, incident-reduction ratio, and prediction latency. Keep model,
feature-schema, dataset-adapter, compiler, and configuration versions with each run.

`ml/metrics/pending.json` intentionally contains nulls until an experiment is actually
executed. No result in this repository is invented or presented as generalisation to
live traffic.
