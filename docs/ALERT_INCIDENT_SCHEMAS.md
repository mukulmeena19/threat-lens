# Alert and incident schemas

Alerts contain `alert_id`, `timestamp`, `rule_id`, `rule_name`, `severity`, `confidence`,
source/destination, `related_flow_ids`, description, structured exact `evidence`,
`mitre_technique`, and `detector_version`. The evidence object stores counts, ports,
domains, or ratios used by the rule; it is not a generated explanation.

Incidents contain `incident_id`, title, status, first/last observed timestamps,
severity, associated alert/flow IDs, source and target entities, sorted timeline,
MITRE mappings, evidence, recommended defensive actions, analyst notes, summary, and
approval status. Correlation is deterministic: shared entities plus time proximity or
shared technique. The summary is an additional provenance class and cannot change the
severity or alert association.
