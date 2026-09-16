# B.Tech demonstration guide

1. Build the C++ analyzer and run the flow tests.
2. Analyze the checked-in `test_dpi.pcap` and show the 27 flow records in both export
   formats, including TLS SNI, HTTP Host, DNS, directional counters, and rates.
3. Start the API and dashboard, upload the PCAP, and poll the analysis status.
4. Show alert provenance, incident evidence, MITRE mappings, risk components, and the
   deterministic summary. If the rules produce no alerts on this benign fixture, say
   so; do not fabricate an attack.
5. Use a separately labelled safe synthetic flow fixture to demonstrate thresholds and
   approval-gated simulation. Approve only a simulated action and show the audit record.
6. Report ML metrics as pending until a documented dataset experiment is executed.
