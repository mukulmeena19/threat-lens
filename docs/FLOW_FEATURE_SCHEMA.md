# Flow feature schema v1.0

One JSON object or CSV row represents one completed IPv4 flow. A flow key contains the
protocol and two endpoint pairs. Endpoint ordering is canonical for identity, while
the record's source/destination direction is the first packet direction.

The schema includes:

- identity: `schema_version`, `flow_id`, source/destination IP and port, `protocol`;
- time: start/end seconds and microseconds, `duration_seconds`;
- volume: forward/backward/total packets and bytes;
- statistics: packet-length min/max/mean/stddev, packet and byte rates, and inter-
  arrival count/min/max/mean/stddev;
- TCP flags: SYN, ACK, FIN, and RST counts;
- protocol observations: DNS query count and unique queried domains, unique HTTP hosts,
  and unique TLS SNI values;
- state: upload-to-download ratio and `flow_state`;
- reserved future fields: final risk score, severity, and rule/classifier/anomaly
  contributions, all zero/informational until later detection phases.

The exporter writes escaped strings and finite numeric values. A flow with no backward
bytes reports ratio `0.0` rather than an infinity/NaN that would make downstream JSON
invalid. Byte features use captured lengths from the PCAP.
