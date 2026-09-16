# Known limitations

The C++ reader currently handles classic PCAP and IPv4; PCAPNG, IPv6, VLAN-aware
decoding, fragment reassembly, TCP stream reassembly, encrypted payload inspection,
and packet-loss correction are future work. Existing protocol extractors are
heuristics. Rule thresholds are configurable but the initial correlation is a
baseline, not a probabilistic campaign model. The ML service requires its optional
Python dependencies for trained models and falls back to a labelled heuristic when no
model exists. The dashboard is a local SOC demonstrator and has no authentication or
multi-tenant isolation. Response actions are simulation-only.
