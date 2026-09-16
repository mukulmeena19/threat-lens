# ThreatLens architecture

## Current architecture before milestone one

The repository began as a C++17 offline packet/DPI project. `PcapReader` reads classic
PCAP files, `PacketParser` decodes Ethernet/IPv4/TCP/UDP headers, and the extractor
classes inspect HTTP Host, DNS query, and TLS ClientHello/SNI data. The `DPIEngine`
composition adds load balancing, fast-path processing, connection tracking, and
rule-based block decisions. Several educational and multithreaded CLIs are retained.

There was no flow feature export layer or automated test target before this milestone.
The full threaded targets also depend on a compiler with working C++ thread support;
the available MinGW toolchain lacks that support, while the packet CLI compiles.

## Milestone-one architecture

```text
PCAP -> PcapReader -> PacketParser -> FlowTracker -> FlowRecord
                                      |              |
                                      +-> existing   +-> JSONL / CSV
                                          HTTP/DNS/TLS extractors
```

`FlowTracker` builds a canonical key from protocol and two sorted `(IPv4, port)`
endpoints. The first packet establishes the human-facing source/destination
direction; reverse packets update backward counters in the same record. Welford-style
streaming moments avoid retaining packet history. Inactivity expiration and a maximum
active-flow count prevent unbounded memory use.

## Target architecture after later phases

```text
C++ packet/flow engine -> versioned flow records -> Python ML service
          |                                      |
          +-> deterministic alerts --------------+
                                                 v
                                       FastAPI API + persistence
                                                 v
                                       React/TypeScript SOC UI
```

Later phases will add deterministic rules, a separately versioned Python feature/model
pipeline, typed ML inference, hybrid risk scoring, incident correlation, evidence-
grounded summaries, and approval-gated response simulation. The LLM will explain
structured evidence only; it will not decide whether an attack occurred or take an
action.

## Reused components

- `include/pcap_reader.h` and `src/pcap_reader.cpp`: bounded classic-PCAP input.
- `include/packet_parser.h` and `src/packet_parser.cpp`: defensive packet decoding.
- `include/sni_extractor.h` and `src/sni_extractor.cpp`: HTTP, DNS, TLS/SNI extraction.
- Existing `DPI` connection/rule classes and CLIs: preserved for compatibility.

## New or modified files

- `include/flow_features.h`, `src/flow_features.cpp`: canonical keys, records, tracker,
  timeout and streaming feature calculations.
- `include/flow_export.h`, `src/flow_export.cpp`: dependency-free JSONL and CSV writers.
- `src/threatlens_analyzer.cpp`: standalone milestone CLI.
- `tests/flow_features_tests.cpp`: unit coverage for identity, features, limits, input,
  protocol extraction, and exports.
- `CMakeLists.txt`: flow library, CLI, and CTest target.
- `README.md`, `docs/*`: usage, schema, architecture, plan, and testing documentation.

## Dependencies, risks, and assumptions

The flow layer adds no third-party dependency. It uses the existing C++17 standard
library and deliberately avoids introducing a JSON library for this small stable
export contract. The source orientation is the first observed packet direction;
`forward` therefore means source-to-destination for that record. Captured packet
lengths, rather than original wire lengths, are used for byte features. IPv6 and
fragment reassembly are not yet implemented. The existing reader supports classic
PCAP, not PCAPNG.
