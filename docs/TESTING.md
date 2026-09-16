# Testing guide

Native workflow:

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

`flow_tests` covers canonical forward/reverse identity, distinct five-tuples,
TCP-flag counts, durations/rates, timeout expiration, maximum active flows, malformed
packets, empty captures, HTTP Host and DNS extraction, and JSONL/CSV serialization.

The safe demonstration workflow is:

```powershell
build\threatlens_analyzer.exe test_dpi.pcap --jsonl build\flows.jsonl --csv build\flows.csv
```

The expected current demo summary is 77 packets parsed, 0 packet parse errors, and 27
completed flows. These are properties of the checked-in synthetic fixture, not attack
detection results.
