# Threat model

ThreatLens is an offline-first defensive investigation tool. It accepts untrusted
classic PCAP uploads and flow records, so malformed lengths, decompression bombs,
path traversal, oversized uploads, hostile strings, and resource exhaustion are in
scope. The API treats uploads as data and invokes the analyzer with an argument list,
never a shell command. Filenames are reduced to a basename and storage names are
server-generated.

The trust boundary is: analyst/browser -> FastAPI -> C++ analyzer and ML service ->
stored evidence -> analyst dashboard. The LLM summary boundary receives selected,
structured incident evidence only. It cannot update labels, call response actions, or
access raw payloads. Simulated actions are audit records and do not alter host
firewalls. Remaining risks include denial of service from very large valid captures,
PCAP parser bugs, compromised model artifacts, and analyst over-trust in public-dataset
performance; deployment should use authentication, quotas, TLS, and isolated workers.
