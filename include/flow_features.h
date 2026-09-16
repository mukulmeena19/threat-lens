#ifndef THREATLENS_FLOW_FEATURES_H
#define THREATLENS_FLOW_FEATURES_H

#include "packet_parser.h"
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>
#include <string>
#include <unordered_map>
#include <vector>

namespace ThreatLens {

constexpr const char* FLOW_SCHEMA_VERSION = "1.0";

struct FlowEndpoint {
    uint32_t ip = 0;
    uint16_t port = 0;

    bool operator==(const FlowEndpoint& other) const {
        return ip == other.ip && port == other.port;
    }
    bool operator<(const FlowEndpoint& other) const {
        return ip < other.ip || (ip == other.ip && port < other.port);
    }
};

struct CanonicalFlowKey {
    uint8_t protocol = 0;
    FlowEndpoint endpoint_a;
    FlowEndpoint endpoint_b;

    static CanonicalFlowKey fromPacket(uint8_t protocol, uint32_t src_ip,
                                       uint16_t src_port, uint32_t dst_ip,
                                       uint16_t dst_port);

    bool operator==(const CanonicalFlowKey& other) const {
        return protocol == other.protocol && endpoint_a == other.endpoint_a &&
               endpoint_b == other.endpoint_b;
    }
};

struct CanonicalFlowKeyHash {
    size_t operator()(const CanonicalFlowKey& key) const;
};

struct FlowRecord {
    std::string schema_version = FLOW_SCHEMA_VERSION;
    std::string flow_id;

    // The source/destination direction is the direction of the first packet.
    std::string source_ip;
    std::string destination_ip;
    uint16_t source_port = 0;
    uint16_t destination_port = 0;
    uint8_t protocol = 0;

    uint32_t start_ts_sec = 0;
    uint32_t start_ts_usec = 0;
    uint32_t end_ts_sec = 0;
    uint32_t end_ts_usec = 0;
    double duration_seconds = 0.0;

    uint64_t forward_packets = 0;
    uint64_t backward_packets = 0;
    uint64_t forward_bytes = 0;
    uint64_t backward_bytes = 0;
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;

    double packet_length_min = 0.0;
    double packet_length_max = 0.0;
    double packet_length_mean = 0.0;
    double packet_length_stddev = 0.0;
    double packets_per_second = 0.0;
    double bytes_per_second = 0.0;

    uint64_t inter_arrival_count = 0;
    double inter_arrival_min = 0.0;
    double inter_arrival_max = 0.0;
    double inter_arrival_mean = 0.0;
    double inter_arrival_stddev = 0.0;

    uint64_t tcp_syn_count = 0;
    uint64_t tcp_ack_count = 0;
    uint64_t tcp_fin_count = 0;
    uint64_t tcp_rst_count = 0;

    uint64_t dns_query_count = 0;
    std::vector<std::string> queried_domains;
    std::vector<std::string> http_hosts;
    std::vector<std::string> tls_sni_values;

    double upload_to_download_ratio = 0.0;
    std::string flow_state = "active";

    // Reserved for later rule/ML phases. These remain deterministic zeroes in
    // milestone one and make the export schema forward-compatible.
    double final_risk_score = 0.0;
    std::string severity = "informational";
    double rule_contribution = 0.0;
    double classifier_contribution = 0.0;
    double anomaly_contribution = 0.0;

    // Streaming accumulators. They are intentionally not exported.
    double packet_length_m2 = 0.0;
    double inter_arrival_m2 = 0.0;
    uint32_t previous_ts_sec = 0;
    uint32_t previous_ts_usec = 0;
    bool has_previous_timestamp = false;
};

class FlowTracker {
public:
    struct Config {
        double inactivity_timeout_seconds = 30.0;
        size_t max_active_flows = 100000;
    };

    FlowTracker();
    explicit FlowTracker(const Config& config);

    // Returns flows completed by inactivity or bounded-memory eviction.
    std::vector<FlowRecord> ingest(const PacketAnalyzer::ParsedPacket& packet,
                                   size_t captured_bytes);

    // Completes all remaining flows at end of capture.
    std::vector<FlowRecord> flush();

    size_t activeFlowCount() const { return flows_.size(); }

    static bool parseIPv4Address(const std::string& text, uint32_t& value);

private:
    using FlowMap = std::unordered_map<CanonicalFlowKey, FlowRecord,
                                       CanonicalFlowKeyHash>;

    Config config_;
    FlowMap flows_;
    uint64_t next_flow_id_ = 1;

    static double timestampSeconds(uint32_t sec, uint32_t usec);
    static void addUnique(std::vector<std::string>& values,
                          const std::string& value);
    static void updateMoments(double value, uint64_t count, double& mean,
                              double& m2);
    static void finalize(FlowRecord& flow, const std::string& state);
    void expire(uint32_t sec, uint32_t usec, std::vector<FlowRecord>& completed);
    void evictOldest(std::vector<FlowRecord>& completed);
};

} // namespace ThreatLens

#endif // THREATLENS_FLOW_FEATURES_H
