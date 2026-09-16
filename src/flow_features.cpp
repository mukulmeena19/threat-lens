#include "flow_features.h"
#include "sni_extractor.h"
#include <algorithm>
#include <cmath>
#include <iomanip>
#include <limits>
#include <sstream>

namespace ThreatLens {

CanonicalFlowKey CanonicalFlowKey::fromPacket(uint8_t protocol, uint32_t src_ip,
                                               uint16_t src_port,
                                               uint32_t dst_ip,
                                               uint16_t dst_port) {
    FlowEndpoint source{src_ip, src_port};
    FlowEndpoint destination{dst_ip, dst_port};
    if (destination < source) {
        std::swap(source, destination);
    }
    return {protocol, source, destination};
}

size_t CanonicalFlowKeyHash::operator()(const CanonicalFlowKey& key) const {
    size_t h = std::hash<uint8_t>{}(key.protocol);
    h ^= std::hash<uint32_t>{}(key.endpoint_a.ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= std::hash<uint16_t>{}(key.endpoint_a.port) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= std::hash<uint32_t>{}(key.endpoint_b.ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= std::hash<uint16_t>{}(key.endpoint_b.port) + 0x9e3779b9 + (h << 6) + (h >> 2);
    return h;
}

FlowTracker::FlowTracker() : FlowTracker(Config{}) {}

FlowTracker::FlowTracker(const Config& config) : config_(config) {
    if (config_.max_active_flows == 0) {
        config_.max_active_flows = 1;
    }
    if (config_.inactivity_timeout_seconds < 0.0) {
        config_.inactivity_timeout_seconds = 0.0;
    }
}

double FlowTracker::timestampSeconds(uint32_t sec, uint32_t usec) {
    return static_cast<double>(sec) + static_cast<double>(usec) / 1000000.0;
}

bool FlowTracker::parseIPv4Address(const std::string& text, uint32_t& value) {
    std::istringstream input(text);
    uint32_t octets[4] = {};
    char dot = 0;
    if (!(input >> octets[0] >> dot) || dot != '.') return false;
    if (!(input >> octets[1] >> dot) || dot != '.') return false;
    if (!(input >> octets[2] >> dot) || dot != '.') return false;
    if (!(input >> octets[3])) return false;
    if (octets[0] > 255 || octets[1] > 255 || octets[2] > 255 || octets[3] > 255) {
        return false;
    }
    char trailing = 0;
    if (input >> trailing) return false;
    value = octets[0] | (octets[1] << 8) | (octets[2] << 16) | (octets[3] << 24);
    return true;
}

void FlowTracker::addUnique(std::vector<std::string>& values,
                            const std::string& value) {
    if (!value.empty() && std::find(values.begin(), values.end(), value) == values.end()) {
        values.push_back(value);
    }
}

void FlowTracker::updateMoments(double value, uint64_t count, double& mean,
                                double& m2) {
    const double delta = value - mean;
    mean += delta / static_cast<double>(count);
    const double delta2 = value - mean;
    m2 += delta * delta2;
}

void FlowTracker::finalize(FlowRecord& flow, const std::string& state) {
    flow.flow_state = state;
    flow.duration_seconds = timestampSeconds(flow.end_ts_sec, flow.end_ts_usec) -
                            timestampSeconds(flow.start_ts_sec, flow.start_ts_usec);
    if (flow.duration_seconds < 0.0) flow.duration_seconds = 0.0;
    if (flow.duration_seconds > 0.0) {
        flow.packets_per_second = static_cast<double>(flow.total_packets) / flow.duration_seconds;
        flow.bytes_per_second = static_cast<double>(flow.total_bytes) / flow.duration_seconds;
    }
    flow.packet_length_stddev = flow.total_packets > 0
        ? std::sqrt(flow.packet_length_m2 / static_cast<double>(flow.total_packets)) : 0.0;
    flow.inter_arrival_stddev = flow.inter_arrival_count > 0
        ? std::sqrt(flow.inter_arrival_m2 / static_cast<double>(flow.inter_arrival_count)) : 0.0;
    flow.upload_to_download_ratio = flow.backward_bytes == 0
        ? 0.0 : static_cast<double>(flow.forward_bytes) / static_cast<double>(flow.backward_bytes);
}

void FlowTracker::expire(uint32_t sec, uint32_t usec,
                         std::vector<FlowRecord>& completed) {
    if (config_.inactivity_timeout_seconds <= 0.0) return;
    const double now = timestampSeconds(sec, usec);
    for (auto it = flows_.begin(); it != flows_.end();) {
        const double last = timestampSeconds(it->second.end_ts_sec, it->second.end_ts_usec);
        if (now >= last && now - last > config_.inactivity_timeout_seconds) {
            finalize(it->second, "timeout");
            completed.push_back(std::move(it->second));
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

void FlowTracker::evictOldest(std::vector<FlowRecord>& completed) {
    if (flows_.empty()) return;
    auto oldest = flows_.begin();
    double oldest_time = timestampSeconds(oldest->second.end_ts_sec,
                                          oldest->second.end_ts_usec);
    for (auto it = std::next(flows_.begin()); it != flows_.end(); ++it) {
        const double current = timestampSeconds(it->second.end_ts_sec, it->second.end_ts_usec);
        if (current < oldest_time) {
            oldest = it;
            oldest_time = current;
        }
    }
    finalize(oldest->second, "evicted");
    completed.push_back(std::move(oldest->second));
    flows_.erase(oldest);
}

std::vector<FlowRecord> FlowTracker::ingest(const PacketAnalyzer::ParsedPacket& packet,
                                            size_t captured_bytes) {
    std::vector<FlowRecord> completed;
    if (!packet.has_ip) return completed;

    uint32_t source_ip = 0;
    uint32_t destination_ip = 0;
    if (!parseIPv4Address(packet.src_ip, source_ip) ||
        !parseIPv4Address(packet.dest_ip, destination_ip)) {
        return completed;
    }

    const uint16_t source_port = (packet.has_tcp || packet.has_udp) ? packet.src_port : 0;
    const uint16_t destination_port = (packet.has_tcp || packet.has_udp) ? packet.dest_port : 0;
    const CanonicalFlowKey key = CanonicalFlowKey::fromPacket(
        packet.protocol, source_ip, source_port, destination_ip, destination_port);
    expire(packet.timestamp_sec, packet.timestamp_usec, completed);

    auto found = flows_.find(key);
    if (found == flows_.end()) {
        while (flows_.size() >= config_.max_active_flows) {
            evictOldest(completed);
        }
        FlowRecord flow;
        flow.flow_id = "flow-" + [&] {
            std::ostringstream id;
            id << std::setw(6) << std::setfill('0') << next_flow_id_++;
            return id.str();
        }();
        flow.source_ip = packet.src_ip;
        flow.destination_ip = packet.dest_ip;
        flow.source_port = source_port;
        flow.destination_port = destination_port;
        flow.protocol = packet.protocol;
        flow.start_ts_sec = packet.timestamp_sec;
        flow.start_ts_usec = packet.timestamp_usec;
        flow.end_ts_sec = packet.timestamp_sec;
        flow.end_ts_usec = packet.timestamp_usec;
        found = flows_.emplace(key, std::move(flow)).first;
    }

    FlowRecord& flow = found->second;
    const bool forward = packet.src_ip == flow.source_ip &&
                         packet.dest_ip == flow.destination_ip &&
                         source_port == flow.source_port &&
                         destination_port == flow.destination_port;
    const double packet_length = static_cast<double>(captured_bytes);
    flow.end_ts_sec = packet.timestamp_sec;
    flow.end_ts_usec = packet.timestamp_usec;
    ++flow.total_packets;
    flow.total_bytes += captured_bytes;
    if (forward) {
        ++flow.forward_packets;
        flow.forward_bytes += captured_bytes;
    } else {
        ++flow.backward_packets;
        flow.backward_bytes += captured_bytes;
    }

    if (flow.total_packets == 1) {
        flow.packet_length_min = packet_length;
        flow.packet_length_max = packet_length;
    } else {
        flow.packet_length_min = std::min(flow.packet_length_min, packet_length);
        flow.packet_length_max = std::max(flow.packet_length_max, packet_length);
    }
    updateMoments(packet_length, flow.total_packets, flow.packet_length_mean,
                  flow.packet_length_m2);

    const double current_time = timestampSeconds(packet.timestamp_sec, packet.timestamp_usec);
    if (flow.has_previous_timestamp) {
        const double previous_time = timestampSeconds(flow.previous_ts_sec, flow.previous_ts_usec);
        if (current_time >= previous_time) {
            const double inter_arrival = current_time - previous_time;
            ++flow.inter_arrival_count;
            if (flow.inter_arrival_count == 1) {
                flow.inter_arrival_min = inter_arrival;
                flow.inter_arrival_max = inter_arrival;
            } else {
                flow.inter_arrival_min = std::min(flow.inter_arrival_min, inter_arrival);
                flow.inter_arrival_max = std::max(flow.inter_arrival_max, inter_arrival);
            }
            updateMoments(inter_arrival, flow.inter_arrival_count,
                          flow.inter_arrival_mean, flow.inter_arrival_m2);
        }
    }
    flow.previous_ts_sec = packet.timestamp_sec;
    flow.previous_ts_usec = packet.timestamp_usec;
    flow.has_previous_timestamp = true;

    if (packet.has_tcp) {
        if (packet.tcp_flags & PacketAnalyzer::TCPFlags::SYN) ++flow.tcp_syn_count;
        if (packet.tcp_flags & PacketAnalyzer::TCPFlags::ACK) ++flow.tcp_ack_count;
        if (packet.tcp_flags & PacketAnalyzer::TCPFlags::FIN) ++flow.tcp_fin_count;
        if (packet.tcp_flags & PacketAnalyzer::TCPFlags::RST) ++flow.tcp_rst_count;
        if (packet.tcp_flags & PacketAnalyzer::TCPFlags::RST) {
            flow.flow_state = "closed";
        } else if (packet.tcp_flags & PacketAnalyzer::TCPFlags::FIN) {
            flow.flow_state = "closed";
        } else if (packet.tcp_flags & PacketAnalyzer::TCPFlags::ACK) {
            flow.flow_state = "established";
        } else if (packet.tcp_flags & PacketAnalyzer::TCPFlags::SYN) {
            flow.flow_state = "handshake";
        }
    }

    if (packet.payload_data != nullptr && packet.payload_length > 0) {
        // Gate heuristic extractors by protocol/port so arbitrary encrypted bytes
        // cannot be misclassified as DNS or HTTP metadata.
        if (packet.has_udp && (source_port == 53 || destination_port == 53)) {
            if (auto domain = DPI::DNSExtractor::extractQuery(packet.payload_data, packet.payload_length)) {
                ++flow.dns_query_count;
                addUnique(flow.queried_domains, *domain);
            }
        }
        if (packet.has_tcp && (source_port == 80 || destination_port == 80)) {
            if (auto host = DPI::HTTPHostExtractor::extract(packet.payload_data, packet.payload_length)) {
                addUnique(flow.http_hosts, *host);
            }
        }
        if (packet.has_tcp && (source_port == 443 || destination_port == 443)) {
            if (auto sni = DPI::SNIExtractor::extract(packet.payload_data, packet.payload_length)) {
                addUnique(flow.tls_sni_values, *sni);
            }
        }
    }

    return completed;
}

std::vector<FlowRecord> FlowTracker::flush() {
    std::vector<FlowRecord> completed;
    completed.reserve(flows_.size());
    for (auto& entry : flows_) {
        const std::string state = entry.second.flow_state == "closed"
            ? "closed" : "completed";
        finalize(entry.second, state);
        completed.push_back(std::move(entry.second));
    }
    flows_.clear();
    std::sort(completed.begin(), completed.end(),
              [](const FlowRecord& left, const FlowRecord& right) {
                  return left.flow_id < right.flow_id;
              });
    return completed;
}

} // namespace ThreatLens
