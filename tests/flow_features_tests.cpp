#include "flow_export.h"
#include "flow_features.h"
#include "packet_parser.h"
#include "pcap_reader.h"
#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using PacketAnalyzer::ParsedPacket;
using ThreatLens::FlowRecord;
using ThreatLens::FlowTracker;

namespace {

ParsedPacket packet(uint32_t sec, uint32_t usec, const char* source, uint16_t source_port,
                   const char* destination, uint16_t destination_port, uint8_t flags,
                   bool tcp = true) {
    ParsedPacket result;
    result.timestamp_sec = sec;
    result.timestamp_usec = usec;
    result.has_ip = true;
    result.src_ip = source;
    result.dest_ip = destination;
    result.protocol = tcp ? PacketAnalyzer::Protocol::TCP : PacketAnalyzer::Protocol::UDP;
    result.has_tcp = tcp;
    result.has_udp = !tcp;
    result.src_port = source_port;
    result.dest_port = destination_port;
    result.tcp_flags = flags;
    return result;
}

void observe(FlowTracker& tracker, ParsedPacket value, size_t bytes) {
    auto completed = tracker.ingest(value, bytes);
    assert(completed.empty());
}

void testBidirectionalAndFeatures() {
    FlowTracker tracker;
    observe(tracker, packet(100, 0, "10.0.0.1", 1234, "10.0.0.2", 80,
                            PacketAnalyzer::TCPFlags::SYN), 60);
    observe(tracker, packet(100, 500000, "10.0.0.2", 80, "10.0.0.1", 1234,
                            PacketAnalyzer::TCPFlags::SYN | PacketAnalyzer::TCPFlags::ACK), 60);
    observe(tracker, packet(101, 0, "10.0.0.1", 1234, "10.0.0.2", 80,
                            PacketAnalyzer::TCPFlags::ACK), 52);
    observe(tracker, packet(102, 0, "10.0.0.1", 1234, "10.0.0.2", 80,
                            PacketAnalyzer::TCPFlags::FIN | PacketAnalyzer::TCPFlags::ACK), 52);

    const std::vector<FlowRecord> flows = tracker.flush();
    assert(flows.size() == 1);
    const FlowRecord& flow = flows.front();
    assert(flow.flow_id == "flow-000001");
    assert(flow.forward_packets == 3 && flow.backward_packets == 1);
    assert(flow.forward_bytes == 164 && flow.backward_bytes == 60);
    assert(flow.total_packets == 4 && flow.total_bytes == 224);
    assert(flow.tcp_syn_count == 2 && flow.tcp_ack_count == 3);
    assert(flow.tcp_fin_count == 1 && flow.tcp_rst_count == 0);
    assert(std::abs(flow.duration_seconds - 2.0) < 0.000001);
    assert(std::abs(flow.packets_per_second - 2.0) < 0.000001);
    assert(std::abs(flow.upload_to_download_ratio - (164.0 / 60.0)) < 0.000001);
    assert(flow.flow_state == "closed");
}

void testCanonicalKeyAndSeparateFiveTuples() {
    const auto forward = ThreatLens::CanonicalFlowKey::fromPacket(
        PacketAnalyzer::Protocol::TCP, 1, 1000, 2, 80);
    const auto reverse = ThreatLens::CanonicalFlowKey::fromPacket(
        PacketAnalyzer::Protocol::TCP, 2, 80, 1, 1000);
    const auto different = ThreatLens::CanonicalFlowKey::fromPacket(
        PacketAnalyzer::Protocol::TCP, 2, 80, 1, 1001);
    assert(forward == reverse);
    assert(!(forward == different));

    FlowTracker tracker;
    observe(tracker, packet(1, 0, "10.0.0.1", 1000, "10.0.0.2", 80, 0), 50);
    observe(tracker, packet(1, 1, "10.0.0.2", 80, "10.0.0.1", 1000, 0), 50);
    observe(tracker, packet(1, 2, "10.0.0.1", 1001, "10.0.0.2", 80, 0), 50);
    assert(tracker.flush().size() == 2);
}

void testTimeoutAndBoundedMemory() {
    FlowTracker::Config config;
    config.inactivity_timeout_seconds = 1.0;
    config.max_active_flows = 1;
    FlowTracker tracker(config);
    observe(tracker, packet(1, 0, "10.0.0.1", 1000, "10.0.0.2", 80, 0), 50);
    auto timed_out = tracker.ingest(packet(3, 0, "10.0.0.3", 1000, "10.0.0.4", 80, 0), 50);
    assert(timed_out.size() == 1);
    assert(timed_out.front().flow_state == "timeout");
    assert(tracker.activeFlowCount() == 1);
}

void testMalformedAndEmptyCapture() {
    PacketAnalyzer::RawPacket malformed;
    malformed.data.resize(5, 0);
    ParsedPacket parsed;
    assert(!PacketAnalyzer::PacketParser::parse(malformed, parsed));

    const std::string path = "threatlens_empty_test.pcap";
    { std::ofstream output(path, std::ios::binary); }
    PacketAnalyzer::PcapReader reader;
    assert(!reader.open(path));
    std::remove(path.c_str());
}

void testExports() {
    FlowTracker tracker;
    observe(tracker, packet(1, 0, "192.168.1.10", 54321, "8.8.8.8", 53, 0, false), 70);
    const auto flows = tracker.flush();
    const std::string json_path = "threatlens_flow_test.jsonl";
    const std::string csv_path = "threatlens_flow_test.csv";
    assert(ThreatLens::writeFlowJsonLines(flows, json_path));
    assert(ThreatLens::writeFlowCsv(flows, csv_path));
    std::ifstream json(json_path);
    std::string json_text((std::istreambuf_iterator<char>(json)), std::istreambuf_iterator<char>());
    assert(json_text.find("\"schema_version\":\"1.0\"") != std::string::npos);
    assert(json_text.find("\"source_ip\":\"192.168.1.10\"") != std::string::npos);
    assert(json_text.find("\"source_port\":54321") != std::string::npos);
    std::ifstream csv(csv_path);
    std::string csv_text((std::istreambuf_iterator<char>(csv)), std::istreambuf_iterator<char>());
    assert(csv_text.find("schema_version,flow_id") == 0);
    assert(csv_text.find("192.168.1.10") != std::string::npos);
    json.close();
    csv.close();
    std::remove(json_path.c_str());
    std::remove(csv_path.c_str());
}

void testProtocolFeatures() {
    FlowTracker tracker;
    auto http = packet(1, 0, "192.168.1.10", 50000, "192.168.1.20", 80, 0);
    const std::string http_payload = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    http.payload_data = reinterpret_cast<const uint8_t*>(http_payload.data());
    http.payload_length = http_payload.size();
    observe(tracker, http, 100);

    auto dns = packet(2, 0, "192.168.1.10", 50001, "8.8.8.8", 53, 0, false);
    const std::vector<uint8_t> dns_payload = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'w', 'w', 'w', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x04, 't', 'e', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    dns.payload_data = dns_payload.data();
    dns.payload_length = dns_payload.size();
    observe(tracker, dns, 80);

    const auto flows = tracker.flush();
    assert(flows.size() == 2);
    const auto http_flow = std::find_if(flows.begin(), flows.end(), [](const FlowRecord& flow) {
        return flow.destination_port == 80;
    });
    assert(http_flow != flows.end());
    assert(http_flow->http_hosts.size() == 1 && http_flow->http_hosts.front() == "example.test");
    const auto dns_flow = std::find_if(flows.begin(), flows.end(), [](const FlowRecord& flow) {
        return flow.destination_port == 53;
    });
    assert(dns_flow != flows.end());
    assert(dns_flow->dns_query_count == 1);
    assert(dns_flow->queried_domains.front() == "www.example.test");
}

} // namespace

int main() {
    testBidirectionalAndFeatures();
    testCanonicalKeyAndSeparateFiveTuples();
    testTimeoutAndBoundedMemory();
    testMalformedAndEmptyCapture();
    testExports();
    testProtocolFeatures();
    return 0;
}
