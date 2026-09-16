#include "flow_export.h"
#include "flow_features.h"
#include "packet_parser.h"
#include "pcap_reader.h"
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {

void usage(const char* program) {
    std::cerr << "Usage: " << program << " <pcap> [--jsonl FILE] [--csv FILE] "
                 "[--timeout SECONDS] [--max-flows COUNT]\n";
}

bool parseDouble(const std::string& text, double& value) {
    char* end = nullptr;
    value = std::strtod(text.c_str(), &end);
    return end != text.c_str() && *end == '\0';
}

bool parseSize(const std::string& text, size_t& value) {
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(text.c_str(), &end, 10);
    if (end == text.c_str() || *end != '\0') return false;
    value = static_cast<size_t>(parsed);
    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }

    std::string input = argv[1];
    std::string jsonl = "flows.jsonl";
    std::string csv = "flows.csv";
    ThreatLens::FlowTracker::Config config;

    for (int index = 2; index < argc; ++index) {
        const std::string option = argv[index];
        if (index + 1 >= argc) {
            usage(argv[0]);
            return 2;
        }
        if (option == "--jsonl") jsonl = argv[++index];
        else if (option == "--csv") csv = argv[++index];
        else if (option == "--timeout") {
            if (!parseDouble(argv[++index], config.inactivity_timeout_seconds)) {
                std::cerr << "Invalid timeout\n";
                return 2;
            }
        } else if (option == "--max-flows") {
            if (!parseSize(argv[++index], config.max_active_flows) || config.max_active_flows == 0) {
                std::cerr << "Invalid max flow count\n";
                return 2;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    PacketAnalyzer::PcapReader reader;
    if (!reader.open(input)) return 1;
    ThreatLens::FlowTracker tracker(config);
    PacketAnalyzer::RawPacket raw;
    PacketAnalyzer::ParsedPacket parsed;
    std::vector<ThreatLens::FlowRecord> completed;
    size_t packet_count = 0;
    size_t parsed_count = 0;
    size_t parse_errors = 0;

    while (reader.readNextPacket(raw)) {
        ++packet_count;
        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            ++parse_errors;
            continue;
        }
        ++parsed_count;
        auto expired = tracker.ingest(parsed, raw.data.size());
        completed.insert(completed.end(),
                         std::make_move_iterator(expired.begin()),
                         std::make_move_iterator(expired.end()));
    }
    auto remaining = tracker.flush();
    completed.insert(completed.end(),
                     std::make_move_iterator(remaining.begin()),
                     std::make_move_iterator(remaining.end()));

    if (!ThreatLens::writeFlowJsonLines(completed, jsonl) ||
        !ThreatLens::writeFlowCsv(completed, csv)) {
        std::cerr << "Could not write flow exports\n";
        return 1;
    }

    std::cout << "ThreatLens flow analysis complete\n"
              << "  Packets read: " << packet_count << "\n"
              << "  Packets parsed: " << parsed_count << "\n"
              << "  Parse errors: " << parse_errors << "\n"
              << "  Completed flows: " << completed.size() << "\n"
              << "  JSONL: " << jsonl << "\n"
              << "  CSV: " << csv << "\n";
    return 0;
}
