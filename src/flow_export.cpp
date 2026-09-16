#include "flow_export.h"
#include <fstream>
#include <iomanip>
#include <sstream>

namespace ThreatLens {
namespace {

std::string jsonEscape(const std::string& value) {
    std::ostringstream out;
    for (unsigned char character : value) {
        switch (character) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (character < 0x20 || character >= 0x7f) {
                    out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(character) << std::dec;
                } else {
                    out << character;
                }
        }
    }
    return out.str();
}

std::string join(const std::vector<std::string>& values) {
    std::ostringstream out;
    for (size_t index = 0; index < values.size(); ++index) {
        if (index != 0) out << ';';
        out << values[index];
    }
    return out.str();
}

std::string csvEscape(const std::string& value) {
    if (value.find_first_of(",\"\n\r") == std::string::npos) return value;
    std::string escaped = "\"";
    for (char character : value) {
        if (character == '"') escaped += "\"\"";
        else escaped += character;
    }
    return escaped + '"';
}

template <typename T>
void field(std::ostringstream& out, const char* name, const T& value, bool& first) {
    if (!first) out << ',';
    first = false;
    out << '"' << name << "\":" << value;
}

void stringField(std::ostringstream& out, const char* name, const std::string& value,
                 bool& first) {
    if (!first) out << ',';
    first = false;
    out << '"' << name << "\":\"" << jsonEscape(value) << "\"";
}

void arrayField(std::ostringstream& out, const char* name,
                const std::vector<std::string>& values, bool& first) {
    if (!first) out << ',';
    first = false;
    out << '"' << name << "\":[";
    for (size_t index = 0; index < values.size(); ++index) {
        if (index != 0) out << ',';
        out << '"' << jsonEscape(values[index]) << '"';
    }
    out << ']';
}

std::string toJson(const FlowRecord& flow) {
    std::ostringstream out;
    out << std::setprecision(12) << '{';
    bool first = true;
    stringField(out, "schema_version", flow.schema_version, first);
    stringField(out, "flow_id", flow.flow_id, first);
    stringField(out, "source_ip", flow.source_ip, first);
    stringField(out, "destination_ip", flow.destination_ip, first);
    field(out, "source_port", flow.source_port, first);
    field(out, "destination_port", flow.destination_port, first);
    field(out, "protocol", static_cast<int>(flow.protocol), first);
    field(out, "start_ts_sec", flow.start_ts_sec, first);
    field(out, "start_ts_usec", flow.start_ts_usec, first);
    field(out, "end_ts_sec", flow.end_ts_sec, first);
    field(out, "end_ts_usec", flow.end_ts_usec, first);
    field(out, "duration_seconds", flow.duration_seconds, first);
    field(out, "forward_packets", flow.forward_packets, first);
    field(out, "backward_packets", flow.backward_packets, first);
    field(out, "forward_bytes", flow.forward_bytes, first);
    field(out, "backward_bytes", flow.backward_bytes, first);
    field(out, "total_packets", flow.total_packets, first);
    field(out, "total_bytes", flow.total_bytes, first);
    field(out, "packet_length_min", flow.packet_length_min, first);
    field(out, "packet_length_max", flow.packet_length_max, first);
    field(out, "packet_length_mean", flow.packet_length_mean, first);
    field(out, "packet_length_stddev", flow.packet_length_stddev, first);
    field(out, "packets_per_second", flow.packets_per_second, first);
    field(out, "bytes_per_second", flow.bytes_per_second, first);
    field(out, "inter_arrival_count", flow.inter_arrival_count, first);
    field(out, "inter_arrival_min", flow.inter_arrival_min, first);
    field(out, "inter_arrival_max", flow.inter_arrival_max, first);
    field(out, "inter_arrival_mean", flow.inter_arrival_mean, first);
    field(out, "inter_arrival_stddev", flow.inter_arrival_stddev, first);
    field(out, "tcp_syn_count", flow.tcp_syn_count, first);
    field(out, "tcp_ack_count", flow.tcp_ack_count, first);
    field(out, "tcp_fin_count", flow.tcp_fin_count, first);
    field(out, "tcp_rst_count", flow.tcp_rst_count, first);
    field(out, "dns_query_count", flow.dns_query_count, first);
    arrayField(out, "queried_domains", flow.queried_domains, first);
    arrayField(out, "http_hosts", flow.http_hosts, first);
    arrayField(out, "tls_sni_values", flow.tls_sni_values, first);
    field(out, "upload_to_download_ratio", flow.upload_to_download_ratio, first);
    stringField(out, "flow_state", flow.flow_state, first);
    field(out, "final_risk_score", flow.final_risk_score, first);
    stringField(out, "severity", flow.severity, first);
    field(out, "rule_contribution", flow.rule_contribution, first);
    field(out, "classifier_contribution", flow.classifier_contribution, first);
    field(out, "anomaly_contribution", flow.anomaly_contribution, first);
    out << '}';
    return out.str();
}

} // namespace

bool writeFlowJsonLines(const std::vector<FlowRecord>& flows,
                        const std::string& filename) {
    std::ofstream output(filename, std::ios::trunc);
    if (!output.is_open()) return false;
    for (const auto& flow : flows) output << toJson(flow) << '\n';
    return output.good();
}

bool writeFlowCsv(const std::vector<FlowRecord>& flows, const std::string& filename) {
    std::ofstream output(filename, std::ios::trunc);
    if (!output.is_open()) return false;
    output << "schema_version,flow_id,source_ip,destination_ip,source_port,destination_port,protocol,"
              "start_ts_sec,start_ts_usec,end_ts_sec,end_ts_usec,duration_seconds,forward_packets,"
              "backward_packets,forward_bytes,backward_bytes,total_packets,total_bytes,packet_length_min,"
              "packet_length_max,packet_length_mean,packet_length_stddev,packets_per_second,bytes_per_second,"
              "inter_arrival_count,inter_arrival_min,inter_arrival_max,inter_arrival_mean,inter_arrival_stddev,"
              "tcp_syn_count,tcp_ack_count,tcp_fin_count,tcp_rst_count,dns_query_count,queried_domains,"
              "http_hosts,tls_sni_values,upload_to_download_ratio,flow_state,final_risk_score,severity,"
              "rule_contribution,classifier_contribution,anomaly_contribution\n";
    output << std::setprecision(12);
    for (const auto& flow : flows) {
        output << csvEscape(flow.schema_version) << ',' << csvEscape(flow.flow_id) << ','
               << csvEscape(flow.source_ip) << ',' << csvEscape(flow.destination_ip) << ','
               << flow.source_port << ',' << flow.destination_port << ',' << static_cast<int>(flow.protocol) << ','
               << flow.start_ts_sec << ',' << flow.start_ts_usec << ',' << flow.end_ts_sec << ','
               << flow.end_ts_usec << ',' << flow.duration_seconds << ',' << flow.forward_packets << ','
               << flow.backward_packets << ',' << flow.forward_bytes << ',' << flow.backward_bytes << ','
               << flow.total_packets << ',' << flow.total_bytes << ',' << flow.packet_length_min << ','
               << flow.packet_length_max << ',' << flow.packet_length_mean << ',' << flow.packet_length_stddev << ','
               << flow.packets_per_second << ',' << flow.bytes_per_second << ',' << flow.inter_arrival_count << ','
               << flow.inter_arrival_min << ',' << flow.inter_arrival_max << ',' << flow.inter_arrival_mean << ','
               << flow.inter_arrival_stddev << ',' << flow.tcp_syn_count << ',' << flow.tcp_ack_count << ','
               << flow.tcp_fin_count << ',' << flow.tcp_rst_count << ',' << flow.dns_query_count << ','
               << csvEscape(join(flow.queried_domains)) << ',' << csvEscape(join(flow.http_hosts)) << ','
               << csvEscape(join(flow.tls_sni_values)) << ',' << flow.upload_to_download_ratio << ','
               << csvEscape(flow.flow_state) << ',' << flow.final_risk_score << ',' << csvEscape(flow.severity) << ','
               << flow.rule_contribution << ',' << flow.classifier_contribution << ','
               << flow.anomaly_contribution << '\n';
    }
    return output.good();
}

} // namespace ThreatLens
