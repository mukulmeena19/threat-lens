#ifndef THREATLENS_FLOW_EXPORT_H
#define THREATLENS_FLOW_EXPORT_H

#include "flow_features.h"
#include <string>
#include <vector>

namespace ThreatLens {

bool writeFlowJsonLines(const std::vector<FlowRecord>& flows,
                        const std::string& filename);
bool writeFlowCsv(const std::vector<FlowRecord>& flows,
                  const std::string& filename);

} // namespace ThreatLens

#endif // THREATLENS_FLOW_EXPORT_H
