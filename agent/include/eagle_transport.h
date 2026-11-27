// eagle_transport.h - uploads the serialized behavior report to the control
// plane over HTTP(S) using WinHTTP.
#pragma once

#include "eagle_common.h"
#include <string>

namespace eagle {

// Upload a JSON report document to cfg.server/api/v1/events. Returns true on a
// 2xx response. Emission is suppressed while uploading so the transport's own
// network calls are not recorded.
bool UploadReport(const Config& cfg, const std::string& json);

}  // namespace eagle
