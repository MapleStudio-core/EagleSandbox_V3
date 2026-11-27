// eagle_attack.h - original MITRE ATT&CK technique tagging for the agent.
//
// This module maps the APIs and actions monitored by the agent to MITRE ATT&CK
// technique identifiers. It is a clean-room, independently-authored mapping:
// the technique IDs and names are public facts published by MITRE, and the
// association logic (which routine implies which technique) was written from
// scratch for EagleSandbox. No rule set, signature, or wording was copied from
// any other project. The agent uses this to tag each behavior event with the
// ATT&CK technique it corresponds to, so the control plane can report coverage
// without re-deriving it.
#pragma once

#include <windows.h>
#include <string>

namespace eagle {

// TechniqueFor returns the MITRE ATT&CK technique identifier (e.g. "T1055")
// that best describes a monitored event, or an empty string if the event does
// not map to a tracked technique. The match is based on the intercepted API
// name, the behavior category, and (for a few cases) the target string.
//
//   api      - intercepted routine, e.g. "CreateRemoteThread"
//   category - behavior class, e.g. "memory" / "registry" / "process"
//   action   - semantic verb, e.g. "create" / "write" / "setvalue"
//   target   - path / url / key / command line (used for a few heuristics)
std::string TechniqueFor(const char* api, const char* category,
                         const char* action, const char* target,
                         const char* detail);

// TechniqueName returns the human-readable name for a technique id, or "" if
// unknown. Used for compact logging inside the agent.
const char* TechniqueName(const char* technique_id);

}  // namespace eagle
