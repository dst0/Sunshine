/**
 * @file src/sds/focus_none.cpp
 * @brief Fallback focus-context factory when no platform watcher is linked.
 */

// local includes
#include "focus_context.h"

namespace sds::focus_context {
  std::unique_ptr<backend_t> make_backend() {
    return nullptr;
  }
}  // namespace sds::focus_context
