#pragma once

#include "config.hpp"
#include "snapshot_cache.hpp"
#include "static_blocks.hpp"

#include <string_view>
#include <vector>

namespace sogen::fuzzer_app
{
    bool is_app_local_coverage_module(std::string_view guest_path, std::string_view module_name);

    std::vector<coverage_module_target> discover_coverage_modules(const fuzzer_config& config, const cached_snapshot& snapshot);
} // namespace sogen::fuzzer_app
