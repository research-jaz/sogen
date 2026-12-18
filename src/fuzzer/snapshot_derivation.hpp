#pragma once

#include "config.hpp"
#include "snapshot_cache.hpp"

namespace sogen::fuzzer_app
{
    cached_snapshot derive_snapshot(const fuzzer_config& config);
} // namespace sogen::fuzzer_app
