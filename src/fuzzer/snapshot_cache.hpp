#pragma once

#include "config.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string_view>
#include <vector>

namespace sogen::fuzzer_app
{
    struct cached_snapshot
    {
        std::vector<std::byte> state{};
        uint64_t stop_address{};
    };

    uint64_t compute_snapshot_cache_key(const fuzzer_config& config, std::string_view backend_name);

    std::optional<cached_snapshot> load_cached_snapshot(const std::filesystem::path& path, uint64_t expected_key);

    void save_cached_snapshot(const std::filesystem::path& path, uint64_t key, const cached_snapshot& snapshot);
} // namespace sogen::fuzzer_app
