#pragma once

#include "config.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace sogen::fuzzer_app
{
    struct discovered_module_blocks
    {
        std::string module_name{};
        std::vector<uint64_t> block_rvas{};
    };

    struct coverage_module_target
    {
        std::string module_name{};
        std::optional<std::filesystem::path> host_path{};
    };

    struct upfront_coverage_plan
    {
        std::vector<std::string> modules{};
        std::vector<discovered_module_blocks> static_blocks{};

        uint64_t total_static_blocks() const
        {
            uint64_t total = 0;
            for (const auto& entry : this->static_blocks)
            {
                total += static_cast<uint64_t>(entry.block_rvas.size());
            }
            return total;
        }

        const discovered_module_blocks* find_static_blocks(const std::string_view module_name) const
        {
            for (const auto& entry : this->static_blocks)
            {
                if (module_name_matches(entry.module_name, module_name))
                {
                    return &entry;
                }
            }
            return nullptr;
        }
    };

    bool has_fast_decomp_support();

    std::optional<std::filesystem::path> resolve_module_host_path(const fuzzer_config& config, std::string_view module_name);

    std::vector<uint64_t> discover_block_rvas_for_file(const std::filesystem::path& path, size_t jobs = 0);

    std::vector<uint64_t> discover_block_rvas_for_bytes(std::span<const std::byte> bytes, size_t jobs = 0);

    upfront_coverage_plan discover_upfront_coverage_blocks(const fuzzer_config& config, std::span<const coverage_module_target> targets);
} // namespace sogen::fuzzer_app
