#pragma once

#include <backend_selection.hpp>
#include <windows_emulator.hpp>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::fuzzer_app
{
    enum class coverage_instrumentation_mode
    {
        static_blocks,
        dynamic,
    };

    struct fuzzer_config
    {
        std::string application{};
        std::vector<std::string> arguments{};
        std::filesystem::path emulation_root{};
        std::filesystem::path registry_path{};
        std::vector<std::filesystem::path> registry_files{};
        std::string input_file{};
        std::filesystem::path seed_directory{};
        std::filesystem::path corpus_directory{};
        std::filesystem::path crash_directory{"crashes"};
        size_t max_crashes_per_signature{16};

        size_t workers{0};
        std::optional<size_t> coverage_workers{};
        std::optional<uint32_t> random_seed{};
        std::optional<backend_type> backend{};

        std::string snapshot_at{};
        std::vector<std::string> coverage_modules{};
        bool coverage_modules_auto{true};
        coverage_instrumentation_mode coverage_mode{
#ifdef SOGEN_ENABLE_FAST_DECOMP
            coverage_instrumentation_mode::static_blocks
#else
            coverage_instrumentation_mode::dynamic
#endif
        };
        std::filesystem::path snapshot_cache{};
        std::filesystem::path replay_input{};
        size_t replay_count{1};

        uint64_t timeout_ms{5000};
        uint64_t derive_timeout_ms{0};
        uint64_t memory_limit_mb{2048};
        size_t max_instructions{0};
        bool instruction_precision{false};
        bool preserve_entry_arguments{false};
        bool derive_after_open{false};
        bool derive_after_read{false};
        bool snapshot_match_input{false};
        bool single_process{false};
        bool ignore_handled_exceptions{false};
        bool elevated{false};
        bool verbose{false};
    };

    struct module_rva_spec
    {
        std::string module_name{};
        uint64_t rva{};
    };

    struct module_export_spec
    {
        std::string module_name{};
        std::string export_name{};
    };

    struct parsed_arguments
    {
        fuzzer_config config{};
        std::optional<int> early_exit{};
    };

    parsed_arguments parse_arguments(int argc, char** argv);

    void enable_default_headless_ui();

    backend_type resolve_backend_type(const fuzzer_config& config);
    std::string_view backend_type_name(backend_type backend);
    std::unique_ptr<x86_64_emulator> create_emulator_backend(const fuzzer_config& config);

    uint64_t effective_derive_timeout_ms(const fuzzer_config& config);
    size_t effective_worker_count(const fuzzer_config& config);
    size_t effective_coverage_worker_count(const fuzzer_config& config, size_t total_workers);
    std::string resolve_input_extension(const fuzzer_config& config);
    void apply_process_memory_limit(uint64_t memory_limit_mb);
    void prepare_process_limits(size_t workers, bool multi_process = false);

    std::optional<module_rva_spec> parse_module_rva(std::string_view spec);
    std::optional<module_export_spec> parse_module_export(std::string_view spec);
    std::optional<uint64_t> parse_hex_address(std::string_view spec);
    bool module_name_matches(std::string_view candidate, std::string_view expected);

    std::filesystem::path make_unique_temp_directory(std::string_view prefix);

    struct scoped_temp_directory
    {
        std::filesystem::path path{};

        explicit scoped_temp_directory(std::string_view prefix);
        ~scoped_temp_directory();

        scoped_temp_directory(const scoped_temp_directory&) = delete;
        scoped_temp_directory& operator=(const scoped_temp_directory&) = delete;
        scoped_temp_directory(scoped_temp_directory&&) noexcept = default;
        scoped_temp_directory& operator=(scoped_temp_directory&&) noexcept = default;
    };

    emulator_settings build_emulator_settings(const fuzzer_config& config, const std::filesystem::path& root_layer,
                                              const std::filesystem::path& testcase_host_path = {});
    application_settings build_application_settings(const fuzzer_config& config);
} // namespace sogen::fuzzer_app
