#include "std_include.hpp"

#include "coverage_discovery.hpp"
#include "fuzzer_executer.hpp"

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace sogen::fuzzer_app
{
    namespace
    {
        std::string normalize_ascii_lower_slashes(const std::string_view text)
        {
            std::string out(text);
            for (char& ch : out)
            {
                if (ch == '\\')
                {
                    ch = '/';
                }
                else if (ch >= 'A' && ch <= 'Z')
                {
                    ch = static_cast<char>(ch - 'A' + 'a');
                }
            }
            return out;
        }

        bool is_ascii_digit(const char ch)
        {
            return ch >= '0' && ch <= '9';
        }

        bool starts_with_prefix_then_digit(const std::string_view name, const std::string_view prefix)
        {
            return name.size() > prefix.size() && name.starts_with(prefix) && is_ascii_digit(name[prefix.size()]);
        }

        bool is_standard_runtime_dll(const std::string_view lower_name)
        {
            if (!lower_name.ends_with(".dll"))
            {
                return false;
            }

            if (lower_name.starts_with("msvcr") || lower_name.starts_with("msvcp") || lower_name.starts_with("vcruntime") ||
                lower_name.starts_with("ucrtbase") || lower_name.starts_with("api-ms-win-") || lower_name.starts_with("ext-ms-win-"))
            {
                return true;
            }

            return starts_with_prefix_then_digit(lower_name, "mfc") || starts_with_prefix_then_digit(lower_name, "atl") ||
                   starts_with_prefix_then_digit(lower_name, "concrt") || starts_with_prefix_then_digit(lower_name, "vcomp") ||
                   starts_with_prefix_then_digit(lower_name, "vccorlib");
        }

        bool is_synthetic_or_core_os_module(const std::string_view lower_name)
        {
            return lower_name == "ntdll.dll" || lower_name == "kernel32.dll" || lower_name == "kernelbase.dll" ||
                   lower_name == "win32u.dll" || lower_name.starts_with("wow64");
        }

        std::optional<std::vector<uint8_t>> read_file_bytes(const std::filesystem::path& path)
        {
            std::ifstream stream(path, std::ios::binary | std::ios::ate);
            if (!stream)
            {
                return std::nullopt;
            }
            const auto size = stream.tellg();
            if (size < 0)
            {
                return std::nullopt;
            }
            std::vector<uint8_t> data(static_cast<size_t>(size));
            stream.seekg(0, std::ios::beg);
            if (!data.empty() && !stream.read(reinterpret_cast<char*>(data.data()), size))
            {
                return std::nullopt;
            }
            return data;
        }

        std::vector<std::vector<uint8_t>> collect_probe_inputs(const fuzzer_config& config)
        {
            std::vector<std::vector<uint8_t>> inputs{};
            if (!config.replay_input.empty())
            {
                if (auto data = read_file_bytes(config.replay_input))
                {
                    inputs.push_back(std::move(*data));
                }
                return inputs;
            }

            struct candidate_file
            {
                std::filesystem::path path{};
                std::string ext{};
                uintmax_t size{0};
            };

            std::vector<candidate_file> files{};
            const auto scan_dir = [&](const std::filesystem::path& dir) {
                if (dir.empty())
                {
                    return;
                }
                std::error_code ec{};
                if (!std::filesystem::is_directory(dir, ec))
                {
                    return;
                }
                for (const auto& entry : std::filesystem::directory_iterator(dir, ec))
                {
                    if (ec)
                    {
                        break;
                    }
                    std::error_code entry_ec{};
                    if (!entry.is_regular_file(entry_ec) || entry_ec)
                    {
                        continue;
                    }
                    const auto name = entry.path().filename().string();
                    if (name.find(".tmp.") != std::string::npos)
                    {
                        continue;
                    }
                    const auto size = entry.file_size(entry_ec);
                    if (entry_ec)
                    {
                        continue;
                    }
                    files.push_back(candidate_file{
                        .path = entry.path(),
                        .ext = normalize_ascii_lower_slashes(entry.path().extension().string()),
                        .size = size,
                    });
                }
            };

            scan_dir(config.seed_directory);
            scan_dir(config.corpus_directory);

            // Prefer smaller files first for fast startup probing, while guaranteeing every distinct
            // seed extension is represented when capping large directories.
            std::ranges::sort(files, [](const candidate_file& a, const candidate_file& b) {
                if (a.size != b.size)
                {
                    return a.size < b.size;
                }
                return a.path < b.path;
            });

            constexpr size_t max_probe_inputs = 64;
            std::vector<std::filesystem::path> selected{};
            selected.reserve((std::min)(files.size(), max_probe_inputs));
            std::vector<bool> picked(files.size(), false);
            std::set<std::string> seen_exts{};

            for (size_t i = 0; i < files.size() && selected.size() < max_probe_inputs; ++i)
            {
                if (seen_exts.insert(files[i].ext).second)
                {
                    picked[i] = true;
                    selected.push_back(files[i].path);
                }
            }
            for (size_t i = 0; i < files.size() && selected.size() < max_probe_inputs; ++i)
            {
                if (!picked[i])
                {
                    picked[i] = true;
                    selected.push_back(files[i].path);
                }
            }

            inputs.reserve(selected.size());
            for (const auto& path : selected)
            {
                if (auto data = read_file_bytes(path))
                {
                    inputs.push_back(std::move(*data));
                }
            }

            if (inputs.empty())
            {
                inputs.push_back(std::vector<uint8_t>{0});
            }

            return inputs;
        }
    } // namespace

    bool is_app_local_coverage_module(const std::string_view guest_path, const std::string_view module_name)
    {
        auto lower_name = normalize_ascii_lower_slashes(module_name);
        if (const auto slash = lower_name.rfind('/'); slash != std::string::npos)
        {
            lower_name.erase(0, slash + 1);
        }
        if (lower_name.empty())
        {
            return false;
        }

        if (is_synthetic_or_core_os_module(lower_name) || is_standard_runtime_dll(lower_name))
        {
            return false;
        }

        const auto lower_path = normalize_ascii_lower_slashes(guest_path);
        if (!lower_path.empty())
        {
            if (lower_path.starts_with("windows/") || lower_path.find("/windows/") != std::string::npos)
            {
                return false;
            }
        }

        return true;
    }

    std::vector<coverage_module_target> discover_coverage_modules(const fuzzer_config& config, const cached_snapshot& snapshot)
    {
        std::vector<coverage_module_target> result{};
        const auto append_unique = [&](coverage_module_target target) {
            if (target.module_name.empty())
            {
                return;
            }
            for (auto& existing : result)
            {
                if (module_name_matches(existing.module_name, target.module_name))
                {
                    if (!existing.host_path && target.host_path)
                    {
                        existing.host_path = std::move(target.host_path);
                    }
                    return;
                }
            }
            result.push_back(std::move(target));
        };

        for (const auto& explicit_name : config.coverage_modules)
        {
            append_unique(coverage_module_target{.module_name = explicit_name});
        }

        if (!config.coverage_modules_auto)
        {
            return result;
        }

        const auto started = std::chrono::steady_clock::now();
        const auto probe_inputs = collect_probe_inputs(config);
        auto detected = probe_executed_app_local_modules(config, snapshot, probe_inputs);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();

        for (auto& target : detected)
        {
            append_unique(std::move(target));
        }

        if (result.empty())
        {
            if (const auto app_host = resolve_module_host_path(config, {}))
            {
                append_unique(coverage_module_target{
                    .module_name = app_host->filename().string(),
                    .host_path = app_host,
                });
            }
        }

        if (!result.empty())
        {
            std::string names{};
            for (size_t i = 0; i < result.size(); ++i)
            {
                if (i > 0)
                {
                    names += ", ";
                }
                names += result[i].module_name;
            }
            std::printf("Auto-detected %zu coverage module(s) from %zu seed(s) in %" PRId64 " ms: %s\n", result.size(), probe_inputs.size(),
                        static_cast<int64_t>(elapsed_ms), names.c_str());
            std::fflush(stdout);
        }

        return result;
    }
} // namespace sogen::fuzzer_app
