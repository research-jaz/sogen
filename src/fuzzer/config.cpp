#include "std_include.hpp"
#include "config.hpp"

#include <CLI/CLI.hpp>
#include <utils/io.hpp>
#include <utils/string.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <random>
#include <thread>

#ifdef __linux__
#include <sched.h>
#include <sys/resource.h>
#include <unistd.h>
#elif !defined(_WIN32)
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace sogen::fuzzer_app
{
    namespace
    {
        const std::map<std::string, backend_type>& backend_names()
        {
            static const std::map<std::string, backend_type> names{
                {"unicorn", backend_type::unicorn}, {"icicle", backend_type::icicle}, {"whp", backend_type::whp},
                {"kvm", backend_type::kvm},         {"fex", backend_type::fex},       {"hvf", backend_type::hvf},
            };
            return names;
        }

        std::string to_lower_ascii(const std::string_view value)
        {
            std::string out(value.size(), '\0');
            std::ranges::transform(value, out.begin(), [](const unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            return out;
        }

        std::optional<std::string> extract_safe_extension(const std::string_view path_text)
        {
            if (path_text.empty())
            {
                return std::nullopt;
            }

            const auto sep = path_text.find_last_of("/\\");
            const auto filename = sep == std::string_view::npos ? path_text : path_text.substr(sep + 1);
            const auto dot = filename.rfind('.');
            if (dot == std::string_view::npos || dot == 0 || dot + 1 >= filename.size())
            {
                return std::nullopt;
            }

            const auto raw_ext = filename.substr(dot);
            if (raw_ext.size() > 17)
            {
                return std::nullopt;
            }

            for (size_t i = 1; i < raw_ext.size(); ++i)
            {
                const auto ch = static_cast<unsigned char>(raw_ext[i]);
                if (!std::isalnum(ch) && ch != '_' && ch != '-')
                {
                    return std::nullopt;
                }
            }

            return to_lower_ascii(raw_ext);
        }

        size_t detect_available_cpu_count()
        {
#ifdef __linux__
            // Query the process affinity mask dynamically so both >64-core servers and cgroup/taskset
            // CPU masks are respected (handles systems with up to 4096 logical CPUs).
            for (size_t num_cpus = 1024; num_cpus <= 4096; num_cpus *= 2)
            {
                cpu_set_t* set = CPU_ALLOC(num_cpus);
                if (set == nullptr)
                {
                    break;
                }
                const size_t set_size = CPU_ALLOC_SIZE(num_cpus);
                CPU_ZERO_S(set_size, set);
                const int rc = ::sched_getaffinity(0, set_size, set);
                const int count = rc == 0 ? CPU_COUNT_S(set_size, set) : 0;
                CPU_FREE(set);
                if (rc == 0 && count > 0)
                {
                    return static_cast<size_t>(count);
                }
                if (errno != EINVAL)
                {
                    break;
                }
            }
#endif
            const auto hw = static_cast<size_t>(std::thread::hardware_concurrency());
            return hw == 0 ? 1 : hw;
        }
    } // namespace

    parsed_arguments parse_arguments(const int argc, char** argv)
    {
        CLI::App app{"Sogen Windows Fuzzer"};
        argv = app.ensure_utf8(argv);

        fuzzer_config config{};
        std::string backend_name{};
        std::string coverage_mode_name{};
        std::vector<std::string> raw_coverage_modules{};

        app.add_option("-e,--emulation", config.emulation_root, "Set emulation root path");
        app.add_option("-r,--registry", config.registry_path, "Set registry path");
        app.add_option("--reg-file", config.registry_files, "Import registry values from a .reg file")->allow_extra_args(false);
        app.add_option("-a,--arg", config.arguments, "Argument passed to the application")->allow_extra_args(false);
        app.add_option("-i,--input-file", config.input_file, "Guest path the testcase is written to before each run");
        app.add_option("--seeds", config.seed_directory, "Directory containing initial seed inputs");
        app.add_option("--corpus", config.corpus_directory, "Directory to persist and resume evolved corpus inputs");
        app.add_option("--crashes", config.crash_directory, "Directory where crash reproducers are written")->capture_default_str();
        app.add_option("--max-crashes-per-signature", config.max_crashes_per_signature,
                       "Maximum saved reproducers per failure signature (0 = unlimited)")
            ->capture_default_str();

        app.add_option("-w,--workers", config.workers, "Number of fuzzing workers (0 = all available CPU threads)");
        app.add_option("--coverage-workers", config.coverage_workers,
                       "Number of workers collecting coverage feedback (default: all up to 16, then 25% capped at 32)");
        app.add_option("--seed", config.random_seed, "Pin mutation and corpus scheduling; deterministic campaigns require one worker");
        app.add_option("--backend", backend_name, "Select CPU backend: unicorn, icicle, whp, kvm, fex, or hvf")
            ->check(CLI::IsMember({"unicorn", "icicle", "whp", "kvm", "fex", "hvf"}));

        app.add_option("-s,--snapshot-at", config.snapshot_at,
                       "Take snapshot at MODULE!0xRVA, MODULE!Export, 0xADDRESS, or export name (default: 'vulnerable')");
        app.add_option("--coverage-module", raw_coverage_modules,
                       "Restrict execution coverage to module name(s) (repeatable/comma-separated, or 'auto' to detect executed "
                       "app-local modules)")
            ->allow_extra_args(false);
        app.add_option("--coverage-mode", coverage_mode_name, "KVM execution coverage instrumentation mode: static or dynamic")
            ->check(CLI::IsMember({"static", "dynamic"}));
        app.add_option("--snapshot-cache", config.snapshot_cache, "Cache derived snapshot at this path");
        app.add_option("--replay-input", config.replay_input, "Replay a single input file from the snapshot and exit");
        app.add_option("--replay-count", config.replay_count, "Number of consecutive executions for --replay-input")->capture_default_str();

        app.add_option("-T,--timeout-ms", config.timeout_ms, "Per-iteration wall-clock timeout in milliseconds (0 = none)")
            ->capture_default_str();
        app.add_option("--derive-timeout-ms", config.derive_timeout_ms,
                       "Snapshot derivation wall-clock timeout in milliseconds (0 = 10x --timeout-ms)");
        app.add_option("--memory-limit-mb", config.memory_limit_mb, "Per-process memory limit in MiB (0 = unlimited)")
            ->capture_default_str();
        app.add_option("-m,--max-instructions", config.max_instructions, "Per-iteration instruction budget (0 = unlimited)");
        app.add_flag("--instruction-precision", config.instruction_precision, "Enable instruction-precise emulation");
        app.add_flag("--preserve-entry-arguments", config.preserve_entry_arguments,
                     "Do not overwrite RCX/RDX with a buffer testcase when resuming from snapshot");
        app.add_flag("--derive-after-open", config.derive_after_open,
                     "Derive snapshot when the guest opens --input-file (or defer --snapshot-at until then)");
        app.add_flag("--derive-after-read", config.derive_after_read, "Derive snapshot before the guest first reads --input-file");
        app.add_flag("--snapshot-match-input", config.snapshot_match_input,
                     "Only trigger --snapshot-at when an entry argument references --input-file");
        app.add_flag("--single-process", config.single_process,
                     "Run workers as threads in one process instead of separate worker processes");
        app.add_flag("--ignore-handled-exceptions", config.ignore_handled_exceptions,
                     "Do not treat first-chance fatal exceptions (e.g. SEH-caught access violations) as crashes");
        app.add_flag("--elevated", config.elevated, "Run the process with an elevated administrator token");
        app.add_flag("-v,--verbose", config.verbose, "Enable verbose logging during snapshot derivation");
        app.add_option("application", config.application, "Guest executable path to fuzz")->required();

        try
        {
            app.parse(argc, argv);
        }
        catch (const CLI::ParseError& error)
        {
            return {.config = {}, .early_exit = app.exit(error)};
        }

        if (!backend_name.empty())
        {
            config.backend = backend_names().at(backend_name);
        }

        if (coverage_mode_name == "static")
        {
            config.coverage_mode = coverage_instrumentation_mode::static_blocks;
        }
        else if (coverage_mode_name == "dynamic")
        {
            config.coverage_mode = coverage_instrumentation_mode::dynamic;
        }

        if (!raw_coverage_modules.empty())
        {
            config.coverage_modules_auto = false;
            for (const auto& raw_entry : raw_coverage_modules)
            {
                size_t pos = 0;
                while (pos <= raw_entry.size())
                {
                    const auto comma = raw_entry.find(',', pos);
                    auto token = std::string_view(raw_entry).substr(pos, comma == std::string::npos ? std::string_view::npos : comma - pos);
                    while (!token.empty() && std::isspace(static_cast<unsigned char>(token.front())) != 0)
                    {
                        token.remove_prefix(1);
                    }
                    while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back())) != 0)
                    {
                        token.remove_suffix(1);
                    }
                    if (!token.empty())
                    {
                        if (module_name_matches(token, "auto"))
                        {
                            config.coverage_modules_auto = true;
                        }
                        else if (!std::ranges::any_of(config.coverage_modules,
                                                      [&](const std::string& existing) { return module_name_matches(existing, token); }))
                        {
                            config.coverage_modules.emplace_back(token);
                        }
                    }
                    if (comma == std::string::npos)
                    {
                        break;
                    }
                    pos = comma + 1;
                }
            }
        }

        return {.config = std::move(config), .early_exit = std::nullopt};
    }

    void enable_default_headless_ui()
    {
        const auto set_default_env = [](const char* name, const char* value) {
            const char* existing = std::getenv(name);
            if (existing != nullptr && existing[0] != '\0')
            {
                return;
            }
#ifdef _WIN32
            _putenv_s(name, value);
#else
            setenv(name, value, 0);
#endif
        };

        set_default_env("SOGEN_UI_BACKEND", "headless");
        set_default_env("SOGEN_DISABLE_GPU", "1");
    }

    backend_type resolve_backend_type(const fuzzer_config& config)
    {
        if (config.backend)
        {
            return *config.backend;
        }
        return get_x86_64_emulator_backend_from_environment();
    }

    std::string_view backend_type_name(const backend_type backend)
    {
        switch (backend)
        {
        case backend_type::unicorn:
            return "unicorn";
        case backend_type::icicle:
            return "icicle";
        case backend_type::whp:
            return "whp";
        case backend_type::kvm:
            return "kvm";
        case backend_type::fex:
            return "fex";
        case backend_type::hvf:
            return "hvf";
        case backend_type::seccomp:
            return "seccomp";
        case backend_type::umi:
            return "umi";
        }
        return "unknown";
    }

    std::unique_ptr<x86_64_emulator> create_emulator_backend(const fuzzer_config& config)
    {
        if (config.backend)
        {
            return create_x86_64_emulator(*config.backend);
        }
        return create_x86_64_emulator_from_environment();
    }

    uint64_t effective_derive_timeout_ms(const fuzzer_config& config)
    {
        if (config.derive_timeout_ms != 0)
        {
            return config.derive_timeout_ms;
        }
        return config.timeout_ms * 10;
    }

    size_t effective_worker_count(const fuzzer_config& config)
    {
        if (config.workers != 0)
        {
            return config.workers;
        }
        if (config.random_seed)
        {
            return 1;
        }
        return detect_available_cpu_count();
    }

    size_t effective_coverage_worker_count(const fuzzer_config& config, const size_t total_workers)
    {
        if (config.coverage_workers.has_value())
        {
            return (std::min)(*config.coverage_workers, total_workers);
        }
        if (config.coverage_mode == coverage_instrumentation_mode::static_blocks)
        {
            return total_workers;
        }
        if (total_workers <= 16)
        {
            return total_workers;
        }
        return (std::min)(total_workers, std::clamp<size_t>(total_workers / 4, 16, 32));
    }

    std::string resolve_input_extension(const fuzzer_config& config)
    {
        if (const auto ext = extract_safe_extension(config.input_file))
        {
            return *ext;
        }

        if (!config.seed_directory.empty())
        {
            std::error_code error{};
            if (std::filesystem::is_directory(config.seed_directory, error))
            {
                std::optional<std::string> unanimous{};
                bool mixed = false;
                for (const auto& entry : std::filesystem::directory_iterator(config.seed_directory, error))
                {
                    if (!entry.is_regular_file(error))
                    {
                        continue;
                    }
                    const auto ext = extract_safe_extension(entry.path().filename().string());
                    if (!ext)
                    {
                        mixed = true;
                        break;
                    }
                    if (!unanimous)
                    {
                        unanimous = *ext;
                    }
                    else if (*unanimous != *ext)
                    {
                        mixed = true;
                        break;
                    }
                }
                if (!mixed && unanimous)
                {
                    return *unanimous;
                }
            }
        }

        return ".bin";
    }

    void apply_process_memory_limit(const uint64_t memory_limit_mb)
    {
        if (memory_limit_mb == 0)
        {
            return;
        }

#if !defined(_WIN32) && defined(RLIMIT_AS)
        constexpr uint64_t bytes_per_mib = 1024ULL * 1024ULL;
        const auto max_rlim = static_cast<uint64_t>(std::numeric_limits<rlim_t>::max());
        const rlim_t requested_bytes = memory_limit_mb > (max_rlim / bytes_per_mib) ? std::numeric_limits<rlim_t>::max()
                                                                                    : static_cast<rlim_t>(memory_limit_mb * bytes_per_mib);

        rlimit limit{};
        if (::getrlimit(RLIMIT_AS, &limit) != 0)
        {
            std::fprintf(stderr, "Warning: getrlimit(RLIMIT_AS) failed (errno=%d); memory limit not enforced\n", errno);
            return;
        }

        const rlim_t effective = limit.rlim_max == RLIM_INFINITY ? requested_bytes : (std::min)(limit.rlim_max, requested_bytes);
        if (limit.rlim_max != RLIM_INFINITY && limit.rlim_max < requested_bytes)
        {
            std::fprintf(stderr, "Warning: OS RLIMIT_AS hard limit (%" PRIu64 " MiB) is below requested --memory-limit-mb %" PRIu64 "\n",
                         static_cast<uint64_t>(limit.rlim_max / bytes_per_mib), memory_limit_mb);
        }

        if (limit.rlim_cur != effective)
        {
            limit.rlim_cur = effective;
            if (::setrlimit(RLIMIT_AS, &limit) != 0)
            {
                std::fprintf(stderr, "Warning: setrlimit(RLIMIT_AS, %" PRIu64 " MiB) failed (errno=%d)\n",
                             static_cast<uint64_t>(effective / bytes_per_mib), errno);
            }
        }
#else
        (void)memory_limit_mb;
#endif
    }

    void prepare_process_limits(const size_t workers, const bool multi_process)
    {
#ifdef __linux__
        // In multi-process mode the coordinator holds one IPC pipe per worker and each worker process has
        // its own FD table and mm_struct; in single-process mode all KVM workers share one FD table and VMA map.
        const auto desired_fds = static_cast<rlim_t>(multi_process ? (workers * 4 + 1024) : (workers * 64 + 4096));
        const auto minimum_fds = static_cast<rlim_t>(multi_process ? (workers + 256) : (workers * 24 + 256));
        rlimit nofile{};
        if (::getrlimit(RLIMIT_NOFILE, &nofile) == 0)
        {
            if (nofile.rlim_cur < desired_fds && nofile.rlim_cur < nofile.rlim_max)
            {
                const auto target = nofile.rlim_max == RLIM_INFINITY ? desired_fds : (std::min)(nofile.rlim_max, desired_fds);
                rlimit updated = nofile;
                updated.rlim_cur = target;
                if (::setrlimit(RLIMIT_NOFILE, &updated) == 0)
                {
                    nofile.rlim_cur = target;
                }
            }
            if (nofile.rlim_cur != RLIM_INFINITY && nofile.rlim_cur < minimum_fds)
            {
                std::fprintf(stderr, "Warning: RLIMIT_NOFILE (%llu) may be too low for %zu workers; raise with `ulimit -n %llu`\n",
                             static_cast<unsigned long long>(nofile.rlim_cur), workers, static_cast<unsigned long long>(desired_fds));
            }
        }

        if (!multi_process)
        {
            std::ifstream map_limit_file{"/proc/sys/vm/max_map_count"};
            uint64_t max_map_count = 0;
            if (map_limit_file >> max_map_count)
            {
                const uint64_t estimated_maps = static_cast<uint64_t>(workers) * 64 + 1024;
                if (max_map_count < estimated_maps)
                {
                    std::fprintf(stderr,
                                 "Warning: vm.max_map_count (%" PRIu64
                                 ") may be too low for %zu workers; raise with `sysctl -w vm.max_map_count=%" PRIu64 "`\n",
                                 max_map_count, workers, estimated_maps * 2);
                }
            }
        }
#else
        (void)workers;
        (void)multi_process;
#endif
    }

    std::optional<module_rva_spec> parse_module_rva(const std::string_view spec)
    {
        const auto bang = spec.find('!');
        if (bang == std::string_view::npos || bang == 0 || bang + 1 >= spec.size())
        {
            return std::nullopt;
        }

        const auto offset = parse_hex_address(spec.substr(bang + 1));
        if (!offset)
        {
            return std::nullopt;
        }

        return module_rva_spec{
            .module_name = std::string(spec.substr(0, bang)),
            .rva = *offset,
        };
    }

    std::optional<module_export_spec> parse_module_export(const std::string_view spec)
    {
        const auto bang = spec.find('!');
        if (bang == std::string_view::npos || bang == 0 || bang + 1 >= spec.size())
        {
            return std::nullopt;
        }

        const auto symbol = spec.substr(bang + 1);
        if (parse_hex_address(symbol).has_value())
        {
            return std::nullopt;
        }

        return module_export_spec{
            .module_name = std::string(spec.substr(0, bang)),
            .export_name = std::string(symbol),
        };
    }

    std::optional<uint64_t> parse_hex_address(std::string_view spec)
    {
        if (spec.starts_with("0x") || spec.starts_with("0X"))
        {
            spec.remove_prefix(2);
        }
        if (spec.empty())
        {
            return std::nullopt;
        }

        uint64_t value = 0;
        for (const char ch : spec)
        {
            uint64_t digit = 0;
            if (ch >= '0' && ch <= '9')
            {
                digit = static_cast<uint64_t>(ch - '0');
            }
            else if (ch >= 'a' && ch <= 'f')
            {
                digit = static_cast<uint64_t>(ch - 'a') + 10;
            }
            else if (ch >= 'A' && ch <= 'F')
            {
                digit = static_cast<uint64_t>(ch - 'A') + 10;
            }
            else
            {
                return std::nullopt;
            }
            if (value > (std::numeric_limits<uint64_t>::max() >> 4))
            {
                return std::nullopt;
            }
            value = (value << 4) | digit;
        }
        return value;
    }

    bool module_name_matches(const std::string_view candidate, const std::string_view expected)
    {
        return to_lower_ascii(candidate) == to_lower_ascii(expected);
    }

    std::filesystem::path make_unique_temp_directory(const std::string_view prefix)
    {
        static std::atomic_uint64_t counter{0};
        const auto unique = counter.fetch_add(1, std::memory_order_relaxed);
        const auto random_token = std::random_device{}();
#ifndef _WIN32
        const auto name =
            std::string(prefix) + "-" + std::to_string(::getpid()) + "-" + std::to_string(random_token) + "-" + std::to_string(unique);
#else
        const auto name = std::string(prefix) + "-" + std::to_string(random_token) + "-" + std::to_string(unique);
#endif
#ifdef __linux__
        {
            std::error_code shm_error{};
            const std::filesystem::path shm_root{"/dev/shm"};
            if (std::filesystem::is_directory(shm_root, shm_error))
            {
                const auto space = std::filesystem::space(shm_root, shm_error);
                constexpr uint64_t min_shm_available = 512ULL * 1024 * 1024;
                if (!shm_error && space.available >= min_shm_available)
                {
                    const auto shm_dir = shm_root / name;
                    if (std::filesystem::create_directories(shm_dir, shm_error) && !shm_error)
                    {
                        return shm_dir;
                    }
                }
            }
        }
#endif
        const auto dir = std::filesystem::temp_directory_path() / name;
        std::filesystem::create_directories(dir);
        return dir;
    }

    scoped_temp_directory::scoped_temp_directory(const std::string_view prefix)
        : path(make_unique_temp_directory(prefix))
    {
    }

    scoped_temp_directory::~scoped_temp_directory()
    {
        if (!this->path.empty())
        {
            std::error_code error{};
            std::filesystem::remove_all(this->path, error);
        }
    }

    emulator_settings build_emulator_settings(const fuzzer_config& config, const std::filesystem::path& root_layer,
                                              const std::filesystem::path& testcase_host_path)
    {
        emulator_settings settings{};
        settings.disable_logging = !config.verbose;
        settings.elevated = config.elevated;
        settings.use_instruction_precision = config.instruction_precision;
        settings.emulation_root = config.emulation_root;
        if (!config.registry_path.empty())
        {
            settings.registry_directory = config.registry_path;
        }
        else if (!config.emulation_root.empty())
        {
            settings.registry_directory = config.emulation_root / "registry";
        }
        settings.root_mode = filesystem_mode::copy_on_write;
        settings.root_layer = root_layer;
        settings.network = network::network_mode::offline;

        if (!config.input_file.empty() && !testcase_host_path.empty())
        {
            settings.mounts.push_back(mount_spec{
                .host_path = testcase_host_path,
                .guest_path = windows_path(config.input_file),
                .mode = filesystem_mode::read_write,
            });
        }

        return settings;
    }

    application_settings build_application_settings(const fuzzer_config& config)
    {
        application_settings settings{};
        settings.application = windows_path(config.application);
        settings.arguments.reserve(config.arguments.size());
        for (const auto& arg : config.arguments)
        {
            settings.arguments.push_back(u8_to_u16(arg));
        }
        return settings;
    }
} // namespace sogen::fuzzer_app
