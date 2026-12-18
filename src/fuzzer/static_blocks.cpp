#include "std_include.hpp"
#include "static_blocks.hpp"

#ifdef SOGEN_ENABLE_FAST_DECOMP
#include <fast_decomp_bridge.h>
#endif

#include <utils/finally.hpp>
#include <utils/string.hpp>
#include <windows_path.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string_view>

#ifndef _WIN32
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace sogen::fuzzer_app
{
    namespace
    {
        std::optional<std::filesystem::path> find_child_case_insensitive(const std::filesystem::path& dir, const std::string_view name)
        {
            std::error_code ec{};
            if (!std::filesystem::is_directory(dir, ec))
            {
                return std::nullopt;
            }

            auto exact = dir / name;
            if (std::filesystem::exists(exact, ec))
            {
                return exact;
            }

            const auto lower_target = utils::string::to_lower(std::string(name));
            for (const auto& entry : std::filesystem::directory_iterator(dir, ec))
            {
                if (ec)
                {
                    break;
                }
                const auto entry_name = entry.path().filename().string();
                if (utils::string::to_lower(entry_name) == lower_target)
                {
                    return entry.path();
                }
            }
            return std::nullopt;
        }

        std::optional<std::filesystem::path> resolve_guest_path_in_root(const std::filesystem::path& emulation_root,
                                                                        const std::string_view guest_path_str)
        {
            if (emulation_root.empty() || guest_path_str.empty())
            {
                return std::nullopt;
            }

            const windows_path guest_path{guest_path_str};
            if (!guest_path.get_drive())
            {
                return std::nullopt;
            }

            std::filesystem::path current = emulation_root / "filesys";
            const auto portable = guest_path.to_portable_path();
            for (const auto& segment : portable)
            {
                const auto name = segment.string();
                if (name.empty() || name == "/" || name == ".")
                {
                    continue;
                }
                const auto next = find_child_case_insensitive(current, name);
                if (!next)
                {
                    return std::nullopt;
                }
                current = *next;
            }

            std::error_code ec{};
            if (std::filesystem::is_regular_file(current, ec))
            {
                return current;
            }
            return std::nullopt;
        }

        std::optional<std::filesystem::path> find_module_in_directory(const std::filesystem::path& dir, const std::string_view module_name)
        {
            std::error_code ec{};
            if (!std::filesystem::is_directory(dir, ec))
            {
                return std::nullopt;
            }

            for (const auto& entry : std::filesystem::directory_iterator(dir, ec))
            {
                if (ec)
                {
                    break;
                }
                if (!entry.is_regular_file(ec))
                {
                    continue;
                }
                if (module_name_matches(entry.path().filename().string(), module_name))
                {
                    return entry.path();
                }
            }
            return std::nullopt;
        }

        std::optional<std::filesystem::path> find_module_recursive(const std::filesystem::path& root, const std::string_view module_name,
                                                                   const int max_depth)
        {
            if (max_depth < 0)
            {
                return std::nullopt;
            }
            if (const auto direct = find_module_in_directory(root, module_name))
            {
                return direct;
            }
            if (max_depth == 0)
            {
                return std::nullopt;
            }

            std::error_code ec{};
            for (const auto& entry : std::filesystem::directory_iterator(root, ec))
            {
                if (ec)
                {
                    break;
                }
                if (!entry.is_directory(ec))
                {
                    continue;
                }
                if (const auto nested = find_module_recursive(entry.path(), module_name, max_depth - 1))
                {
                    return nested;
                }
            }
            return std::nullopt;
        }

        size_t effective_discovery_jobs(const size_t requested_jobs)
        {
            if (requested_jobs != 0)
            {
                return requested_jobs;
            }
            const auto detected = std::max<size_t>(1, std::thread::hardware_concurrency());
            return std::clamp<size_t>(detected, 1, 8);
        }

#ifndef _WIN32
        bool write_all_fd(const int fd, const void* data, const size_t size)
        {
            const auto* ptr = static_cast<const uint8_t*>(data);
            size_t written = 0;
            while (written < size)
            {
                const auto n = ::write(fd, ptr + written, size - written);
                if (n < 0)
                {
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    return false;
                }
                written += static_cast<size_t>(n);
            }
            return true;
        }

        bool read_all_fd(const int fd, void* data, const size_t size)
        {
            auto* ptr = static_cast<uint8_t*>(data);
            size_t total = 0;
            while (total < size)
            {
                const auto n = ::read(fd, ptr + total, size - total);
                if (n < 0)
                {
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    return false;
                }
                if (n == 0)
                {
                    return false;
                }
                total += static_cast<size_t>(n);
            }
            return true;
        }

        // Run multi-threaded fast-decomp discovery in a short-lived child process so its per-thread
        // glibc malloc arenas and working memory never count against the coordinator/worker RLIMIT_AS.
        std::vector<uint64_t> discover_block_rvas_isolated(const std::filesystem::path& path, const size_t jobs)
        {
            std::array<int, 2> pipe_fds{-1, -1};
            if (::pipe(pipe_fds.data()) != 0)
            {
                return discover_block_rvas_for_file(path, jobs);
            }

            std::fflush(nullptr);
            const pid_t pid = ::fork();
            if (pid < 0)
            {
                ::close(pipe_fds[0]);
                ::close(pipe_fds[1]);
                return discover_block_rvas_for_file(path, jobs);
            }

            if (pid == 0)
            {
                ::close(pipe_fds[0]);
                try
                {
                    const auto rvas = discover_block_rvas_for_file(path, jobs);
                    const uint8_t ok = 1;
                    const uint64_t count = rvas.size();
                    const bool sent = write_all_fd(pipe_fds[1], &ok, sizeof(ok)) && write_all_fd(pipe_fds[1], &count, sizeof(count)) &&
                                      (count == 0 || write_all_fd(pipe_fds[1], rvas.data(), count * sizeof(uint64_t)));
                    ::close(pipe_fds[1]);
                    ::_exit(sent ? 0 : 1);
                }
                catch (const std::exception& error)
                {
                    const uint8_t ok = 0;
                    const std::string_view msg = error.what();
                    const uint64_t msg_len = msg.size();
                    (void)write_all_fd(pipe_fds[1], &ok, sizeof(ok));
                    (void)write_all_fd(pipe_fds[1], &msg_len, sizeof(msg_len));
                    if (msg_len > 0)
                    {
                        (void)write_all_fd(pipe_fds[1], msg.data(), msg_len);
                    }
                    ::close(pipe_fds[1]);
                    ::_exit(1);
                }
            }

            ::close(pipe_fds[1]);
            const auto close_read = utils::finally([&] { ::close(pipe_fds[0]); });

            uint8_t ok = 0;
            uint64_t count = 0;
            std::vector<uint64_t> rvas{};
            std::string child_error{};

            if (read_all_fd(pipe_fds[0], &ok, sizeof(ok)) && read_all_fd(pipe_fds[0], &count, sizeof(count)))
            {
                if (ok != 0)
                {
                    rvas.resize(static_cast<size_t>(count));
                    if (count > 0 && !read_all_fd(pipe_fds[0], rvas.data(), rvas.size() * sizeof(uint64_t)))
                    {
                        ok = 0;
                        child_error = "truncated block list from discovery helper";
                    }
                }
                else
                {
                    child_error.resize(static_cast<size_t>(std::min<uint64_t>(count, 4096)));
                    if (!child_error.empty())
                    {
                        (void)read_all_fd(pipe_fds[0], child_error.data(), child_error.size());
                    }
                }
            }
            else
            {
                child_error = "discovery helper exited without sending block list";
            }

            int status = 0;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR)
            {
            }

            if (ok == 0)
            {
                throw std::runtime_error(child_error.empty() ? "fast-decomp discovery helper failed" : child_error);
            }
            return rvas;
        }
#endif
    } // namespace

    bool has_fast_decomp_support()
    {
#ifdef SOGEN_ENABLE_FAST_DECOMP
        return true;
#else
        return false;
#endif
    }

    std::optional<std::filesystem::path> resolve_module_host_path(const fuzzer_config& config, const std::string_view module_name)
    {
        auto app_host = resolve_guest_path_in_root(config.emulation_root, config.application);
        if (module_name.empty())
        {
            if (app_host)
            {
                return app_host;
            }
            std::error_code ec{};
            std::filesystem::path direct{config.application};
            if (std::filesystem::is_regular_file(direct, ec))
            {
                return direct;
            }
            return std::nullopt;
        }

        if (const auto direct_guest = resolve_guest_path_in_root(config.emulation_root, module_name))
        {
            return direct_guest;
        }

        if (app_host)
        {
            const auto app_dir = app_host->parent_path();
            if (const auto sibling = find_module_in_directory(app_dir, module_name))
            {
                return sibling;
            }
            if (const auto parent = app_dir.parent_path(); !parent.empty() && parent != app_dir)
            {
                if (const auto in_tree = find_module_recursive(parent, module_name, 2))
                {
                    return in_tree;
                }
            }
        }

        if (!config.emulation_root.empty())
        {
            const std::filesystem::path filesys_c = config.emulation_root / "filesys" / "c";
            for (const std::string_view sys_dir : {"windows/system32", "windows/syswow64"})
            {
                std::filesystem::path current = filesys_c;
                bool ok = true;
                size_t pos = 0;
                while (pos < sys_dir.size())
                {
                    const auto slash = sys_dir.find('/', pos);
                    const auto part = sys_dir.substr(pos, slash == std::string_view::npos ? std::string_view::npos : slash - pos);
                    const auto next = find_child_case_insensitive(current, part);
                    if (!next)
                    {
                        ok = false;
                        break;
                    }
                    current = *next;
                    if (slash == std::string_view::npos)
                    {
                        break;
                    }
                    pos = slash + 1;
                }
                if (ok)
                {
                    if (const auto sys_match = find_module_in_directory(current, module_name))
                    {
                        return sys_match;
                    }
                }
            }
        }

        return std::nullopt;
    }

    std::vector<uint64_t> discover_block_rvas_for_file(const std::filesystem::path& path, const size_t jobs)
    {
#ifdef SOGEN_ENABLE_FAST_DECOMP
        const auto utf8_path = path.string();
        uint64_t* raw_rvas = nullptr;
        size_t count = 0;
        std::array<char, 512> err_buf{};

        const auto rc = sogen_fast_decomp_discover_block_rvas_file(utf8_path.c_str(), effective_discovery_jobs(jobs), &raw_rvas, &count,
                                                                   err_buf.data(), err_buf.size());
        const auto free_rvas = utils::finally([&] {
            if (raw_rvas != nullptr)
            {
                sogen_fast_decomp_free_block_rvas(raw_rvas, count);
            }
        });

        if (rc != 0)
        {
            throw std::runtime_error(std::string("fast-decomp failed for ") + utf8_path + ": " + err_buf.data());
        }

        return {raw_rvas, raw_rvas + count};
#else
        (void)path;
        (void)jobs;
        return {};
#endif
    }

    std::vector<uint64_t> discover_block_rvas_for_bytes(const std::span<const std::byte> bytes, const size_t jobs)
    {
#ifdef SOGEN_ENABLE_FAST_DECOMP
        uint64_t* raw_rvas = nullptr;
        size_t count = 0;
        std::array<char, 512> err_buf{};

        const auto rc =
            sogen_fast_decomp_discover_block_rvas_bytes(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(),
                                                        effective_discovery_jobs(jobs), &raw_rvas, &count, err_buf.data(), err_buf.size());
        const auto free_rvas = utils::finally([&] {
            if (raw_rvas != nullptr)
            {
                sogen_fast_decomp_free_block_rvas(raw_rvas, count);
            }
        });

        if (rc != 0)
        {
            throw std::runtime_error(std::string("fast-decomp failed for in-memory module: ") + err_buf.data());
        }

        return {raw_rvas, raw_rvas + count};
#else
        (void)bytes;
        (void)jobs;
        return {};
#endif
    }

    upfront_coverage_plan discover_upfront_coverage_blocks(const fuzzer_config& config,
                                                           const std::span<const coverage_module_target> targets)
    {
        upfront_coverage_plan plan{};
        plan.modules.reserve(targets.size());
        for (const auto& target : targets)
        {
            if (!target.module_name.empty() && !std::ranges::any_of(plan.modules, [&](const std::string& existing) {
                    return module_name_matches(existing, target.module_name);
                }))
            {
                plan.modules.push_back(target.module_name);
            }
        }

        if (config.coverage_mode != coverage_instrumentation_mode::static_blocks || !has_fast_decomp_support() ||
            resolve_backend_type(config) != backend_type::kvm)
        {
            return plan;
        }

        const bool use_default_executable = targets.empty();
        std::vector<coverage_module_target> effective_targets(targets.begin(), targets.end());
        if (use_default_executable)
        {
            effective_targets.push_back(coverage_module_target{});
        }

        for (const auto& target : effective_targets)
        {
            std::optional<std::filesystem::path> host_path{};
            if (target.host_path)
            {
                std::error_code ec{};
                if (std::filesystem::is_regular_file(*target.host_path, ec))
                {
                    host_path = *target.host_path;
                }
            }
            if (!host_path)
            {
                host_path = resolve_module_host_path(config, target.module_name);
            }
            if (!host_path)
            {
                continue;
            }

            try
            {
                const auto started = std::chrono::steady_clock::now();
#ifdef _WIN32
                auto rvas = discover_block_rvas_for_file(*host_path, 0);
#else
                auto rvas = discover_block_rvas_isolated(*host_path, 0);
#endif
                const auto elapsed_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();

                const auto display_name = !target.module_name.empty() ? target.module_name : host_path->filename().string();
                std::printf("Discovered %zu static basic blocks for %s in %" PRId64 " ms\n", rvas.size(), display_name.c_str(),
                            static_cast<int64_t>(elapsed_ms));
                std::fflush(stdout);

                const auto canonical_name = host_path->filename().string();
                if (!std::ranges::any_of(plan.static_blocks, [&](const discovered_module_blocks& entry) {
                        return module_name_matches(entry.module_name, canonical_name);
                    }))
                {
                    plan.static_blocks.push_back(discovered_module_blocks{
                        .module_name = canonical_name,
                        .block_rvas = std::move(rvas),
                    });
                }
            }
            catch (const std::exception& error)
            {
                std::fprintf(stderr, "Warning: static block discovery failed for %s (%s); skipping static blocks for this module\n",
                             host_path->filename().string().c_str(), error.what());
            }
        }

        if (plan.static_blocks.size() > 1)
        {
            std::printf("Total static basic blocks: %" PRIu64 " across %zu modules\n", plan.total_static_blocks(),
                        plan.static_blocks.size());
            std::fflush(stdout);
        }

        return plan;
    }
} // namespace sogen::fuzzer_app
