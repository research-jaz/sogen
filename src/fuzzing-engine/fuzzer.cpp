#include "fuzzer.hpp"
#include "input_generator.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cinttypes>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <stdexcept>
#include <unordered_set>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sched.h>
#include <sys/prctl.h>
#endif
#endif

#include <utils/finally.hpp>
#include <utils/string.hpp>
#include <utils/timer.hpp>

namespace sogen::fuzzer
{
    namespace
    {
        uint64_t hash_input(const std::span<const uint8_t> input)
        {
            uint64_t hash = 0xcbf29ce484222325ULL;
            for (const auto byte : input)
            {
                hash = (hash ^ byte) * 0x100000001b3ULL;
            }
            return hash;
        }

        std::string format_binary_data(const std::span<const uint8_t> input)
        {
            std::string data;
            std::string bytes;
            std::string text;

            const auto wrap_line = [&] {
                if (bytes.empty())
                {
                    return;
                }

                while (bytes.size() < 16 * 3)
                {
                    bytes.push_back(' ');
                }

                data += bytes;
                data += "| ";
                data += text;
                data += "\n";

                bytes.clear();
                text.clear();
            };

            for (size_t i = 0; i < input.size(); ++i)
            {
                if (i % 16 == 0)
                {
                    wrap_line();
                }

                const auto in = input[i];
                bytes += sogen::utils::string::va("%02X ", static_cast<uint32_t>(in));
                text.push_back(std::isprint(in) ? static_cast<char>(in) : '.');
            }

            wrap_line();
            return data;
        }

        bool write_file_atomically(const std::filesystem::path& target, const void* data, const size_t size, const uint64_t unique_id)
        {
            std::error_code error{};
            std::filesystem::create_directories(target.parent_path(), error);

            auto temp = target;
            temp += ".tmp." + std::to_string(unique_id);
            {
                std::ofstream file{temp, std::ios::binary | std::ios::trunc};
                if (!file)
                {
                    return false;
                }
                if (size > 0)
                {
                    file.write(static_cast<const char*>(data), static_cast<std::streamsize>(size));
                }
                file.flush();
                if (!file)
                {
                    file.close();
                    std::filesystem::remove(temp, error);
                    return false;
                }
            }

            std::filesystem::rename(temp, target, error);
            if (error)
            {
                std::filesystem::remove(temp, error);
                return false;
            }
            return true;
        }

        std::string normalize_extension(std::string ext)
        {
            if (ext.empty())
            {
                return ".bin";
            }
            if (ext[0] != '.')
            {
                ext.insert(ext.begin(), '.');
            }
            return ext;
        }

        std::optional<std::pair<uint64_t, bool>> parse_existing_crash_filename(const std::string_view filename)
        {
            if (filename.ends_with(".site") || filename.find(".tmp.") != std::string_view::npos)
            {
                return std::nullopt;
            }

            bool is_unique = false;
            std::string_view rest{};
            if (filename.starts_with("unique-"))
            {
                is_unique = true;
                rest = filename.substr(7);
            }
            else if (filename.starts_with("crash-"))
            {
                rest = filename.substr(6);
            }
            else
            {
                return std::nullopt;
            }

            if (rest.size() < 17 || rest[16] != '-')
            {
                return std::nullopt;
            }

            uint64_t sig = 0;
            for (size_t i = 0; i < 16; ++i)
            {
                const char ch = rest[i];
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
                sig = (sig << 4) | digit;
            }

            return std::pair{sig, is_unique};
        }

        struct alignas(64) padded_counter
        {
            std::atomic_uint64_t value{0};
            std::atomic_uint64_t timeouts{0};
        };

        std::string format_coverage_summary(const uint64_t covered, const uint64_t total_blocks)
        {
            if (total_blocks > 0)
            {
                const double pct = (static_cast<double>(covered) * 100.0) / static_cast<double>(total_blocks);
                return sogen::utils::string::va("%" PRIu64 " / %" PRIu64 " (%.2f%%)", covered, total_blocks, pct);
            }
            return sogen::utils::string::va("%" PRIu64, covered);
        }

        void print_status_line(const uint64_t executions_per_sec, const uint64_t executions_total, const size_t corpus_size,
                               const size_t corpus_capacity, const int64_t last_cov_seconds, const uint64_t covered,
                               const uint64_t total_blocks, const uint64_t timeouts_total, const uint64_t total_crashes,
                               const uint64_t unique_crashes)
        {
            const auto coverage_text = format_coverage_summary(covered, total_blocks);
            const double timeout_pct =
                executions_total > 0
                    ? (std::min)(100.0, (static_cast<double>(timeouts_total) * 100.0) / static_cast<double>(executions_total))
                    : 0.0;
            printf("Executions/s: %" PRIu64 " (total %" PRIu64 ") - Corpus: %zu/%zu - LastCov: %" PRIi64
                   "s - Coverage: %s - Timeouts: %" PRIu64 " (%.2f%%) - Crashes: %" PRIu64 " (%" PRIu64 " unique)\n",
                   executions_per_sec, executions_total, corpus_size, corpus_capacity, last_cov_seconds, coverage_text.c_str(),
                   timeouts_total, timeout_pct, total_crashes, unique_crashes);
            fflush(stdout);
        }

        class fuzzing_context
        {
          public:
            fuzzing_context(input_generator& generator, fuzzing_handler& handler, const run_options& options)
                : generator(generator),
                  handler(handler),
                  worker_executions_(options.concurrency),
                  crash_directory_(options.crash_directory),
                  input_extension_(normalize_extension(options.input_extension)),
                  max_crashes_per_signature_(options.max_crashes_per_signature)
            {
                this->load_existing_crashes();
            }

            void add_execution(const size_t worker_index)
            {
                this->worker_executions_[worker_index].value.fetch_add(1, std::memory_order_relaxed);
            }

            void add_timeout(const size_t worker_index)
            {
                this->worker_executions_[worker_index].timeouts.fetch_add(1, std::memory_order_relaxed);
            }

            uint64_t drain_executions()
            {
                uint64_t total = 0;
                for (auto& counter : this->worker_executions_)
                {
                    total += counter.value.exchange(0, std::memory_order_relaxed);
                }
                return total;
            }

            uint64_t drain_timeouts()
            {
                uint64_t total = 0;
                for (auto& counter : this->worker_executions_)
                {
                    total += counter.timeouts.exchange(0, std::memory_order_relaxed);
                }
                return total;
            }

            void stop()
            {
                bool changed{};
                {
                    const std::lock_guard lock{this->stop_mutex_};
                    changed = !this->stop_.exchange(true);
                }
                if (changed)
                {
                    this->stop_condition_.notify_all();
                }
            }

            bool should_stop()
            {
                if (this->stop_.load())
                {
                    return true;
                }

                if (!this->handler.stop())
                {
                    return false;
                }

                this->stop();
                return true;
            }

            bool wait_for_stop(const std::chrono::milliseconds timeout)
            {
                std::unique_lock lock{this->stop_mutex_};
                return this->stop_condition_.wait_for(lock, timeout, [&] { return this->stop_.load(); });
            }

            bool mark_coverage(const uint64_t address)
            {
                constexpr auto bits = coverage_words * 64;
                const auto mixed = address ^ (address >> 17) ^ (address >> 37);
                const auto bit = static_cast<size_t>(mixed & (bits - 1));
                const auto mask = uint64_t{1} << (bit % 64);
                auto& word = this->coverage_[bit / 64];
                if ((word.load(std::memory_order_relaxed) & mask) != 0)
                {
                    return false;
                }
                if ((word.fetch_or(mask, std::memory_order_relaxed) & mask) != 0)
                {
                    return false;
                }

                this->coverage_features.fetch_add(1, std::memory_order_relaxed);
                return true;
            }

            void record_crash(const std::span<const uint8_t> input, const uint64_t signature, const std::string_view site)
            {
                this->total_crashes.fetch_add(1, std::memory_order_relaxed);

                bool within_budget = false;
                bool first_for_signature = false;
                {
                    const std::lock_guard lock{this->crash_mutex_};
                    auto& count = this->crashes_per_signature_[signature];
                    within_budget = this->max_crashes_per_signature_ == 0 || count < this->max_crashes_per_signature_;
                    if (within_budget)
                    {
                        ++count;
                    }
                    first_for_signature = this->reported_signatures_.insert(signature).second;
                    if (first_for_signature)
                    {
                        this->unique_crashes.fetch_add(1, std::memory_order_relaxed);
                    }
                }

                if (!within_budget || this->crash_directory_.empty())
                {
                    return;
                }

                const auto input_hash = hash_input(input);
                const std::string suffix =
                    sogen::utils::string::va("%016" PRIx64 "-%016" PRIx64 "-%zu%.*s", signature, input_hash, input.size(),
                                             static_cast<int>(this->input_extension_.size()), this->input_extension_.data());
                const auto unique_path = this->crash_directory_ / ("unique-" + suffix);
                const auto dup_path = this->crash_directory_ / ("crash-" + suffix);
                const auto& path = first_for_signature ? unique_path : dup_path;

                std::error_code error{};
                const bool already_saved =
                    std::filesystem::exists(unique_path, error) || (!first_for_signature && std::filesystem::exists(dup_path, error));
                if (!already_saved)
                {
                    const auto unique_id = this->temp_counter_.fetch_add(1, std::memory_order_relaxed);
                    if (!write_file_atomically(path, input.data(), input.size(), unique_id))
                    {
                        std::fprintf(stderr, "Warning: failed to save crash reproducer to %s\n", path.string().c_str());
                    }
                    else if (!site.empty())
                    {
                        auto sidecar = path;
                        sidecar += ".site";
                        const auto line = std::string(site) + "\n";
                        (void)write_file_atomically(sidecar, line.data(), line.size(), unique_id);
                    }
                }

                if (!first_for_signature)
                {
                    return;
                }

                constexpr size_t max_dump = 256;
                const auto dump = input.subspan(0, std::min(input.size(), max_dump));
                std::string text = sogen::utils::string::va("\nFound unique crash for input (length %zu, saved to %s%s):\n", input.size(),
                                                            path.string().c_str(), input.size() > max_dump ? ", dump truncated" : "");
                text += format_binary_data(dump);
                printf("%.*s\n", static_cast<int>(text.size()), text.c_str());
            }

            input_generator& generator;
            fuzzing_handler& handler;
            std::atomic_uint64_t coverage_features{0};
            std::atomic_uint64_t total_crashes{0};
            std::atomic_uint64_t unique_crashes{0};

          private:
            void load_existing_crashes()
            {
                if (this->crash_directory_.empty())
                {
                    return;
                }

                std::error_code error{};
                if (!std::filesystem::is_directory(this->crash_directory_, error))
                {
                    return;
                }

                for (const auto& entry : std::filesystem::directory_iterator(this->crash_directory_, error))
                {
                    if (!entry.is_regular_file(error))
                    {
                        continue;
                    }

                    const auto parsed = parse_existing_crash_filename(entry.path().filename().string());
                    if (!parsed)
                    {
                        continue;
                    }

                    const auto [sig, is_unique] = *parsed;
                    ++this->crashes_per_signature_[sig];
                    if (is_unique || this->reported_signatures_.find(sig) == this->reported_signatures_.end())
                    {
                        this->reported_signatures_.insert(sig);
                    }
                }

                this->unique_crashes.store(this->reported_signatures_.size(), std::memory_order_relaxed);
            }

            static constexpr size_t coverage_words = (size_t{1} << 20) / 64;
            std::array<std::atomic_uint64_t, coverage_words> coverage_{};

            std::deque<padded_counter> worker_executions_{};

            std::filesystem::path crash_directory_{};
            std::string input_extension_{".bin"};
            size_t max_crashes_per_signature_{};
            std::mutex crash_mutex_{};
            std::map<uint64_t, size_t> crashes_per_signature_{};
            std::set<uint64_t> reported_signatures_{};
            std::atomic_uint64_t temp_counter_{1};

            std::atomic_bool stop_{false};
            std::mutex stop_mutex_{};
            std::condition_variable stop_condition_{};
        };

        void perform_fuzzing_iteration(fuzzing_context& context, executer& executer, const size_t worker_index)
        {
            context.add_execution(worker_index);
            context.generator.access_input([&](const std::span<const uint8_t> input) -> std::optional<input_score> {
                input_score score{};
                thread_local std::unordered_set<uint64_t> iteration_coverage{};
                iteration_coverage.clear();

                const auto res = executer.execute(input, [&](const uint64_t address) {
                    ++score.blocks;
                    iteration_coverage.insert(address);
                });

                if (res == execution_result::error)
                {
                    context.record_crash(input, executer.failure_signature(), executer.failure_site());
                    return std::nullopt;
                }
                if (res == execution_result::timeout)
                {
                    context.add_timeout(worker_index);
                }

                if (!executer.has_coverage_feedback())
                {
                    return std::nullopt;
                }

                for (const auto address : iteration_coverage)
                {
                    if (context.mark_coverage(address))
                    {
                        ++score.new_coverage;
                    }
                }

                if (executer.has_incremental_coverage() && score.new_coverage == 0)
                {
                    return std::nullopt;
                }

                if (score.new_coverage > 0 && executer.has_incremental_coverage())
                {
                    uint64_t full_blocks = 0;
                    thread_local std::unordered_set<uint64_t> full_coverage{};
                    full_coverage.clear();
                    const auto full_res = executer.execute_full_coverage(input, [&](const uint64_t address) {
                        ++full_blocks;
                        full_coverage.insert(address);
                    });
                    if (full_res == execution_result::error || full_coverage.empty())
                    {
                        return std::nullopt;
                    }
                    for (const auto address : full_coverage)
                    {
                        if (context.mark_coverage(address))
                        {
                            ++score.new_coverage;
                        }
                    }
                    score.blocks = (std::max)(score.blocks, full_blocks);
                    iteration_coverage.swap(full_coverage);
                }

                score.coverage.assign(iteration_coverage.begin(), iteration_coverage.end());
                return score;
            });
        }

        void replay_initial_input(fuzzing_context& context, executer& executer, initial_input input)
        {
            try
            {
                input_score score{};
                thread_local std::unordered_set<uint64_t> iteration_coverage{};
                iteration_coverage.clear();

                const auto res = executer.execute_full_coverage(input.data, [&](const uint64_t address) {
                    ++score.blocks;
                    iteration_coverage.insert(address);
                });

                if (res == execution_result::error)
                {
                    context.record_crash(input.data, executer.failure_signature(), executer.failure_site());
                    return;
                }

                for (const auto address : iteration_coverage)
                {
                    if (context.mark_coverage(address))
                    {
                        ++score.new_coverage;
                    }
                }

                score.coverage.assign(iteration_coverage.begin(), iteration_coverage.end());
                context.generator.store_replayed_input(std::move(input), std::move(score));
            }
            catch (const std::bad_alloc&)
            {
                executer.restore_snapshot();
            }
        }

        void run_worker(fuzzing_context& context, std::unique_ptr<executer> executer, const size_t worker_index)
        {
            while (!context.should_stop())
            {
                try
                {
                    perform_fuzzing_iteration(context, *executer, worker_index);
                }
                catch (const std::bad_alloc&)
                {
                    executer->restore_snapshot();
                }
            }
        }

        class worker_pool
        {
          public:
            worker_pool(fuzzing_context& context, const size_t concurrency)
                : context_(&context)
            {
                if (concurrency == 0)
                {
                    throw std::invalid_argument("Fuzzer concurrency must be at least one");
                }

                this->workers_.reserve(concurrency);
                if (concurrency == 1)
                {
                    auto executer = context.handler.make_executer(0);
                    if (executer->has_coverage_feedback())
                    {
                        auto initial_inputs = context.generator.take_initial_inputs_for_replay();
                        for (auto& input : initial_inputs)
                        {
                            if (context.should_stop())
                            {
                                break;
                            }
                            replay_initial_input(context, *executer, std::move(input));
                        }
                        if (!initial_inputs.empty())
                        {
                            printf("Loaded %zu corpus input(s) (Coverage: %" PRIu64 ")\n", context.generator.get_corpus_size(),
                                   context.coverage_features.load());
                            fflush(stdout);
                        }
                    }
                    this->workers_.emplace_back(
                        [&context, exec = std::move(executer)]() mutable { run_worker(context, std::move(exec), 0); });
                    return;
                }

                struct startup_barrier
                {
                    std::mutex mutex{};
                    std::condition_variable ready_cv{};
                    std::condition_variable phase_cv{};
                    std::condition_variable init_slot_cv{};
                    size_t active_inits{0};
                    size_t max_concurrent_inits{16};
                    size_t ready_count{0};
                    size_t coverage_workers{0};
                    size_t replay_done_count{0};
                    bool replay_phase{false};
                    bool released{false};
                    bool aborted{false};
                    std::vector<initial_input> initial_inputs{};
                    std::atomic_size_t next_initial{0};
                    std::exception_ptr first_error{};
                };

                auto barrier = std::make_shared<startup_barrier>();

                for (size_t i = 0; i < concurrency; ++i)
                {
                    this->workers_.emplace_back([&context, barrier, concurrency, worker_index = i] {
                        {
                            std::unique_lock lock{barrier->mutex};
                            barrier->init_slot_cv.wait(
                                lock, [&] { return barrier->aborted || barrier->active_inits < barrier->max_concurrent_inits; });
                            if (barrier->aborted)
                            {
                                ++barrier->ready_count;
                                if (barrier->ready_count == concurrency)
                                {
                                    barrier->ready_cv.notify_one();
                                }
                                return;
                            }
                            ++barrier->active_inits;
                        }

                        std::unique_ptr<executer> exec{};
                        try
                        {
                            exec = context.handler.make_executer(worker_index);
                        }
                        catch (...)
                        {
                            const std::lock_guard lock{barrier->mutex};
                            --barrier->active_inits;
                            if (!barrier->first_error)
                            {
                                barrier->first_error = std::current_exception();
                            }
                            ++barrier->ready_count;
                            barrier->init_slot_cv.notify_one();
                            if (barrier->ready_count == concurrency)
                            {
                                barrier->ready_cv.notify_one();
                            }
                            return;
                        }

                        const bool has_coverage = exec->has_coverage_feedback();
                        {
                            std::unique_lock lock{barrier->mutex};
                            --barrier->active_inits;
                            barrier->init_slot_cv.notify_one();
                            ++barrier->ready_count;
                            if (has_coverage)
                            {
                                ++barrier->coverage_workers;
                            }
                            if (barrier->ready_count == concurrency)
                            {
                                barrier->ready_cv.notify_one();
                            }
                            barrier->phase_cv.wait(lock, [&] { return barrier->replay_phase || barrier->released || barrier->aborted; });
                            if (barrier->aborted)
                            {
                                return;
                            }
                        }

                        if (barrier->replay_phase && has_coverage)
                        {
                            const auto total = barrier->initial_inputs.size();
                            while (!context.should_stop())
                            {
                                const auto idx = barrier->next_initial.fetch_add(1, std::memory_order_relaxed);
                                if (idx >= total)
                                {
                                    break;
                                }
                                replay_initial_input(context, *exec, std::move(barrier->initial_inputs[idx]));
                            }

                            std::unique_lock lock{barrier->mutex};
                            ++barrier->replay_done_count;
                            if (barrier->replay_done_count == barrier->coverage_workers)
                            {
                                barrier->ready_cv.notify_one();
                            }
                            barrier->phase_cv.wait(lock, [&] { return barrier->released || barrier->aborted; });
                            if (barrier->aborted)
                            {
                                return;
                            }
                        }
                        else if (barrier->replay_phase)
                        {
                            std::unique_lock lock{barrier->mutex};
                            barrier->phase_cv.wait(lock, [&] { return barrier->released || barrier->aborted; });
                            if (barrier->aborted)
                            {
                                return;
                            }
                        }

                        run_worker(context, std::move(exec), worker_index);
                    });
                }

                {
                    std::unique_lock lock{barrier->mutex};
                    barrier->ready_cv.wait(lock, [&] { return barrier->ready_count == concurrency; });
                    if (barrier->first_error)
                    {
                        barrier->aborted = true;
                        lock.unlock();
                        barrier->init_slot_cv.notify_all();
                        barrier->phase_cv.notify_all();
                        for (auto& worker : this->workers_)
                        {
                            if (worker.joinable())
                            {
                                worker.join();
                            }
                        }
                        std::rethrow_exception(barrier->first_error);
                    }

                    context.handler.release_worker_init_state();

                    if (barrier->coverage_workers > 0)
                    {
                        barrier->initial_inputs = context.generator.take_initial_inputs_for_replay();
                    }

                    if (!barrier->initial_inputs.empty())
                    {
                        barrier->replay_phase = true;
                        lock.unlock();
                        barrier->phase_cv.notify_all();

                        lock.lock();
                        barrier->ready_cv.wait(lock, [&] { return barrier->replay_done_count == barrier->coverage_workers; });
                        printf("Loaded %zu corpus input(s) (Coverage: %" PRIu64 ")\n", context.generator.get_corpus_size(),
                               context.coverage_features.load());
                        fflush(stdout);
                    }

                    barrier->released = true;
                }
                barrier->phase_cv.notify_all();
            }

            worker_pool(const worker_pool&) = delete;
            worker_pool& operator=(const worker_pool&) = delete;

            ~worker_pool()
            {
                this->context_->stop();
                for (auto& worker : this->workers_)
                {
                    if (worker.joinable())
                    {
                        worker.join();
                    }
                }
            }

          private:
            fuzzing_context* context_{};
            std::vector<std::thread> workers_{};
        };

#ifndef _WIN32
        volatile sig_atomic_t g_mp_child_stop = 0;

        void mp_child_signal_handler(int)
        {
            g_mp_child_stop = 1;
        }

        enum class mp_phase : uint32_t
        {
            init = 0,
            replay = 1,
            fuzz = 2,
            abort = 3,
        };

        enum class mp_msg_type : uint32_t
        {
            ready = 1,
            init_error = 2,
            replay_done = 3,
            candidate = 4,
            crash = 5,
        };

        struct mp_msg_header
        {
            uint32_t type{};
            uint32_t payload_size{};
        };

        constexpr uint32_t mp_invalid_initial_index = 0xFFFFFFFFu;
        constexpr uint32_t mp_max_payload_size = 64u * 1024u * 1024u;
        constexpr size_t mp_coverage_words = (size_t{1} << 20) / 64;

        struct mp_shared_state
        {
            alignas(64) std::atomic_bool stop{false};
            alignas(64) std::atomic<uint32_t> phase{static_cast<uint32_t>(mp_phase::init)};
            alignas(64) std::atomic_uint64_t corpus_version{0};
            alignas(64) std::atomic_uint64_t next_initial{0};
            alignas(64) std::atomic_uint64_t coverage_features{0};
            alignas(64) std::array<std::atomic_uint64_t, mp_coverage_words> coverage{};
        };

        static_assert(std::atomic_uint64_t::is_always_lock_free);
        static_assert(alignof(mp_shared_state) == 64);
        static_assert(sizeof(mp_shared_state) % 64 == 0);

        padded_counter* mp_worker_counters(mp_shared_state* shared)
        {
            return reinterpret_cast<padded_counter*>(reinterpret_cast<std::byte*>(shared) + sizeof(mp_shared_state));
        }

        bool mp_mark_coverage(mp_shared_state& shared, const uint64_t address)
        {
            constexpr auto bits = mp_coverage_words * 64;
            const auto mixed = address ^ (address >> 17) ^ (address >> 37);
            const auto bit = static_cast<size_t>(mixed & (bits - 1));
            const auto mask = uint64_t{1} << (bit % 64);
            auto& word = shared.coverage[bit / 64];
            if ((word.load(std::memory_order_relaxed) & mask) != 0)
            {
                return false;
            }
            if ((word.fetch_or(mask, std::memory_order_relaxed) & mask) != 0)
            {
                return false;
            }

            shared.coverage_features.fetch_add(1, std::memory_order_relaxed);
            return true;
        }

        struct mp_shared_mapping
        {
            mp_shared_state* state{nullptr};
            size_t concurrency{0};
            size_t mapped_size{0};

            explicit mp_shared_mapping(const size_t workers)
                : concurrency(workers),
                  mapped_size(sizeof(mp_shared_state) + workers * sizeof(padded_counter))
            {
                void* mem = ::mmap(nullptr, this->mapped_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
                if (mem == MAP_FAILED)
                {
                    throw std::runtime_error("Failed to allocate shared memory for multi-process fuzzer");
                }
                this->state = new (mem) mp_shared_state{};
                auto* counters = mp_worker_counters(this->state);
                for (size_t i = 0; i < workers; ++i)
                {
                    new (&counters[i]) padded_counter{};
                }
            }

            ~mp_shared_mapping()
            {
                if (this->state != nullptr)
                {
                    auto* counters = mp_worker_counters(this->state);
                    for (size_t i = 0; i < this->concurrency; ++i)
                    {
                        counters[i].~padded_counter();
                    }
                    this->state->~mp_shared_state();
                    ::munmap(this->state, this->mapped_size);
                }
            }

            mp_shared_mapping(const mp_shared_mapping&) = delete;
            mp_shared_mapping& operator=(const mp_shared_mapping&) = delete;
        };

        struct mp_ipc_directory
        {
            std::filesystem::path path{};

            mp_ipc_directory()
            {
                const auto name = "sogen-fuzzer-ipc-" + std::to_string(::getpid()) + "-" + std::to_string(std::random_device{}());
#ifdef __linux__
                {
                    std::error_code error{};
                    const std::filesystem::path shm_root{"/dev/shm"};
                    if (std::filesystem::is_directory(shm_root, error))
                    {
                        const auto space = std::filesystem::space(shm_root, error);
                        constexpr uint64_t min_shm_available = 64ULL * 1024 * 1024;
                        if (!error && space.available >= min_shm_available)
                        {
                            const auto candidate = shm_root / name;
                            if (std::filesystem::create_directories(candidate, error) && !error)
                            {
                                this->path = candidate;
                                return;
                            }
                        }
                    }
                }
#endif
                this->path = std::filesystem::temp_directory_path() / name;
                std::filesystem::create_directories(this->path);
            }

            ~mp_ipc_directory()
            {
                if (!this->path.empty())
                {
                    std::error_code error{};
                    std::filesystem::remove_all(this->path, error);
                }
            }

            mp_ipc_directory(const mp_ipc_directory&) = delete;
            mp_ipc_directory& operator=(const mp_ipc_directory&) = delete;
        };

        bool write_all_fd(const int fd, const void* data, const size_t size)
        {
            const auto* ptr = static_cast<const uint8_t*>(data);
            size_t written = 0;
            while (written < size)
            {
                const ssize_t rc = ::write(fd, ptr + written, size - written);
                if (rc > 0)
                {
                    written += static_cast<size_t>(rc);
                    continue;
                }
                if (rc < 0 && errno == EINTR)
                {
                    if (g_mp_child_stop != 0)
                    {
                        return false;
                    }
                    continue;
                }
                return false;
            }
            return true;
        }

        bool send_mp_message(const int fd, const mp_msg_type type, const std::span<const uint8_t> payload)
        {
            if (payload.size() > mp_max_payload_size)
            {
                return false;
            }
            const mp_msg_header header{
                .type = static_cast<uint32_t>(type),
                .payload_size = static_cast<uint32_t>(payload.size()),
            };
            if (!write_all_fd(fd, &header, sizeof(header)))
            {
                return false;
            }
            return payload.empty() || write_all_fd(fd, payload.data(), payload.size());
        }

        bool write_file_atomic_posix(const std::filesystem::path& target, const std::filesystem::path& temp, const void* header,
                                     const size_t header_size, const void* body, const size_t body_size)
        {
            const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (fd < 0)
            {
                return false;
            }

            const bool ok_hdr = header_size == 0 || write_all_fd(fd, header, header_size);
            const bool ok_body = ok_hdr && (body_size == 0 || write_all_fd(fd, body, body_size));
            const int closed = ::close(fd);
            if (!ok_body || closed != 0)
            {
                ::unlink(temp.c_str());
                return false;
            }

            if (::rename(temp.c_str(), target.c_str()) != 0)
            {
                ::unlink(temp.c_str());
                return false;
            }
            return true;
        }

        bool read_entire_file_posix(const std::filesystem::path& path, std::vector<uint8_t>& out)
        {
            const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0)
            {
                return false;
            }

            out.clear();
            std::array<uint8_t, 65536> chunk{};
            for (;;)
            {
                const ssize_t rc = ::read(fd, chunk.data(), chunk.size());
                if (rc > 0)
                {
                    out.insert(out.end(), chunk.begin(), chunk.begin() + rc);
                    continue;
                }
                if (rc == 0)
                {
                    break;
                }
                if (errno == EINTR)
                {
                    continue;
                }
                ::close(fd);
                return false;
            }
            ::close(fd);
            return true;
        }

        std::filesystem::path mp_slot_file_path(const std::filesystem::path& ipc_dir, const size_t slot)
        {
            return ipc_dir / ("slot-" + std::to_string(slot) + ".bin");
        }

        bool publish_corpus_snapshot_files(const input_generator& generator, const std::filesystem::path& ipc_dir,
                                           std::array<uint64_t, input_generator::max_corpus_size()>& published_slot_generations,
                                           mp_shared_state& shared, const uint64_t version)
        {
            const auto payloads = generator.get_corpus_slot_payloads();
            for (size_t i = 0; i < payloads.size() && i < published_slot_generations.size(); ++i)
            {
                const auto [slot_gen, data] = payloads[i];
                if (slot_gen == published_slot_generations[i])
                {
                    continue;
                }

                const auto slot_path = mp_slot_file_path(ipc_dir, i);
                auto temp_path = slot_path;
                temp_path += ".tmp." + std::to_string(slot_gen);
                const void* body = (data && !data->empty()) ? data->data() : nullptr;
                const size_t body_size = data ? data->size() : 0;
                if (!write_file_atomic_posix(slot_path, temp_path, &slot_gen, sizeof(slot_gen), body, body_size))
                {
                    return false;
                }
                published_slot_generations[i] = slot_gen;
            }

            const auto meta_bytes = generator.serialize_corpus_meta(version);
            const auto meta_path = ipc_dir / "meta.bin";
            auto meta_temp = meta_path;
            meta_temp += ".tmp." + std::to_string(version);
            if (!write_file_atomic_posix(meta_path, meta_temp, nullptr, 0, meta_bytes.data(), meta_bytes.size()))
            {
                return false;
            }

            shared.corpus_version.store(version, std::memory_order_release);
            return true;
        }

        bool load_corpus_snapshot_files(const std::filesystem::path& ipc_dir, corpus_snapshot& inout)
        {
            std::vector<uint8_t> meta_bytes{};
            if (!read_entire_file_posix(ipc_dir / "meta.bin", meta_bytes))
            {
                return false;
            }

            std::vector<size_t> dirty_slots{};
            if (!input_generator::deserialize_corpus_meta(meta_bytes, inout, dirty_slots))
            {
                return false;
            }

            const auto loaded_version = inout.version;
            inout.version = 0;
            std::vector<uint8_t> slot_bytes{};
            for (const auto slot : dirty_slots)
            {
                if (!read_entire_file_posix(mp_slot_file_path(ipc_dir, slot), slot_bytes) || slot_bytes.size() < sizeof(uint64_t))
                {
                    continue;
                }
                uint64_t file_gen = 0;
                std::memcpy(&file_gen, slot_bytes.data(), sizeof(file_gen));
                auto& entry = inout.entries[slot];
                entry.data.assign(slot_bytes.begin() + static_cast<std::ptrdiff_t>(sizeof(file_gen)), slot_bytes.end());
                entry.slot_generation = file_gen;
            }

            inout.version = loaded_version;
            return true;
        }

        void append_pod(std::vector<uint8_t>& out, const auto& value)
        {
            const auto offset = out.size();
            out.resize(offset + sizeof(value));
            std::memcpy(out.data() + offset, &value, sizeof(value));
        }

        void append_bytes(std::vector<uint8_t>& out, const void* data, const size_t size)
        {
            if (size == 0)
            {
                return;
            }
            const auto offset = out.size();
            out.resize(offset + size);
            std::memcpy(out.data() + offset, data, size);
        }

        bool send_candidate_message(const int fd, const uint64_t blocks, const uint32_t new_coverage, const uint32_t initial_index,
                                    const std::span<const uint64_t> coverage, const std::span<const uint8_t> input)
        {
            const auto cov_count = static_cast<uint32_t>(coverage.size());
            const auto input_size = static_cast<uint32_t>(input.size());
            std::vector<uint8_t> payload{};
            payload.reserve(sizeof(uint64_t) + sizeof(uint32_t) * 4 + coverage.size() * sizeof(uint64_t) + input.size());
            append_pod(payload, blocks);
            append_pod(payload, new_coverage);
            append_pod(payload, initial_index);
            append_pod(payload, cov_count);
            append_pod(payload, input_size);
            append_bytes(payload, coverage.data(), coverage.size() * sizeof(uint64_t));
            append_bytes(payload, input.data(), input.size());
            return send_mp_message(fd, mp_msg_type::candidate, payload);
        }

        bool send_crash_message(const int fd, const uint64_t signature, const std::string_view site, const std::span<const uint8_t> input)
        {
            constexpr size_t max_site_len = 4096;
            const auto clamped_site = site.substr(0, std::min(site.size(), max_site_len));
            const auto site_len = static_cast<uint32_t>(clamped_site.size());
            const auto input_size = static_cast<uint32_t>(input.size());
            std::vector<uint8_t> payload{};
            payload.reserve(sizeof(uint64_t) + sizeof(uint32_t) * 2 + clamped_site.size() + input.size());
            append_pod(payload, signature);
            append_pod(payload, site_len);
            append_pod(payload, input_size);
            append_bytes(payload, clamped_site.data(), clamped_site.size());
            append_bytes(payload, input.data(), input.size());
            return send_mp_message(fd, mp_msg_type::crash, payload);
        }

        struct mp_worker_channel
        {
            pid_t pid{-1};
            int read_fd{-1};
            bool alive{false};
            bool ready{false};
            bool has_coverage{false};
            bool replay_done{false};
            mp_msg_header header{};
            size_t header_read{0};
            std::vector<uint8_t> payload{};
            size_t payload_read{0};
        };

        void close_channel_fd(mp_worker_channel& channel)
        {
            if (channel.read_fd >= 0)
            {
                ::close(channel.read_fd);
                channel.read_fd = -1;
            }
        }

        template <typename Handler>
        bool drain_worker_channel(mp_worker_channel& channel, Handler&& on_message)
        {
            if (channel.read_fd < 0)
            {
                return false;
            }

            for (;;)
            {
                if (channel.header_read < sizeof(channel.header))
                {
                    auto* dst = reinterpret_cast<uint8_t*>(&channel.header) + channel.header_read;
                    const ssize_t rc = ::read(channel.read_fd, dst, sizeof(channel.header) - channel.header_read);
                    if (rc > 0)
                    {
                        channel.header_read += static_cast<size_t>(rc);
                        if (channel.header_read == sizeof(channel.header))
                        {
                            if (channel.header.payload_size > mp_max_payload_size)
                            {
                                close_channel_fd(channel);
                                return false;
                            }
                            channel.payload.resize(channel.header.payload_size);
                            channel.payload_read = 0;
                            if (channel.header.payload_size == 0)
                            {
                                on_message(channel, static_cast<mp_msg_type>(channel.header.type), std::span<const uint8_t>{});
                                channel.header_read = 0;
                            }
                        }
                        continue;
                    }
                    if (rc == 0)
                    {
                        close_channel_fd(channel);
                        return false;
                    }
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                    {
                        return true;
                    }
                    close_channel_fd(channel);
                    return false;
                }

                const auto remaining = channel.payload.size() - channel.payload_read;
                const ssize_t rc = ::read(channel.read_fd, channel.payload.data() + channel.payload_read, remaining);
                if (rc > 0)
                {
                    channel.payload_read += static_cast<size_t>(rc);
                    if (channel.payload_read == channel.payload.size())
                    {
                        on_message(channel, static_cast<mp_msg_type>(channel.header.type), channel.payload);
                        channel.header_read = 0;
                        channel.payload_read = 0;
                        channel.payload.clear();
                    }
                    continue;
                }
                if (rc == 0)
                {
                    close_channel_fd(channel);
                    return false;
                }
                if (errno == EINTR)
                {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    return true;
                }
                close_channel_fd(channel);
                return false;
            }
        }

        void reap_mp_workers(std::vector<mp_worker_channel>& channels, mp_shared_state& shared)
        {
            shared.stop.store(true, std::memory_order_release);
            for (auto& ch : channels)
            {
                close_channel_fd(ch);
            }

            const auto reap_nonblocking = [&]() -> size_t {
                size_t remaining = 0;
                for (auto& ch : channels)
                {
                    if (!ch.alive || ch.pid <= 0)
                    {
                        continue;
                    }
                    int status = 0;
                    const pid_t rc = ::waitpid(ch.pid, &status, WNOHANG);
                    if (rc == ch.pid || (rc < 0 && errno == ECHILD))
                    {
                        ch.alive = false;
                    }
                    else
                    {
                        ++remaining;
                    }
                }
                return remaining;
            };

            const auto wait_until = [&](const std::chrono::milliseconds limit) -> size_t {
                const auto deadline = std::chrono::steady_clock::now() + limit;
                for (;;)
                {
                    const auto remaining = reap_nonblocking();
                    if (remaining == 0 || std::chrono::steady_clock::now() >= deadline)
                    {
                        return remaining;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{10});
                }
            };

            if (wait_until(std::chrono::milliseconds{2000}) > 0)
            {
                for (const auto& ch : channels)
                {
                    if (ch.alive && ch.pid > 0)
                    {
                        ::kill(ch.pid, SIGTERM);
                    }
                }
            }

            if (wait_until(std::chrono::milliseconds{1000}) > 0)
            {
                for (const auto& ch : channels)
                {
                    if (ch.alive && ch.pid > 0)
                    {
                        ::kill(ch.pid, SIGKILL);
                    }
                }
                for (auto& ch : channels)
                {
                    if (ch.alive && ch.pid > 0)
                    {
                        int status = 0;
                        while (::waitpid(ch.pid, &status, 0) < 0 && errno == EINTR)
                        {
                        }
                        ch.alive = false;
                    }
                }
            }
        }

        std::vector<int> detect_affinity_cpus()
        {
            std::vector<int> cpus{};
#ifdef __linux__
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
                if (rc == 0)
                {
                    for (size_t cpu = 0; cpu < num_cpus; ++cpu)
                    {
                        if (CPU_ISSET_S(cpu, set_size, set))
                        {
                            cpus.push_back(static_cast<int>(cpu));
                        }
                    }
                    CPU_FREE(set);
                    break;
                }
                CPU_FREE(set);
                if (errno != EINVAL)
                {
                    break;
                }
            }

            // Order one logical CPU per physical core before SMT siblings so partial worker counts
            // (e.g. -w 4 or -w 64 on a 128-thread host) spread across distinct physical cores first.
            if (cpus.size() > 1)
            {
                std::vector<int> primaries{};
                std::vector<int> siblings{};
                primaries.reserve(cpus.size());
                siblings.reserve(cpus.size());
                std::unordered_set<std::string> seen_cores{};
                seen_cores.reserve(cpus.size());

                for (const int cpu : cpus)
                {
                    std::ifstream sibling_file{"/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/topology/thread_siblings_list"};
                    std::string sibling_key{};
                    if (std::getline(sibling_file, sibling_key) && !sibling_key.empty())
                    {
                        if (seen_cores.insert(sibling_key).second)
                        {
                            primaries.push_back(cpu);
                        }
                        else
                        {
                            siblings.push_back(cpu);
                        }
                    }
                    else
                    {
                        primaries.push_back(cpu);
                    }
                }

                if (!siblings.empty())
                {
                    primaries.insert(primaries.end(), siblings.begin(), siblings.end());
                    cpus = std::move(primaries);
                }
            }
#endif
            return cpus;
        }

        void pin_current_process_to_cpu(const int cpu)
        {
#ifdef __linux__
            if (cpu < 0)
            {
                return;
            }
            const auto needed = static_cast<size_t>(cpu) + 1;
            const size_t num_cpus = std::max<size_t>(1024, ((needed + 63) / 64) * 64);
            cpu_set_t* set = CPU_ALLOC(num_cpus);
            if (set == nullptr)
            {
                return;
            }
            const size_t set_size = CPU_ALLOC_SIZE(num_cpus);
            CPU_ZERO_S(set_size, set);
            CPU_SET_S(static_cast<size_t>(cpu), set_size, set);
            (void)::sched_setaffinity(0, set_size, set);
            CPU_FREE(set);
#else
            (void)cpu;
#endif
        }

        [[noreturn]] void run_mp_child_worker(fuzzing_handler& handler, mp_shared_state& shared,
                                              const std::vector<initial_input>& initial_inputs, const std::filesystem::path& ipc_dir,
                                              const size_t worker_index, const int write_fd, const pid_t parent_pid, const int pinned_cpu)
        {
            g_mp_child_stop = 0;
#ifdef __linux__
            ::prctl(PR_SET_PDEATHSIG, SIGTERM);
            if (::getppid() != parent_pid)
            {
                ::close(write_fd);
                ::_exit(0);
            }
#else
            (void)parent_pid;
#endif
            pin_current_process_to_cpu(pinned_cpu);

            struct sigaction sa{};

            sa.sa_handler = mp_child_signal_handler;
            sigemptyset(&sa.sa_mask);
            ::sigaction(SIGINT, &sa, nullptr);
            ::sigaction(SIGTERM, &sa, nullptr);
            ::signal(SIGPIPE, SIG_IGN);

            int exit_code = 0;
            // Never allow any C++ exception to unwind out of a forked child into run_multi_process():
            // doing so would invoke the coordinator's cleanup_workers (setting shared.stop = true for all
            // sibling workers) and ~mp_ipc_directory() (deleting shared /dev/shm corpus files).
            try
            {
                const auto child_should_stop = [&] {
                    return g_mp_child_stop != 0 || shared.stop.load(std::memory_order_acquire) ||
                           shared.phase.load(std::memory_order_acquire) == static_cast<uint32_t>(mp_phase::abort);
                };

                std::unique_ptr<executer> exec{};
                try
                {
                    exec = handler.make_executer(worker_index);
                }
                catch (const std::exception& error)
                {
                    const std::string_view msg = error.what();
                    (void)send_mp_message(write_fd, mp_msg_type::init_error,
                                          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
                    ::close(write_fd);
                    ::_exit(1);
                }
                catch (...)
                {
                    const std::string_view msg = "Unknown error initializing worker";
                    (void)send_mp_message(write_fd, mp_msg_type::init_error,
                                          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
                    ::close(write_fd);
                    ::_exit(1);
                }

                handler.release_worker_init_state();

                const bool has_coverage = exec->has_coverage_feedback();
                const uint32_t cov_flag = has_coverage ? 1u : 0u;
                if (!send_mp_message(write_fd, mp_msg_type::ready,
                                     std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&cov_flag), sizeof(cov_flag))))
                {
                    exec.reset();
                    ::close(write_fd);
                    ::_exit(0);
                }

                while (!child_should_stop() && shared.phase.load(std::memory_order_acquire) == static_cast<uint32_t>(mp_phase::init))
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds{1});
                }

                std::unordered_set<uint64_t> iteration_coverage{};
                std::vector<uint64_t> sorted_coverage{};

                if (!child_should_stop() && shared.phase.load(std::memory_order_acquire) == static_cast<uint32_t>(mp_phase::replay))
                {
                    if (has_coverage)
                    {
                        const auto total = initial_inputs.size();
                        while (!child_should_stop())
                        {
                            const auto idx = static_cast<size_t>(shared.next_initial.fetch_add(1, std::memory_order_relaxed));
                            if (idx >= total)
                            {
                                break;
                            }

                            const auto& input = initial_inputs[idx].data;
                            try
                            {
                                uint64_t blocks = 0;
                                uint32_t new_coverage = 0;
                                iteration_coverage.clear();

                                const auto res = exec->execute_full_coverage(input, [&](const uint64_t address) {
                                    ++blocks;
                                    iteration_coverage.insert(address);
                                });

                                if (res == execution_result::error)
                                {
                                    if (!send_crash_message(write_fd, exec->failure_signature(), exec->failure_site(), input))
                                    {
                                        break;
                                    }
                                }
                                else
                                {
                                    for (const auto address : iteration_coverage)
                                    {
                                        if (mp_mark_coverage(shared, address))
                                        {
                                            ++new_coverage;
                                        }
                                    }
                                    sorted_coverage.assign(iteration_coverage.begin(), iteration_coverage.end());
                                    if (!send_candidate_message(write_fd, blocks, new_coverage, static_cast<uint32_t>(idx), sorted_coverage,
                                                                input))
                                    {
                                        break;
                                    }
                                }
                            }
                            catch (const std::bad_alloc&)
                            {
                                exec->restore_snapshot();
                                continue;
                            }
                        }
                        (void)send_mp_message(write_fd, mp_msg_type::replay_done, {});
                    }

                    while (!child_should_stop() && shared.phase.load(std::memory_order_acquire) == static_cast<uint32_t>(mp_phase::replay))
                    {
                        std::this_thread::sleep_for(std::chrono::milliseconds{1});
                    }
                }

                if (!child_should_stop() && shared.phase.load(std::memory_order_acquire) == static_cast<uint32_t>(mp_phase::fuzz))
                {
                    const auto seed_mix = static_cast<uint32_t>(std::random_device{}() ^ static_cast<uint32_t>(::getpid() * 2654435761u) ^
                                                                static_cast<uint32_t>((worker_index + 1) * 2246822519u));
                    random_generator rng{seed_mix};
                    corpus_snapshot local_corpus{};
                    auto& my_counter = mp_worker_counters(&shared)[worker_index].value;
                    auto& my_timeouts = mp_worker_counters(&shared)[worker_index].timeouts;

                    while (!child_should_stop())
                    {
                        try
                        {
                            const auto latest_version = shared.corpus_version.load(std::memory_order_acquire);
                            if (latest_version != local_corpus.version)
                            {
                                (void)load_corpus_snapshot_files(ipc_dir, local_corpus);
                            }

                            auto input = input_generator::generate_input_from_snapshot(local_corpus, rng);
                            my_counter.fetch_add(1, std::memory_order_relaxed);

                            uint64_t blocks = 0;
                            uint32_t new_coverage = 0;
                            iteration_coverage.clear();

                            const auto res = exec->execute(input, [&](const uint64_t address) {
                                ++blocks;
                                iteration_coverage.insert(address);
                            });

                            if (res == execution_result::error)
                            {
                                if (!send_crash_message(write_fd, exec->failure_signature(), exec->failure_site(), input))
                                {
                                    break;
                                }
                                continue;
                            }
                            if (res == execution_result::timeout)
                            {
                                my_timeouts.fetch_add(1, std::memory_order_relaxed);
                            }

                            if (!has_coverage)
                            {
                                continue;
                            }

                            for (const auto address : iteration_coverage)
                            {
                                if (mp_mark_coverage(shared, address))
                                {
                                    ++new_coverage;
                                }
                            }

                            if (exec->has_incremental_coverage() && new_coverage == 0)
                            {
                                continue;
                            }

                            if (new_coverage > 0 && exec->has_incremental_coverage())
                            {
                                uint64_t full_blocks = 0;
                                std::unordered_set<uint64_t> full_coverage{};
                                const auto full_res = exec->execute_full_coverage(input, [&](const uint64_t address) {
                                    ++full_blocks;
                                    full_coverage.insert(address);
                                });
                                if (full_res == execution_result::error || full_coverage.empty())
                                {
                                    continue;
                                }
                                for (const auto address : full_coverage)
                                {
                                    if (mp_mark_coverage(shared, address))
                                    {
                                        ++new_coverage;
                                    }
                                }
                                blocks = (std::max)(blocks, full_blocks);
                                iteration_coverage.swap(full_coverage);
                            }

                            sorted_coverage.assign(iteration_coverage.begin(), iteration_coverage.end());
                            std::ranges::sort(sorted_coverage);
                            if (new_coverage > 0 ||
                                input_generator::might_improve_snapshot(local_corpus, sorted_coverage, blocks, input.size()))
                            {
                                if (!send_candidate_message(write_fd, blocks, new_coverage, mp_invalid_initial_index, sorted_coverage,
                                                            input))
                                {
                                    break;
                                }
                            }
                        }
                        catch (const std::bad_alloc&)
                        {
                            exec->restore_snapshot();
                            continue;
                        }
                    }
                }
            }
            catch (const std::exception& error)
            {
                std::fprintf(stderr, "Worker %zu fatal error: %s\n", worker_index, error.what());
                std::fflush(stderr);
                exit_code = 1;
            }
            catch (...)
            {
                std::fprintf(stderr, "Worker %zu fatal error: unknown exception\n", worker_index);
                std::fflush(stderr);
                exit_code = 1;
            }

            ::close(write_fd);
            ::_exit(exit_code);
        }

        void run_multi_process(fuzzing_context& context, const run_options& options)
        {
            const auto concurrency = options.concurrency;
            mp_shared_mapping shared_map{concurrency};
            auto& shared = *shared_map.state;
            mp_ipc_directory ipc_dir{};
            std::array<uint64_t, input_generator::max_corpus_size()> published_slot_generations{};

            uint64_t published_version = 1;
            if (!publish_corpus_snapshot_files(context.generator, ipc_dir.path, published_slot_generations, shared, published_version))
            {
                throw std::runtime_error("Failed to publish initial multi-process corpus snapshot");
            }

            const auto& pre_fork_initial_inputs = context.generator.initial_inputs();
            const pid_t parent_pid = ::getpid();
            const auto affinity_cpus = detect_affinity_cpus();
            const bool pin_workers = !affinity_cpus.empty() && concurrency <= affinity_cpus.size();

            std::vector<mp_worker_channel> channels(concurrency);
            const auto cleanup_workers = utils::finally([&] { reap_mp_workers(channels, shared); });

            std::fflush(stdout);
            std::fflush(stderr);

            for (size_t i = 0; i < concurrency; ++i)
            {
                std::array<int, 2> pipe_fds{-1, -1};
                if (::pipe(pipe_fds.data()) != 0)
                {
                    throw std::runtime_error("Failed to create worker IPC pipe");
                }

                const pid_t pid = ::fork();
                if (pid < 0)
                {
                    ::close(pipe_fds[0]);
                    ::close(pipe_fds[1]);
                    throw std::runtime_error("Failed to fork worker process");
                }

                if (pid == 0)
                {
                    ::close(pipe_fds[0]);
                    for (size_t j = 0; j < i; ++j)
                    {
                        close_channel_fd(channels[j]);
                    }
                    const int pinned_cpu = pin_workers ? affinity_cpus[i] : -1;
                    run_mp_child_worker(context.handler, shared, pre_fork_initial_inputs, ipc_dir.path, i, pipe_fds[1], parent_pid,
                                        pinned_cpu);
                }

                ::close(pipe_fds[1]);
                const int flags = ::fcntl(pipe_fds[0], F_GETFL, 0);
                if (flags >= 0)
                {
                    (void)::fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK);
                }
                (void)::fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC);

                channels[i].pid = pid;
                channels[i].read_fd = pipe_fds[0];
                channels[i].alive = true;
            }

            context.handler.release_worker_init_state();

            std::vector<initial_input> replay_inputs{};
            std::string init_error{};
            size_t ready_workers = 0;
            size_t coverage_workers = 0;
            size_t replay_done_workers = 0;
            size_t alive_workers = concurrency;
            bool corpus_dirty = false;

            const auto handle_message = [&](mp_worker_channel& channel, const mp_msg_type type, const std::span<const uint8_t> payload) {
                switch (type)
                {
                case mp_msg_type::ready: {
                    if (payload.size() == sizeof(uint32_t) && !channel.ready)
                    {
                        uint32_t cov_flag = 0;
                        std::memcpy(&cov_flag, payload.data(), sizeof(cov_flag));
                        channel.ready = true;
                        channel.has_coverage = cov_flag != 0;
                        ++ready_workers;
                        if (channel.has_coverage)
                        {
                            ++coverage_workers;
                        }
                    }
                    break;
                }
                case mp_msg_type::init_error: {
                    if (init_error.empty())
                    {
                        init_error.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
                        if (init_error.empty())
                        {
                            init_error = "Worker initialization failed";
                        }
                    }
                    break;
                }
                case mp_msg_type::replay_done: {
                    if (!channel.replay_done)
                    {
                        channel.replay_done = true;
                        ++replay_done_workers;
                    }
                    break;
                }
                case mp_msg_type::candidate: {
                    size_t offset = 0;
                    const auto read_pod = [&](auto& value) -> bool {
                        if (offset + sizeof(value) > payload.size())
                        {
                            return false;
                        }
                        std::memcpy(&value, payload.data() + offset, sizeof(value));
                        offset += sizeof(value);
                        return true;
                    };

                    uint64_t blocks = 0;
                    uint32_t new_coverage = 0;
                    uint32_t initial_index = mp_invalid_initial_index;
                    uint32_t cov_count = 0;
                    uint32_t input_size = 0;
                    if (!read_pod(blocks) || !read_pod(new_coverage) || !read_pod(initial_index) || !read_pod(cov_count) ||
                        !read_pod(input_size))
                    {
                        break;
                    }
                    const size_t cov_bytes = static_cast<size_t>(cov_count) * sizeof(uint64_t);
                    if (offset + cov_bytes + input_size != payload.size())
                    {
                        break;
                    }

                    input_entry entry{};
                    entry.score.blocks = blocks;
                    entry.score.new_coverage = new_coverage;
                    entry.score.coverage.resize(cov_count);
                    if (cov_bytes > 0)
                    {
                        std::memcpy(entry.score.coverage.data(), payload.data() + offset, cov_bytes);
                        offset += cov_bytes;
                    }
                    entry.data.resize(input_size);
                    if (input_size > 0)
                    {
                        std::memcpy(entry.data.data(), payload.data() + offset, input_size);
                    }

                    std::filesystem::path existing_path{};
                    if (initial_index != mp_invalid_initial_index && initial_index < replay_inputs.size())
                    {
                        existing_path = replay_inputs[initial_index].existing_corpus_path;
                    }

                    if (context.generator.store_candidate(std::move(entry), existing_path))
                    {
                        corpus_dirty = true;
                    }
                    break;
                }
                case mp_msg_type::crash: {
                    size_t offset = 0;
                    const auto read_pod = [&](auto& value) -> bool {
                        if (offset + sizeof(value) > payload.size())
                        {
                            return false;
                        }
                        std::memcpy(&value, payload.data() + offset, sizeof(value));
                        offset += sizeof(value);
                        return true;
                    };

                    uint64_t signature = 0;
                    uint32_t site_len = 0;
                    uint32_t input_size = 0;
                    if (!read_pod(signature) || !read_pod(site_len) || !read_pod(input_size))
                    {
                        break;
                    }
                    if (offset + site_len + input_size != payload.size())
                    {
                        break;
                    }

                    const std::string_view site(reinterpret_cast<const char*>(payload.data() + offset), site_len);
                    offset += site_len;
                    const std::span<const uint8_t> input(payload.data() + offset, input_size);
                    context.record_crash(input, signature, site);
                    break;
                }
                }
            };

            std::vector<pollfd> poll_fds{};
            std::vector<size_t> poll_indices{};
            poll_fds.reserve(concurrency);
            poll_indices.reserve(concurrency);

            const auto poll_workers_once = [&](const int timeout_ms) {
                poll_fds.clear();
                poll_indices.clear();
                for (size_t i = 0; i < channels.size(); ++i)
                {
                    if (channels[i].read_fd >= 0)
                    {
                        poll_fds.push_back(pollfd{.fd = channels[i].read_fd, .events = POLLIN, .revents = 0});
                        poll_indices.push_back(i);
                    }
                }
                if (poll_fds.empty())
                {
                    return;
                }

                const int rc = ::poll(poll_fds.data(), static_cast<nfds_t>(poll_fds.size()), timeout_ms);
                if (rc <= 0)
                {
                    return;
                }

                for (size_t k = 0; k < poll_fds.size(); ++k)
                {
                    if (poll_fds[k].revents == 0)
                    {
                        continue;
                    }
                    auto& ch = channels[poll_indices[k]];
                    if (!drain_worker_channel(ch, handle_message))
                    {
                        if (ch.alive && ch.pid > 0)
                        {
                            int status = 0;
                            if (::waitpid(ch.pid, &status, WNOHANG) == ch.pid)
                            {
                                ch.alive = false;
                                if (!context.should_stop() && (WIFSIGNALED(status) || (WIFEXITED(status) && WEXITSTATUS(status) != 0)))
                                {
                                    std::fprintf(stderr,
                                                 "Warning: worker process %d (index %zu) exited abnormally (signal=%d, exit_code=%d)\n",
                                                 static_cast<int>(ch.pid), poll_indices[k], WIFSIGNALED(status) ? WTERMSIG(status) : 0,
                                                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
                                }
                            }
                        }
                        if (alive_workers > 0)
                        {
                            --alive_workers;
                        }
                        if (ch.has_coverage && !ch.replay_done)
                        {
                            ch.replay_done = true;
                            ++replay_done_workers;
                        }
                    }
                }
            };

            // Phase 1: wait for all worker processes to initialize their emulators.
            while (ready_workers < concurrency && init_error.empty() && alive_workers == concurrency && !context.should_stop())
            {
                poll_workers_once(50);
            }

            if (!init_error.empty() || (!context.should_stop() && ready_workers < concurrency))
            {
                shared.phase.store(static_cast<uint32_t>(mp_phase::abort), std::memory_order_release);
                throw std::runtime_error(init_error.empty() ? "Worker process exited during initialization" : init_error);
            }

            // Phase 2: parallel replay of persisted corpus / initial seeds across coverage workers.
            if (!context.should_stop() && coverage_workers > 0)
            {
                replay_inputs = context.generator.take_initial_inputs_for_replay();
                if (!replay_inputs.empty())
                {
                    shared.phase.store(static_cast<uint32_t>(mp_phase::replay), std::memory_order_release);
                    while (replay_done_workers < coverage_workers && !context.should_stop())
                    {
                        poll_workers_once(50);
                    }

                    ++published_version;
                    (void)publish_corpus_snapshot_files(context.generator, ipc_dir.path, published_slot_generations, shared,
                                                        published_version);
                    corpus_dirty = false;

                    printf("Loaded %zu corpus input(s) (Coverage: %" PRIu64 ")\n", context.generator.get_corpus_size(),
                           shared.coverage_features.load(std::memory_order_relaxed));
                    fflush(stdout);
                }
            }

            // Phase 3: multi-process fuzzing loop.
            shared.phase.store(static_cast<uint32_t>(mp_phase::fuzz), std::memory_order_release);

            uint64_t executions_total = 0;
            uint64_t timeouts_total = 0;
            uint64_t last_cov_features = shared.coverage_features.load(std::memory_order_relaxed);
            auto last_cov_time = std::chrono::steady_clock::now();
            auto next_stats = last_cov_time + std::chrono::seconds{1};
            auto last_publish = last_cov_time;
            auto* counters = mp_worker_counters(&shared);

            while (!context.should_stop() && alive_workers > 0)
            {
                const auto now = std::chrono::steady_clock::now();
                auto wait_ms = std::chrono::duration_cast<std::chrono::milliseconds>(next_stats - now).count();
                wait_ms = std::clamp<int64_t>(wait_ms, 1, 50);
                poll_workers_once(static_cast<int>(wait_ms));

                const auto after = std::chrono::steady_clock::now();
                const auto current_cov = shared.coverage_features.load(std::memory_order_relaxed);
                if (current_cov > last_cov_features)
                {
                    last_cov_features = current_cov;
                    last_cov_time = after;
                }
                if (corpus_dirty)
                {
                    const auto throttle = context.generator.get_corpus_size() < input_generator::max_corpus_size()
                                              ? std::chrono::milliseconds{25}
                                              : std::chrono::milliseconds{100};
                    if (after - last_publish >= throttle)
                    {
                        ++published_version;
                        if (publish_corpus_snapshot_files(context.generator, ipc_dir.path, published_slot_generations, shared,
                                                          published_version))
                        {
                            corpus_dirty = false;
                            last_publish = after;
                        }
                    }
                }

                if (after >= next_stats)
                {
                    uint64_t executions = 0;
                    uint64_t timeouts = 0;
                    for (size_t i = 0; i < concurrency; ++i)
                    {
                        executions += counters[i].value.exchange(0, std::memory_order_relaxed);
                        timeouts += counters[i].timeouts.exchange(0, std::memory_order_relaxed);
                    }
                    executions_total += executions;
                    timeouts_total += timeouts;
                    const auto last_cov_secs = std::chrono::duration_cast<std::chrono::seconds>(after - last_cov_time).count();

                    print_status_line(executions, executions_total, context.generator.get_corpus_size(), input_generator::max_corpus_size(),
                                      last_cov_secs, current_cov, options.total_coverage_blocks, timeouts_total,
                                      context.total_crashes.load(), context.unique_crashes.load());

                    next_stats = after + std::chrono::seconds{1};
                }
            }

            // Signal workers to stop and drain any in-flight crash messages before closing IPC pipes.
            shared.stop.store(true, std::memory_order_release);
            const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{500};
            while (alive_workers > 0 && std::chrono::steady_clock::now() < drain_deadline)
            {
                poll_workers_once(10);
            }
        }
#endif
    }

    void run(fuzzing_handler& handler, const run_options& options)
    {
        if (options.concurrency == 0)
        {
            throw std::invalid_argument("Fuzzer concurrency must be at least one");
        }
        if (options.seed && options.concurrency != 1)
        {
            throw std::invalid_argument("Pinned fuzzing requires exactly one worker");
        }

        const sogen::utils::timer<> timer{};
        input_generator generator{options.seed, options.seed_directory, options.corpus_directory, options.input_extension};
        fuzzing_context context{generator, handler, options};

#ifndef _WIN32
        if (options.multi_process && options.concurrency > 1)
        {
            run_multi_process(context, options);
            const auto duration = timer.elapsed();
            const int64_t seconds = std::chrono::duration_cast<std::chrono::seconds>(duration).count();
            printf("Fuzzing stopped after %" PRIi64 "s\n", seconds);
            return;
        }
#endif

        uint64_t executions_total = 0;
        uint64_t timeouts_total = 0;
        uint64_t last_cov_features = context.coverage_features.load(std::memory_order_relaxed);
        auto last_cov_time = std::chrono::steady_clock::now();

        {
            worker_pool pool{context, options.concurrency};

            while (!context.should_stop())
            {
                if (context.wait_for_stop(std::chrono::seconds{1}))
                {
                    break;
                }

                const auto now = std::chrono::steady_clock::now();
                const auto executions = context.drain_executions();
                const auto timeouts = context.drain_timeouts();
                executions_total += executions;
                timeouts_total += timeouts;
                const auto current_cov = context.coverage_features.load(std::memory_order_relaxed);
                if (current_cov > last_cov_features)
                {
                    last_cov_features = current_cov;
                    last_cov_time = now;
                }
                const auto last_cov_secs = std::chrono::duration_cast<std::chrono::seconds>(now - last_cov_time).count();

                print_status_line(executions, executions_total, context.generator.get_corpus_size(), input_generator::max_corpus_size(),
                                  last_cov_secs, current_cov, options.total_coverage_blocks, timeouts_total, context.total_crashes.load(),
                                  context.unique_crashes.load());
            }
        }

        const auto duration = timer.elapsed();
        const int64_t seconds = std::chrono::duration_cast<std::chrono::seconds>(duration).count();
        printf("Fuzzing stopped after %" PRIi64 "s\n", seconds);
    }
} // namespace sogen::fuzzer
