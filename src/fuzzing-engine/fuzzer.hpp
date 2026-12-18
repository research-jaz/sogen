#pragma once
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>

namespace sogen::fuzzer
{
    using coverage_functor = void(uint64_t address);

    enum class execution_result
    {
        success,
        timeout,
        error,
    };

    struct executer
    {
        virtual ~executer() = default;

        virtual execution_result execute(std::span<const uint8_t> data, const std::function<coverage_functor>& coverage_handler) = 0;

        virtual void restore_snapshot()
        {
        }

        virtual bool has_incremental_coverage() const
        {
            return false;
        }

        virtual execution_result execute_full_coverage(std::span<const uint8_t> data,
                                                       const std::function<coverage_functor>& coverage_handler)
        {
            return this->execute(data, coverage_handler);
        }

        virtual bool has_coverage_feedback() const
        {
            return true;
        }

        virtual uint64_t failure_signature() const
        {
            return 0;
        }

        virtual std::string failure_site() const
        {
            return {};
        }
    };

    struct fuzzing_handler
    {
        virtual ~fuzzing_handler() = default;

        virtual std::unique_ptr<executer> make_executer() = 0;

        virtual std::unique_ptr<executer> make_executer(size_t /*worker_index*/)
        {
            return this->make_executer();
        }

        virtual void release_worker_init_state()
        {
        }

        virtual bool stop()
        {
            return false;
        }
    };

    struct run_options
    {
        size_t concurrency = std::thread::hardware_concurrency();
        std::optional<uint32_t> seed{};
        std::filesystem::path seed_directory{};
        std::filesystem::path corpus_directory{};
        std::filesystem::path crash_directory{"crashes"};
        std::string input_extension{".bin"};
        size_t max_crashes_per_signature{16};
        bool multi_process{false};
        uint64_t total_coverage_blocks{0};
    };

    void run(fuzzing_handler& handler, const run_options& options);

    inline void run(fuzzing_handler& handler, const size_t concurrency = std::thread::hardware_concurrency(),
                    const std::optional<uint32_t> seed = std::nullopt)
    {
        run(handler, run_options{.concurrency = concurrency, .seed = seed});
    }
} // namespace sogen::fuzzer
