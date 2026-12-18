#pragma once

#include "config.hpp"
#include "snapshot_cache.hpp"
#include "static_blocks.hpp"

#include <fuzzer.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <unordered_set>

namespace sogen::fuzzer_app
{
    struct memory_testcase_buffer;

    class emulator_executer final : public fuzzer::executer
    {
      public:
        emulator_executer(const fuzzer_config& config, const cached_snapshot& snapshot, bool collect_coverage,
                          bool warn_missing_coverage_module = true, const upfront_coverage_plan* coverage_plan = nullptr);
        ~emulator_executer() override;

        fuzzer::execution_result execute(std::span<const uint8_t> data,
                                         const std::function<fuzzer::coverage_functor>& coverage_handler) override;

        bool has_incremental_coverage() const override
        {
            return this->exit_free_coverage_;
        }

        fuzzer::execution_result execute_full_coverage(std::span<const uint8_t> data,
                                                       const std::function<fuzzer::coverage_functor>& coverage_handler) override;

        void restore_snapshot() override;

        bool has_coverage_feedback() const override
        {
            return this->collect_coverage_;
        }

        uint64_t failure_signature() const override
        {
            return this->failure_signature_;
        }

        std::string failure_site() const override
        {
            return this->failure_site_;
        }

        void set_capture_failure_details(const bool enable)
        {
            this->capture_failure_details_ = enable;
        }

        const std::string& failure_details() const
        {
            return this->failure_details_;
        }

        uint64_t last_stop_rip() const
        {
            return this->last_stop_rip_;
        }

        bool last_stop_hook_hit() const
        {
            return this->last_stop_hook_hit_;
        }

        const std::string& last_stop_info() const
        {
            return this->last_stop_info_;
        }

        std::vector<coverage_module_target> probe_executed_app_local_modules(std::span<const std::vector<uint8_t>> inputs);

      private:
        fuzzer::execution_result execute_internal(std::span<const uint8_t> data,
                                                  const std::function<fuzzer::coverage_functor>& coverage_handler,
                                                  const std::function<void()>& after_restore);
        void install_coverage_hook(bool warn_missing_module);
        void install_coverage_hook_for_module(const mapped_module& mod, std::vector<emulator_hook*>& hook_sink);
        void record_failure(uint64_t rip, uint32_t status, std::string_view kind);
        std::string format_crash_details(uint64_t rip, const std::optional<std::string>& fault_line);

        const fuzzer_config& config_;
        const upfront_coverage_plan* coverage_plan_{nullptr};
        std::vector<discovered_module_blocks> dynamic_module_static_blocks_{};
        scoped_temp_directory temp_dir_;
        std::shared_ptr<memory_testcase_buffer> testcase_buffer_{};
        windows_emulator emu_;
        bool collect_coverage_{true};
        bool exit_free_coverage_{false};
        std::vector<std::string> awaiting_dynamic_coverage_modules_{};
        bool in_full_coverage_measurement_{false};
        emulator_hook* stop_hook_{nullptr};
        std::vector<emulator_hook*> coverage_hooks_{};
        const std::function<fuzzer::coverage_functor>* active_coverage_handler_{nullptr};
        std::unordered_set<uint64_t> visited_blocks_{};
        std::vector<uint64_t> run_fired_blocks_{};
        uint64_t failure_signature_{0};
        std::string failure_site_{};
        bool capture_failure_details_{false};
        std::string failure_details_{};
        uint64_t last_stop_rip_{0};
        bool last_stop_hook_hit_{false};
        std::string last_stop_info_{};
        uint32_t entry_thread_id_{0};
        uint64_t entry_sp_{0};
        uint64_t entry_stack_base_{0};
        bool entry_is_compat_{false};
    };

    class campaign_handler final : public fuzzer::fuzzing_handler
    {
      public:
        campaign_handler(const fuzzer_config& config, cached_snapshot snapshot, const std::atomic_bool& stop_flag,
                         upfront_coverage_plan coverage_plan = {});

        std::unique_ptr<fuzzer::executer> make_executer() override;
        std::unique_ptr<fuzzer::executer> make_executer(size_t worker_index) override;
        void release_worker_init_state() override;
        bool stop() override;

      private:
        const fuzzer_config& config_;
        cached_snapshot snapshot_;
        upfront_coverage_plan coverage_plan_{};
        const std::atomic_bool& stop_flag_;
        std::atomic_size_t next_worker_{0};
        size_t coverage_worker_limit_{0};
    };

    std::vector<coverage_module_target> probe_executed_app_local_modules(const fuzzer_config& config, const cached_snapshot& snapshot,
                                                                         std::span<const std::vector<uint8_t>> inputs);

    int replay_input_file(const fuzzer_config& config, cached_snapshot snapshot, upfront_coverage_plan coverage_plan = {});
} // namespace sogen::fuzzer_app
