#include "std_include.hpp"

#include "config.hpp"
#include "coverage_discovery.hpp"
#include "fuzzer_executer.hpp"
#include "snapshot_cache.hpp"
#include "snapshot_derivation.hpp"
#include "static_blocks.hpp"

#include <fuzzer.hpp>
#include <utils/interupt_handler.hpp>

#include <atomic>
#include <cstdio>

namespace sogen::fuzzer_app
{
    namespace
    {
        cached_snapshot obtain_snapshot(const fuzzer_config& config)
        {
            const auto backend_name = backend_type_name(resolve_backend_type(config));
            const auto cache_key = compute_snapshot_cache_key(config, backend_name);

            if (!config.snapshot_cache.empty())
            {
                if (auto cached = load_cached_snapshot(config.snapshot_cache, cache_key))
                {
                    std::printf("Loaded cached snapshot from %s (%zu bytes)\n", config.snapshot_cache.string().c_str(),
                                cached->state.size());
                    return *cached;
                }
            }

            auto snapshot = derive_snapshot(config);
            if (!config.snapshot_cache.empty())
            {
                save_cached_snapshot(config.snapshot_cache, cache_key, snapshot);
                std::printf("Saved snapshot cache to %s (%zu bytes)\n", config.snapshot_cache.string().c_str(), snapshot.state.size());
            }

            return snapshot;
        }

        int run_main(const int argc, char** argv)
        {
            const auto parsed = parse_arguments(argc, argv);
            if (parsed.early_exit)
            {
                return *parsed.early_exit;
            }

            const auto& config = parsed.config;
            enable_default_headless_ui();
            apply_process_memory_limit(config.memory_limit_mb);

            try
            {
                const auto workers = effective_worker_count(config);
                const auto coverage_workers = effective_coverage_worker_count(config, workers);
                auto snapshot = obtain_snapshot(config);
                const bool replay_collect_coverage = !config.coverage_workers.has_value() || *config.coverage_workers > 0;
                const bool need_coverage_plan = (!config.replay_input.empty() && replay_collect_coverage) || coverage_workers > 0;
                upfront_coverage_plan coverage_plan{};
                if (need_coverage_plan)
                {
                    const auto coverage_targets = discover_coverage_modules(config, snapshot);
                    coverage_plan = discover_upfront_coverage_blocks(config, coverage_targets);
                }
                const uint64_t total_static_blocks = coverage_plan.total_static_blocks();
                if (!config.replay_input.empty())
                {
                    return replay_input_file(config, std::move(snapshot), std::move(coverage_plan));
                }

                if (coverage_workers < workers)
                {
                    std::printf("Workers: %zu (%zu coverage, %zu fast)\n", workers, coverage_workers, workers - coverage_workers);
                    std::fflush(stdout);
                }
#ifdef _WIN32
                const bool multi_process = false;
#else
                const bool multi_process = !config.single_process && workers > 1;
#endif
                prepare_process_limits(workers, multi_process);

                std::atomic_bool stop_requested{false};
                utils::interupt_handler interrupt_guard{[&] { stop_requested.store(true, std::memory_order_release); }};

                campaign_handler handler{config, std::move(snapshot), stop_requested, std::move(coverage_plan)};
                const fuzzer::run_options options{
                    .concurrency = workers,
                    .seed = config.random_seed,
                    .seed_directory = config.seed_directory,
                    .corpus_directory = config.corpus_directory,
                    .crash_directory = config.crash_directory,
                    .input_extension = resolve_input_extension(config),
                    .max_crashes_per_signature = config.max_crashes_per_signature,
                    .multi_process = multi_process,
                    .total_coverage_blocks = total_static_blocks,
                };
                fuzzer::run(handler, options);
                return 0;
            }
            catch (const std::exception& error)
            {
                std::fprintf(stderr, "Fuzzer error: %s\n", error.what());
                return 1;
            }
        }
    } // namespace
} // namespace sogen::fuzzer_app

int main(const int argc, char** argv)
{
    return sogen::fuzzer_app::run_main(argc, argv);
}

#ifdef _WIN32
int WINAPI WinMain(HINSTANCE, HINSTANCE, PSTR, int)
{
    return sogen::fuzzer_app::run_main(__argc, __argv);
}
#endif
