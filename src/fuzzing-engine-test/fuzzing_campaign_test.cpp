#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <new>
#include <random>
#include <span>
#include <string>
#include <unordered_set>
#include <vector>

#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif

#include <fuzzer.hpp>
#include <input_generator.hpp>

namespace
{
    struct temp_directory
    {
        std::filesystem::path path{};

        explicit temp_directory(const std::string& prefix)
        {
            const auto suffix = std::to_string(std::random_device{}());
            this->path = std::filesystem::temp_directory_path() / (prefix + "-" + suffix);
            std::filesystem::create_directories(this->path);
        }

        ~temp_directory()
        {
            std::error_code error{};
            std::filesystem::remove_all(this->path, error);
        }
    };

    struct campaign_trace
    {
        std::vector<std::vector<uint8_t>> inputs{};
        std::vector<std::vector<uint64_t>> emitted_coverage{};
        std::vector<size_t> cumulative_coverage{};
        std::unordered_set<uint64_t> coverage{};
        std::shared_ptr<std::atomic_size_t> executions{std::make_shared<std::atomic_size_t>()};
    };

    class trace_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit trace_executer(campaign_trace& trace)
            : trace_(trace)
        {
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t> data,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            this->trace_.inputs.emplace_back(data.begin(), data.end());
            auto& emitted = this->trace_.emitted_coverage.emplace_back();
            emitted.reserve(data.size() + 1);

            const auto emit = [&](const uint64_t address) {
                emitted.push_back(address);
                this->trace_.coverage.insert(address);
                coverage_handler(address);
            };

            emit(0x100000000ULL | data.size());
            for (size_t i = 0; i < data.size(); ++i)
            {
                emit((static_cast<uint64_t>(i) << 8) | data[i]);
            }

            this->trace_.cumulative_coverage.push_back(this->trace_.coverage.size());
            this->trace_.executions->fetch_add(1, std::memory_order_release);
            return sogen::fuzzer::execution_result::success;
        }

      private:
        campaign_trace& trace_;
    };

    class trace_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        trace_handler(campaign_trace& trace, const size_t executions)
            : trace_(trace),
              execution_limit_(executions)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<trace_executer>(this->trace_);
        }

        bool stop() override
        {
            return this->trace_.executions->load(std::memory_order_acquire) >= this->execution_limit_;
        }

      private:
        campaign_trace& trace_;
        size_t execution_limit_;
    };

    campaign_trace run_campaign(const uint32_t seed)
    {
        campaign_trace trace{};
        trace_handler handler{trace, 96};
        sogen::fuzzer::run(handler, 1, seed);
        return trace;
    }

    class crashing_executer final : public sogen::fuzzer::executer
    {
      public:
        crashing_executer(std::atomic_size_t& executions, const bool with_coverage)
            : executions_(executions),
              with_coverage_(with_coverage)
        {
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t>,
                                                const std::function<sogen::fuzzer::coverage_functor>&) override
        {
            const auto n = this->executions_.fetch_add(1, std::memory_order_acq_rel);
            this->signature_ = (n % 2 == 0) ? 0x1111ULL : 0x2222ULL;
            this->site_ = (n % 2 == 0) ? "mod!0x100" : "mod!0x200";
            return sogen::fuzzer::execution_result::error;
        }

        bool has_coverage_feedback() const override
        {
            return this->with_coverage_;
        }

        uint64_t failure_signature() const override
        {
            return this->signature_;
        }

        std::string failure_site() const override
        {
            return this->site_;
        }

      private:
        std::atomic_size_t& executions_;
        bool with_coverage_{};
        uint64_t signature_{};
        std::string site_{};
    };

    class crashing_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        crashing_handler(const size_t limit, const bool with_coverage)
            : limit_(limit),
              with_coverage_(with_coverage)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<crashing_executer>(this->executions_, this->with_coverage_);
        }

        bool stop() override
        {
            return this->executions_.load(std::memory_order_acquire) >= this->limit_;
        }

        std::atomic_size_t executions_{0};

      private:
        size_t limit_{};
        bool with_coverage_{};
    };
} // namespace

TEST(FuzzingCampaignTest, SameSeedReplaysMutationsAndCoverageCurve)
{
    const auto first = run_campaign(0x12345678);
    const auto second = run_campaign(0x12345678);

    EXPECT_EQ(first.inputs, second.inputs);
    EXPECT_EQ(first.emitted_coverage, second.emitted_coverage);
    EXPECT_EQ(first.cumulative_coverage, second.cumulative_coverage);
}

TEST(FuzzingCampaignTest, DifferentSeedsDiverge)
{
    const auto first = run_campaign(0x12345678);
    const auto second = run_campaign(0x87654321);

    EXPECT_NE(first.inputs, second.inputs);
}

TEST(FuzzingCampaignTest, PinnedCampaignRequiresOneWorker)
{
    campaign_trace trace{};
    trace_handler handler{trace, 1};
    EXPECT_THROW(sogen::fuzzer::run(handler, 2, 1), std::invalid_argument);
    EXPECT_THROW(sogen::fuzzer::run(handler, 0, std::nullopt), std::invalid_argument);
}

TEST(FuzzingCampaignTest, LoadsSeedDirectoryIntoInitialCorpus)
{
    temp_directory seeds{"sogen-fuzz-seeds"};
    {
        std::ofstream file{seeds.path / "seed.bin", std::ios::binary};
        const std::string payload = "SOGEN-SEED-PAYLOAD";
        file.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }

    sogen::fuzzer::input_generator generator{0x42u, seeds.path};
    EXPECT_EQ(generator.get_corpus_size(), 1u);
}

TEST(FuzzingCampaignTest, CorpusRetainsRareFeaturesUnderEviction)
{
    constexpr auto cap = sogen::fuzzer::input_generator::max_corpus_size();
    sogen::fuzzer::input_generator generator{0x99u};

    // Fill the corpus past its cap with common features plus one rare unique feature.
    generator.access_input([](std::span<const uint8_t>) -> std::optional<sogen::fuzzer::input_score> {
        return sogen::fuzzer::input_score{.blocks = 2, .new_coverage = 1, .coverage = {0xDEAD0001ULL, 0x100ULL}};
    });

    for (size_t i = 0; i < cap + 32; ++i)
    {
        generator.access_input([&](std::span<const uint8_t>) -> std::optional<sogen::fuzzer::input_score> {
            return sogen::fuzzer::input_score{.blocks = 10 + i, .new_coverage = 0, .coverage = {0x100ULL, 0x200ULL}};
        });
    }

    EXPECT_EQ(generator.get_corpus_size(), cap);
    EXPECT_GE(generator.get_highest_score(), 10u + cap + 31u);
}

TEST(FuzzingCampaignTest, CrashBudgetAndSidecarsWorkPerSignature)
{
    temp_directory crashes{"sogen-fuzz-crashes"};
    crashing_handler handler{20, false};

    sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                    .concurrency = 1,
                                    .seed = 0x5555u,
                                    .crash_directory = crashes.path,
                                    .max_crashes_per_signature = 2,
                                });

    size_t bin_files = 0;
    size_t site_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(crashes.path))
    {
        if (entry.path().extension() == ".bin")
        {
            ++bin_files;
        }
        else if (entry.path().extension() == ".site")
        {
            ++site_files;
        }
    }

    EXPECT_LE(bin_files, 4u);
    EXPECT_GE(bin_files, 2u);
    EXPECT_EQ(bin_files, site_files);
}

TEST(FuzzingCampaignTest, CorpusPersistsAndResumesAcrossRestarts)
{
    temp_directory corpus{"sogen-fuzz-corpus"};

    // Session 1: evolve and persist corpus entries.
    {
        campaign_trace trace{};
        trace_handler handler{trace, 80};
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 1,
                                        .seed = 0x13579u,
                                        .corpus_directory = corpus.path,
                                    });
    }

    size_t saved_files = 0;
    size_t temp_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(corpus.path))
    {
        const auto name = entry.path().filename().string();
        if (name.find(".tmp.") != std::string::npos)
        {
            ++temp_files;
        }
        else if (entry.is_regular_file())
        {
            ++saved_files;
        }
    }
    EXPECT_GT(saved_files, 0u);
    EXPECT_LE(saved_files, sogen::fuzzer::input_generator::max_corpus_size());
    EXPECT_EQ(temp_files, 0u);

    // Session 2: resume multi-worker from the persisted corpus directory without seeds.
    {
        std::atomic_size_t executions{0};
        std::atomic_size_t total_blocks{0};

        class counting_executer final : public sogen::fuzzer::executer
        {
          public:
            counting_executer(std::atomic_size_t& executions, std::atomic_size_t& total_blocks)
                : executions_(executions),
                  total_blocks_(total_blocks)
            {
            }

            sogen::fuzzer::execution_result execute(const std::span<const uint8_t> data,
                                                    const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
            {
                coverage_handler(0x100000000ULL | data.size());
                for (size_t i = 0; i < data.size(); ++i)
                {
                    coverage_handler((static_cast<uint64_t>(i) << 8) | data[i]);
                }
                this->total_blocks_.fetch_add(data.size() + 1, std::memory_order_relaxed);
                this->executions_.fetch_add(1, std::memory_order_release);
                return sogen::fuzzer::execution_result::success;
            }

          private:
            std::atomic_size_t& executions_;
            std::atomic_size_t& total_blocks_;
        };

        class counting_handler final : public sogen::fuzzer::fuzzing_handler
        {
          public:
            counting_handler(std::atomic_size_t& executions, std::atomic_size_t& total_blocks, const size_t limit)
                : executions_(executions),
                  total_blocks_(total_blocks),
                  limit_(limit)
            {
            }

            std::unique_ptr<sogen::fuzzer::executer> make_executer() override
            {
                return std::make_unique<counting_executer>(this->executions_, this->total_blocks_);
            }

            bool stop() override
            {
                return this->executions_.load(std::memory_order_acquire) >= this->limit_;
            }

          private:
            std::atomic_size_t& executions_;
            std::atomic_size_t& total_blocks_;
            size_t limit_;
        };

        counting_handler handler{executions, total_blocks, saved_files + 40};
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 4,
                                        .corpus_directory = corpus.path,
                                    });

        EXPECT_GE(executions.load(), saved_files + 40);
        EXPECT_GT(total_blocks.load(), saved_files);
    }

    size_t final_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(corpus.path))
    {
        if (entry.is_regular_file())
        {
            ++final_files;
        }
    }
    EXPECT_GT(final_files, 0u);
    EXPECT_LE(final_files, sogen::fuzzer::input_generator::max_corpus_size());
}

TEST(FuzzingCampaignTest, CorpusEvictionPreservesCustomUserFiles)
{
    constexpr auto cap = sogen::fuzzer::input_generator::max_corpus_size();
    temp_directory corpus{"sogen-fuzz-corpus-custom"};
    const auto custom_file = corpus.path / "custom-seed.bin";
    {
        std::ofstream out{custom_file, std::ios::binary};
        out.write("A", 1);
    }

    sogen::fuzzer::input_generator generator{0x77u, {}, corpus.path};
    auto replayed = generator.take_initial_inputs_for_replay();
    ASSERT_EQ(replayed.size(), 1u);
    generator.store_replayed_input(std::move(replayed[0]), sogen::fuzzer::input_score{.blocks = 1, .coverage = {0x100ULL}});

    for (size_t i = 0; i < cap + 32; ++i)
    {
        generator.access_input([&](std::span<const uint8_t>) -> std::optional<sogen::fuzzer::input_score> {
            return sogen::fuzzer::input_score{.blocks = 10 + i, .coverage = {0x100ULL, 0x200ULL + i}};
        });
    }

    EXPECT_TRUE(std::filesystem::exists(custom_file));
    EXPECT_EQ(generator.get_corpus_size(), cap);
}

TEST(FuzzingCampaignTest, UniqueCrashesMarkedWithExtensionAndPreservedAcrossRestarts)
{
    temp_directory crashes{"sogen-fuzz-unique-crashes"};

    // First session: two distinct signatures, budget 3 per signature, .pdf extension.
    {
        crashing_handler handler{20, false};
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 1,
                                        .seed = 0x9999u,
                                        .crash_directory = crashes.path,
                                        .input_extension = ".pdf",
                                        .max_crashes_per_signature = 3,
                                    });
    }

    size_t unique_pdfs = 0;
    size_t dup_pdfs = 0;
    size_t site_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(crashes.path))
    {
        const auto name = entry.path().filename().string();
        if (name.ends_with(".pdf.site"))
        {
            ++site_files;
        }
        else if (name.starts_with("unique-") && name.ends_with(".pdf"))
        {
            ++unique_pdfs;
        }
        else if (name.starts_with("crash-") && name.ends_with(".pdf"))
        {
            ++dup_pdfs;
        }
    }

    EXPECT_EQ(unique_pdfs, 2u);
    EXPECT_GT(dup_pdfs, 0u);
    EXPECT_LE(unique_pdfs + dup_pdfs, 6u);
    EXPECT_EQ(site_files, unique_pdfs + dup_pdfs);

    // Second session into the same crashes directory should not create new unique-* files for known signatures.
    const auto before_total = unique_pdfs + dup_pdfs;
    {
        crashing_handler handler{20, false};
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 1,
                                        .seed = 0xAAAAu,
                                        .crash_directory = crashes.path,
                                        .input_extension = ".pdf",
                                        .max_crashes_per_signature = 3,
                                    });
    }

    size_t after_unique = 0;
    size_t after_total = 0;
    for (const auto& entry : std::filesystem::directory_iterator(crashes.path))
    {
        const auto name = entry.path().filename().string();
        if (name.ends_with(".pdf"))
        {
            ++after_total;
            if (name.starts_with("unique-"))
            {
                ++after_unique;
            }
        }
    }
    EXPECT_EQ(after_unique, 2u);
    EXPECT_LE(after_total, 6u);
    EXPECT_GE(after_total, before_total);
}

TEST(FuzzingCampaignTest, HighConcurrencyCampaignRunsWith140Workers)
{
    temp_directory corpus{"sogen-fuzz-140w"};
    std::atomic_size_t executions{0};

    class fast_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit fast_executer(std::atomic_size_t& executions)
            : executions_(executions)
        {
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t> data,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            coverage_handler(0x200000000ULL | data.size());
            if (!data.empty())
            {
                coverage_handler(data[0]);
            }
            this->executions_.fetch_add(1, std::memory_order_relaxed);
            return sogen::fuzzer::execution_result::success;
        }

      private:
        std::atomic_size_t& executions_;
    };

    class fast_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit fast_handler(std::atomic_size_t& executions)
            : executions_(executions)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<fast_executer>(this->executions_);
        }

        bool stop() override
        {
            return this->executions_.load(std::memory_order_relaxed) >= 2000;
        }

      private:
        std::atomic_size_t& executions_;
    };

    fast_handler handler{executions};
    sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                    .concurrency = 140,
                                    .corpus_directory = corpus.path,
                                    .input_extension = ".pdf",
                                });

    EXPECT_GE(executions.load(), 2000u);

    size_t pdf_corpus_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(corpus.path))
    {
        if (entry.is_regular_file() && entry.path().extension() == ".pdf")
        {
            ++pdf_corpus_files;
        }
    }
    EXPECT_GT(pdf_corpus_files, 0u);
    EXPECT_LE(pdf_corpus_files, sogen::fuzzer::input_generator::max_corpus_size());
}

TEST(FuzzingCampaignTest, CorpusSnapshotRoundTripAndFastReject)
{
    constexpr auto cap = sogen::fuzzer::input_generator::max_corpus_size();
    sogen::fuzzer::input_generator generator{0x77u};
    for (size_t i = 0; i < cap; ++i)
    {
        generator.access_input([&](std::span<const uint8_t>) -> std::optional<sogen::fuzzer::input_score> {
            return sogen::fuzzer::input_score{
                .blocks = 10 + i,
                .new_coverage = 1,
                .coverage = {0x1000ULL + i, 0x2000ULL},
            };
        });
    }

    const auto meta_bytes = generator.serialize_corpus_meta(42);
    const auto payloads = generator.get_corpus_slot_payloads();
    ASSERT_EQ(payloads.size(), cap);

    sogen::fuzzer::corpus_snapshot snapshot{};
    std::vector<size_t> dirty_slots{};
    ASSERT_TRUE(sogen::fuzzer::input_generator::deserialize_corpus_meta(meta_bytes, snapshot, dirty_slots));
    EXPECT_EQ(snapshot.version, 42u);
    EXPECT_EQ(snapshot.entries.size(), cap);
    EXPECT_EQ(dirty_slots.size(), cap);
    EXPECT_GE(snapshot.highest_score, 10u + cap - 1u);

    for (const auto slot : dirty_slots)
    {
        snapshot.entries[slot].slot_generation = payloads[slot].first;
        snapshot.entries[slot].data = *payloads[slot].second;
    }

    // Re-deserializing unchanged metadata reports zero dirty slots (no payload re-reads).
    ASSERT_TRUE(sogen::fuzzer::input_generator::deserialize_corpus_meta(meta_bytes, snapshot, dirty_slots));
    EXPECT_TRUE(dirty_slots.empty());

    // An input with only a common feature and low block count is fast-rejected locally.
    const std::array<uint64_t, 1> common_only{0x2000ULL};
    EXPECT_FALSE(sogen::fuzzer::input_generator::might_improve_snapshot(snapshot, common_only, 1, 1024));

    // An input discovering two brand-new unique features beats single-unique victims and passes fast-reject.
    const std::array<uint64_t, 2> brand_new{0x999999ULL, 0x99999AULL};
    EXPECT_TRUE(sogen::fuzzer::input_generator::might_improve_snapshot(snapshot, brand_new, 2, 16));

    sogen::fuzzer::random_generator rng{0x1234u};
    const auto mutated = sogen::fuzzer::input_generator::generate_input_from_snapshot(snapshot, rng);
    EXPECT_FALSE(mutated.empty());
}

#ifndef _WIN32
TEST(FuzzingCampaignTest, MultiProcessCorpusEvolutionReplayAndCrashes)
{
    temp_directory corpus{"sogen-fuzz-mp-corpus"};
    temp_directory crashes{"sogen-fuzz-mp-crashes"};

    struct shared_counters
    {
        std::atomic_size_t executions{0};
        std::array<std::atomic<pid_t>, 8> worker_pids{};
    };

    void* raw = ::mmap(nullptr, sizeof(shared_counters), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(raw, MAP_FAILED);
    auto* shared = new (raw) shared_counters{};

    class mp_executer final : public sogen::fuzzer::executer
    {
      public:
        mp_executer(shared_counters& shared, const size_t worker_index)
            : shared_(shared),
              worker_index_(worker_index)
        {
            if (worker_index < 8)
            {
                this->shared_.worker_pids[worker_index].store(::getpid(), std::memory_order_release);
            }
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t> data,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            const auto n = this->shared_.executions.fetch_add(1, std::memory_order_acq_rel);
            coverage_handler(0x300000000ULL | data.size());
            if (!data.empty())
            {
                coverage_handler((static_cast<uint64_t>(this->worker_index_) << 16) | data[0]);
            }
            if ((n % 31) == 0)
            {
                this->signature_ = (n % 2 == 0) ? 0xAAAAULL : 0xBBBBULL;
                this->site_ = (n % 2 == 0) ? "mp!0x10" : "mp!0x20";
                return sogen::fuzzer::execution_result::error;
            }
            return sogen::fuzzer::execution_result::success;
        }

        uint64_t failure_signature() const override
        {
            return this->signature_;
        }

        std::string failure_site() const override
        {
            return this->site_;
        }

      private:
        shared_counters& shared_;
        size_t worker_index_{};
        uint64_t signature_{};
        std::string site_{};
    };

    class mp_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        mp_handler(shared_counters& shared, const size_t limit)
            : shared_(shared),
              limit_(limit)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<mp_executer>(this->shared_, 0);
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer(const size_t worker_index) override
        {
            return std::make_unique<mp_executer>(this->shared_, worker_index);
        }

        bool stop() override
        {
            return this->shared_.executions.load(std::memory_order_acquire) >= this->limit_;
        }

      private:
        shared_counters& shared_;
        size_t limit_{};
    };

    // Session 1: 8 distinct worker processes evolve corpus and record crashes.
    {
        mp_handler handler{*shared, 500};
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 8,
                                        .corpus_directory = corpus.path,
                                        .crash_directory = crashes.path,
                                        .input_extension = ".pdf",
                                        .max_crashes_per_signature = 2,
                                        .multi_process = true,
                                    });
    }

    const pid_t parent_pid = ::getpid();
    std::unordered_set<pid_t> distinct_pids{};
    for (const auto& worker_pid : shared->worker_pids)
    {
        const pid_t pid = worker_pid.load(std::memory_order_acquire);
        EXPECT_GT(pid, 0);
        EXPECT_NE(pid, parent_pid);
        distinct_pids.insert(pid);
    }
    EXPECT_EQ(distinct_pids.size(), 8u);
    EXPECT_GE(shared->executions.load(), 500u);

    size_t corpus_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(corpus.path))
    {
        if (entry.is_regular_file() && entry.path().extension() == ".pdf")
        {
            ++corpus_files;
        }
    }
    EXPECT_GT(corpus_files, 0u);
    EXPECT_LE(corpus_files, sogen::fuzzer::input_generator::max_corpus_size());

    size_t unique_crashes = 0;
    size_t site_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(crashes.path))
    {
        const auto name = entry.path().filename().string();
        if (name.starts_with("unique-") && name.ends_with(".pdf"))
        {
            ++unique_crashes;
        }
        else if (name.ends_with(".pdf.site"))
        {
            ++site_files;
        }
    }
    EXPECT_GE(unique_crashes, 1u);
    EXPECT_LE(unique_crashes, 2u);
    EXPECT_GT(site_files, 0u);

    // Session 2: resume multi-process from persisted corpus and verify replay + continued fuzzing.
    shared->executions.store(0, std::memory_order_release);
    {
        mp_handler handler{*shared, corpus_files + 200};
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 4,
                                        .corpus_directory = corpus.path,
                                        .crash_directory = crashes.path,
                                        .input_extension = ".pdf",
                                        .max_crashes_per_signature = 2,
                                        .multi_process = true,
                                    });
    }
    EXPECT_GE(shared->executions.load(), corpus_files + 200);

    shared->~shared_counters();
    ::munmap(raw, sizeof(shared_counters));
}

TEST(FuzzingCampaignTest, MultiProcessPropagatesWorkerInitError)
{
    class failing_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return make_executer(0);
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer(const size_t worker_index) override
        {
            if (worker_index == 2)
            {
                throw std::runtime_error("boom-worker-2");
            }

            struct noop_executer final : sogen::fuzzer::executer
            {
                sogen::fuzzer::execution_result execute(std::span<const uint8_t>,
                                                        const std::function<sogen::fuzzer::coverage_functor>&) override
                {
                    return sogen::fuzzer::execution_result::success;
                }
            };

            return std::make_unique<noop_executer>();
        }
    };

    failing_handler handler{};
    try
    {
        sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                        .concurrency = 4,
                                        .multi_process = true,
                                    });
        FAIL() << "Expected std::runtime_error from failing worker";
    }
    catch (const std::runtime_error& error)
    {
        EXPECT_NE(std::string(error.what()).find("boom-worker-2"), std::string::npos);
    }
}

TEST(FuzzingCampaignTest, MultiProcessDrainsCrashSentRightBeforeStop)
{
    temp_directory crashes{"sogen-fuzz-mp-drain-crash"};

    struct shared_stop
    {
        std::atomic_bool crashed{false};
    };

    void* raw = ::mmap(nullptr, sizeof(shared_stop), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(raw, MAP_FAILED);
    auto* shared = new (raw) shared_stop{};

    class immediate_crash_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit immediate_crash_executer(shared_stop& shared)
            : shared_(shared)
        {
        }

        sogen::fuzzer::execution_result execute(std::span<const uint8_t>, const std::function<sogen::fuzzer::coverage_functor>&) override
        {
            if (!this->shared_.crashed.exchange(true, std::memory_order_acq_rel))
            {
                return sogen::fuzzer::execution_result::error;
            }
            return sogen::fuzzer::execution_result::success;
        }

        uint64_t failure_signature() const override
        {
            return 0xCAFEBABE12345678ULL;
        }

        std::string failure_site() const override
        {
            return "exception:target.dll+0x42 (status=0xc0000005)";
        }

      private:
        shared_stop& shared_;
    };

    class immediate_crash_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit immediate_crash_handler(shared_stop& shared)
            : shared_(shared)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<immediate_crash_executer>(this->shared_);
        }

        bool stop() override
        {
            return this->shared_.crashed.load(std::memory_order_acquire);
        }

      private:
        shared_stop& shared_;
    };

    immediate_crash_handler handler{*shared};
    sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                    .concurrency = 2,
                                    .crash_directory = crashes.path,
                                    .input_extension = ".pdf",
                                    .multi_process = true,
                                });

    size_t unique_files = 0;
    size_t site_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(crashes.path))
    {
        const auto name = entry.path().filename().string();
        if (name.starts_with("unique-cafebabe12345678-") && name.ends_with(".pdf"))
        {
            ++unique_files;
        }
        else if (name.starts_with("unique-cafebabe12345678-") && name.ends_with(".pdf.site"))
        {
            ++site_files;
        }
    }
    EXPECT_EQ(unique_files, 1u);
    EXPECT_EQ(site_files, 1u);

    shared->~shared_stop();
    ::munmap(raw, sizeof(shared_stop));
}
#endif

TEST(FuzzingCampaignTest, CrashingRunsDoNotPoisonCoverageAndIncrementalExecuterRemeasures)
{
    temp_directory seeds{"sogen-fuzz-seeds-only"};
    for (size_t i = 0; i < 3; ++i)
    {
        std::ofstream file{seeds.path / ("seed-" + std::to_string(i) + ".bin"), std::ios::binary};
        const std::string body = "SEED-" + std::to_string(i);
        file.write(body.data(), static_cast<std::streamsize>(body.size()));
    }

    struct shared_metrics
    {
        std::atomic_size_t full_calls{0};
        std::atomic_size_t fuzz_calls{0};
        std::atomic_bool saw_remeasure_after_crash{false};
    };

    class incremental_mock_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit incremental_mock_executer(shared_metrics& metrics)
            : metrics_(metrics)
        {
        }

        bool has_incremental_coverage() const override
        {
            return true;
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t>,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            const auto n = this->metrics_.fuzz_calls.fetch_add(1, std::memory_order_relaxed);
            if (n == 0)
            {
                // First fuzz run crashes after touching 0xBEEF0001; must NOT poison the global bitmap.
                coverage_handler(0xBEEF0001ULL);
                return sogen::fuzzer::execution_result::error;
            }
            if (n == 1)
            {
                // Second fuzz run succeeds and touches 0xBEEF0001; because the crash did not poison global
                // coverage, this must register as new_coverage > 0 and trigger execute_full_coverage().
                coverage_handler(0xBEEF0001ULL);
                return sogen::fuzzer::execution_result::success;
            }
            return sogen::fuzzer::execution_result::success;
        }

        sogen::fuzzer::execution_result execute_full_coverage(
            const std::span<const uint8_t>, const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            const auto call_num = this->metrics_.full_calls.fetch_add(1, std::memory_order_relaxed);
            coverage_handler(0x1000ULL + call_num);
            coverage_handler(0x2000ULL);
            if (this->metrics_.fuzz_calls.load(std::memory_order_relaxed) >= 2)
            {
                this->metrics_.saw_remeasure_after_crash.store(true, std::memory_order_relaxed);
                coverage_handler(0xBEEF0001ULL);
            }
            return sogen::fuzzer::execution_result::success;
        }

        uint64_t failure_signature() const override
        {
            return 0x123456789ABCDEF0ULL;
        }

      private:
        shared_metrics& metrics_;
    };

    class incremental_mock_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit incremental_mock_handler(shared_metrics& metrics)
            : metrics_(metrics)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<incremental_mock_executer>(this->metrics_);
        }

        bool stop() override
        {
            return this->metrics_.fuzz_calls.load(std::memory_order_relaxed) >= 4;
        }

      private:
        shared_metrics& metrics_;
    };

    shared_metrics metrics{};
    incremental_mock_handler handler{metrics};
    sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                    .concurrency = 1,
                                    .seed = 0x1234u,
                                    .seed_directory = seeds.path,
                                    .crash_directory = {},
                                });

    // 3 seeds replayed via execute_full_coverage (even without --corpus!) + 1 re-measurement after non-crashing
    // run hit 0xBEEF0001 (proving the preceding crash did not poison the global bitmap).
    EXPECT_GE(metrics.full_calls.load(), 4u);
    EXPECT_TRUE(metrics.saw_remeasure_after_crash.load());
}

TEST(FuzzingCampaignTest, IncrementalCoverageZeroBlockRunsDoNotDiluteCorpus)
{
    temp_directory seeds{"sogen-fuzz-inc-zero-seeds"};
    temp_directory corpus{"sogen-fuzz-inc-zero-corpus"};
    {
        std::ofstream file{seeds.path / "seed.tmx", std::ios::binary};
        file << "<map/>";
    }

    std::atomic_size_t fuzz_calls{0};

    class zero_delta_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit zero_delta_executer(std::atomic_size_t& calls)
            : calls_(calls)
        {
        }

        bool has_incremental_coverage() const override
        {
            return true;
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t>,
                                                const std::function<sogen::fuzzer::coverage_functor>&) override
        {
            this->calls_.fetch_add(1, std::memory_order_relaxed);
            return sogen::fuzzer::execution_result::success;
        }

        sogen::fuzzer::execution_result execute_full_coverage(
            const std::span<const uint8_t>, const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            coverage_handler(0x4000ULL);
            coverage_handler(0x4010ULL);
            return sogen::fuzzer::execution_result::success;
        }

      private:
        std::atomic_size_t& calls_;
    };

    class zero_delta_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit zero_delta_handler(std::atomic_size_t& calls)
            : calls_(calls)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<zero_delta_executer>(this->calls_);
        }

        bool stop() override
        {
            return this->calls_.load(std::memory_order_relaxed) >= 20;
        }

      private:
        std::atomic_size_t& calls_;
    };

    zero_delta_handler handler{fuzz_calls};
    sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                    .concurrency = 1,
                                    .seed = 0x5678u,
                                    .seed_directory = seeds.path,
                                    .corpus_directory = corpus.path,
                                    .input_extension = ".tmx",
                                });

    size_t corpus_files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(corpus.path))
    {
        if (entry.is_regular_file())
        {
            ++corpus_files;
        }
    }
    EXPECT_EQ(corpus_files, 1u);
}

TEST(FuzzingCampaignTest, ReleasesWorkerInitStateAfterStartup)
{
    std::atomic_size_t releases{0};
    std::atomic_size_t executions{0};

    class init_release_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit init_release_executer(std::atomic_size_t& executions)
            : executions_(executions)
        {
        }

        sogen::fuzzer::execution_result execute(std::span<const uint8_t>,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            coverage_handler(0x5000ULL);
            this->executions_.fetch_add(1, std::memory_order_relaxed);
            return sogen::fuzzer::execution_result::success;
        }

      private:
        std::atomic_size_t& executions_;
    };

    class init_release_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        init_release_handler(std::atomic_size_t& releases, std::atomic_size_t& executions)
            : releases_(releases),
              executions_(executions)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<init_release_executer>(this->executions_);
        }

        void release_worker_init_state() override
        {
            this->releases_.fetch_add(1, std::memory_order_relaxed);
        }

        bool stop() override
        {
            return this->executions_.load(std::memory_order_relaxed) >= 8;
        }

      private:
        std::atomic_size_t& releases_;
        std::atomic_size_t& executions_;
    };

    init_release_handler single_handler{releases, executions};
    sogen::fuzzer::run(single_handler, sogen::fuzzer::run_options{
                                           .concurrency = 2,
                                           .multi_process = false,
                                       });
    EXPECT_EQ(releases.load(), 1u);

#ifndef _WIN32
    auto* shared_counts =
        static_cast<std::atomic_size_t*>(::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    ASSERT_NE(shared_counts, MAP_FAILED);
    new (&shared_counts[0]) std::atomic_size_t{0};
    new (&shared_counts[1]) std::atomic_size_t{0};

    init_release_handler mp_handler{shared_counts[0], shared_counts[1]};
    sogen::fuzzer::run(mp_handler, sogen::fuzzer::run_options{
                                       .concurrency = 2,
                                       .multi_process = true,
                                   });

    // Coordinator releases once after forking + each of the 2 child workers releases after make_executer().
    EXPECT_EQ(shared_counts[0].load(), 3u);
    ::munmap(shared_counts, 4096);
#endif
}

TEST(FuzzingCampaignTest, TimeoutsContributeCoverageWithoutRecordingCrashes)
{
    const auto suffix = std::to_string(std::random_device{}());
    const auto base = std::filesystem::temp_directory_path() / ("sogen-fuzz-timeout-" + suffix);
    const auto seed_dir = base / "seeds";
    const auto corpus_dir = base / "corpus";
    const auto crash_dir = base / "crashes";
    std::filesystem::create_directories(seed_dir);
    {
        std::ofstream seed(seed_dir / "seed.bin", std::ios::binary);
        seed << "ABCD";
    }
    const auto cleanup = [&] {
        std::error_code ec{};
        std::filesystem::remove_all(base, ec);
    };

    class timeout_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit timeout_executer(std::atomic_size_t& executions)
            : executions_(executions)
        {
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t> data,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            coverage_handler(0x7000ULL);
            if (!data.empty())
            {
                coverage_handler(0x8000ULL + data[0]);
            }
            this->executions_.fetch_add(1, std::memory_order_relaxed);
            return sogen::fuzzer::execution_result::timeout;
        }

      private:
        std::atomic_size_t& executions_;
    };

    class timeout_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit timeout_handler(std::atomic_size_t& executions)
            : executions_(executions)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<timeout_executer>(this->executions_);
        }

        bool stop() override
        {
            return this->executions_.load(std::memory_order_relaxed) >= 12;
        }

      private:
        std::atomic_size_t& executions_;
    };

    std::atomic_size_t single_executions{0};
    timeout_handler single_handler{single_executions};
    sogen::fuzzer::run(single_handler, sogen::fuzzer::run_options{
                                           .concurrency = 1,
                                           .seed = 42u,
                                           .seed_directory = seed_dir,
                                           .corpus_directory = corpus_dir,
                                           .crash_directory = crash_dir,
                                           .multi_process = false,
                                           .total_coverage_blocks = 1000,
                                       });

    EXPECT_FALSE(std::filesystem::exists(crash_dir) && !std::filesystem::is_empty(crash_dir));
    EXPECT_TRUE(std::filesystem::exists(corpus_dir) && !std::filesystem::is_empty(corpus_dir));

#ifndef _WIN32
    const auto mp_corpus_dir = base / "mp-corpus";
    const auto mp_crash_dir = base / "mp-crashes";
    auto* shared_execs = static_cast<std::atomic_size_t*>(::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    ASSERT_NE(shared_execs, MAP_FAILED);
    new (shared_execs) std::atomic_size_t{0};

    timeout_handler mp_handler{*shared_execs};
    sogen::fuzzer::run(mp_handler, sogen::fuzzer::run_options{
                                       .concurrency = 2,
                                       .seed_directory = seed_dir,
                                       .corpus_directory = mp_corpus_dir,
                                       .crash_directory = mp_crash_dir,
                                       .multi_process = true,
                                       .total_coverage_blocks = 1000,
                                   });
    ::munmap(shared_execs, 4096);

    EXPECT_FALSE(std::filesystem::exists(mp_crash_dir) && !std::filesystem::is_empty(mp_crash_dir));
    EXPECT_TRUE(std::filesystem::exists(mp_corpus_dir) && !std::filesystem::is_empty(mp_corpus_dir));
#endif

    cleanup();
}

TEST(FuzzingCampaignTest, HostOutOfMemoryInWorkerRestoresSnapshotAndContinues)
{
    struct oom_state
    {
        std::shared_ptr<std::atomic_size_t> executions{std::make_shared<std::atomic_size_t>()};
        std::shared_ptr<std::atomic_size_t> restores{std::make_shared<std::atomic_size_t>()};
    };

    class oom_executer final : public sogen::fuzzer::executer
    {
      public:
        explicit oom_executer(oom_state& state)
            : state_(state)
        {
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t>,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            const auto index = this->state_.executions->fetch_add(1, std::memory_order_acq_rel);
            if (index == 0)
            {
                throw std::bad_alloc{};
            }
            coverage_handler(0x1000u + index);
            return sogen::fuzzer::execution_result::success;
        }

        void restore_snapshot() override
        {
            this->state_.restores->fetch_add(1, std::memory_order_release);
        }

      private:
        oom_state& state_;
    };

    class oom_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit oom_handler(oom_state& state)
            : state_(state)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return std::make_unique<oom_executer>(this->state_);
        }

        bool stop() override
        {
            return this->state_.executions->load(std::memory_order_acquire) >= 4;
        }

      private:
        oom_state& state_;
    };

    oom_state state{};
    oom_handler handler{state};
    sogen::fuzzer::run(handler, 1, 42u);

    EXPECT_EQ(state.executions->load(std::memory_order_acquire), 4u);
    EXPECT_EQ(state.restores->load(std::memory_order_acquire), 1u);
}

#ifndef _WIN32
TEST(FuzzingCampaignTest, MultiProcessWorkerExceptionsAndOomDoNotAbortSiblings)
{
    struct shared_counters
    {
        std::atomic_size_t worker1_restores{0};
        std::atomic_size_t worker1_ok{0};
        std::atomic_size_t worker2_ok{0};
        std::atomic_bool worker0_failed{false};
    };

    void* raw = ::mmap(nullptr, sizeof(shared_counters), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(raw, MAP_FAILED);
    auto* shared = new (raw) shared_counters{};
    const auto cleanup = [&] {
        shared->~shared_counters();
        ::munmap(raw, sizeof(shared_counters));
    };

    class isolated_executer final : public sogen::fuzzer::executer
    {
      public:
        isolated_executer(shared_counters& counters, const size_t worker_index)
            : counters_(counters),
              worker_index_(worker_index)
        {
        }

        sogen::fuzzer::execution_result execute(const std::span<const uint8_t>,
                                                const std::function<sogen::fuzzer::coverage_functor>& coverage_handler) override
        {
            const auto iter = this->local_iters_++;
            if (this->worker_index_ == 0 && iter == 0)
            {
                this->counters_.worker0_failed.store(true, std::memory_order_release);
                throw std::runtime_error("isolated-worker-0-fatal");
            }
            if (this->worker_index_ == 1 && iter == 0)
            {
                throw std::bad_alloc{};
            }
            if (this->worker_index_ == 1)
            {
                const auto n = this->counters_.worker1_ok.fetch_add(1, std::memory_order_acq_rel);
                coverage_handler(0x2000u + (n % 32u));
            }
            else if (this->worker_index_ == 2)
            {
                const auto n = this->counters_.worker2_ok.fetch_add(1, std::memory_order_acq_rel);
                coverage_handler(0x3000u + (n % 32u));
            }
            return sogen::fuzzer::execution_result::success;
        }

        void restore_snapshot() override
        {
            if (this->worker_index_ == 1)
            {
                this->counters_.worker1_restores.fetch_add(1, std::memory_order_release);
            }
        }

      private:
        shared_counters& counters_;
        size_t worker_index_{0};
        size_t local_iters_{0};
    };

    class isolated_handler final : public sogen::fuzzer::fuzzing_handler
    {
      public:
        explicit isolated_handler(shared_counters& counters)
            : counters_(counters)
        {
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer() override
        {
            return make_executer(0);
        }

        std::unique_ptr<sogen::fuzzer::executer> make_executer(const size_t worker_index) override
        {
            return std::make_unique<isolated_executer>(this->counters_, worker_index);
        }

        bool stop() override
        {
            return this->counters_.worker0_failed.load(std::memory_order_acquire) &&
                   this->counters_.worker1_restores.load(std::memory_order_acquire) >= 1 &&
                   this->counters_.worker1_ok.load(std::memory_order_acquire) >= 10 &&
                   this->counters_.worker2_ok.load(std::memory_order_acquire) >= 10;
        }

      private:
        shared_counters& counters_;
    };

    isolated_handler handler{*shared};
    sogen::fuzzer::run(handler, sogen::fuzzer::run_options{
                                    .concurrency = 3,
                                    .multi_process = true,
                                });

    EXPECT_TRUE(shared->worker0_failed.load(std::memory_order_acquire));
    EXPECT_GE(shared->worker1_restores.load(std::memory_order_acquire), 1u);
    EXPECT_GE(shared->worker1_ok.load(std::memory_order_acquire), 10u);
    EXPECT_GE(shared->worker2_ok.load(std::memory_order_acquire), 10u);

    cleanup();
}
#endif
