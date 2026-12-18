#pragma once
#include <array>
#include <atomic>
#include <bit>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "random_generator.hpp"

namespace sogen::fuzzer
{
    struct input_score
    {
        uint64_t blocks{};
        uint32_t new_coverage{};
        std::vector<uint64_t> coverage{};
    };

    using input_handler = std::optional<input_score>(std::span<const uint8_t>);

    struct input_entry
    {
        std::vector<uint8_t> data{};
        input_score score{};
    };

    struct initial_input
    {
        std::vector<uint8_t> data{};
        std::filesystem::path existing_corpus_path{};
    };

    struct corpus_utility
    {
        size_t unique_features{};
        uint64_t rarity{};
        uint64_t blocks{};
        size_t input_size{};
    };

    struct corpus_snapshot_entry
    {
        uint64_t slot_generation{0};
        std::vector<uint8_t> data{};
        corpus_utility utility{};
    };

    struct corpus_slot_mask
    {
        static constexpr size_t word_count = 4;
        static constexpr size_t bit_capacity = word_count * 64;

        std::array<uint64_t, word_count> words{};

        constexpr bool empty() const noexcept
        {
            return (this->words[0] | this->words[1] | this->words[2] | this->words[3]) == 0;
        }

        constexpr bool test(const size_t slot) const noexcept
        {
            return (this->words[slot / 64] & (uint64_t{1} << (slot % 64))) != 0;
        }

        constexpr void set(const size_t slot) noexcept
        {
            this->words[slot / 64] |= uint64_t{1} << (slot % 64);
        }

        constexpr void clear(const size_t slot) noexcept
        {
            this->words[slot / 64] &= ~(uint64_t{1} << (slot % 64));
        }

        constexpr size_t popcount() const noexcept
        {
            return static_cast<size_t>(std::popcount(this->words[0])) + static_cast<size_t>(std::popcount(this->words[1])) +
                   static_cast<size_t>(std::popcount(this->words[2])) + static_cast<size_t>(std::popcount(this->words[3]));
        }

        constexpr size_t first_set_bit() const noexcept
        {
            for (size_t w = 0; w < word_count; ++w)
            {
                if (this->words[w] != 0)
                {
                    return w * 64 + static_cast<size_t>(std::countr_zero(this->words[w]));
                }
            }
            return bit_capacity;
        }

        template <typename Fn>
        constexpr void for_each_set(Fn&& fn) const
        {
            for (size_t w = 0; w < word_count; ++w)
            {
                uint64_t remaining = this->words[w];
                const size_t base = w * 64;
                while (remaining != 0)
                {
                    fn(base + static_cast<size_t>(std::countr_zero(remaining)));
                    remaining &= remaining - 1;
                }
            }
        }

        constexpr bool operator==(const corpus_slot_mask&) const = default;
    };

    struct corpus_snapshot
    {
        uint64_t version{0};
        uint64_t highest_score{0};
        std::vector<corpus_snapshot_entry> entries{};
        std::unordered_map<uint64_t, corpus_slot_mask> feature_masks{};
    };

    class input_generator
    {
      public:
        explicit input_generator(std::optional<uint32_t> seed = std::nullopt, const std::filesystem::path& seed_directory = {},
                                 std::filesystem::path corpus_directory = {}, std::string input_extension = ".bin");

        void access_input(const std::function<input_handler>& handler);

        const std::vector<initial_input>& initial_inputs() const
        {
            return this->initial_inputs_;
        }

        std::vector<initial_input> take_initial_inputs_for_replay();
        void store_replayed_input(initial_input input, input_score score);
        bool store_candidate(input_entry entry, const std::filesystem::path& existing_corpus_path = {});

        uint64_t get_corpus_version() const
        {
            return this->corpus_version_.load(std::memory_order_acquire);
        }

        std::vector<uint8_t> serialize_corpus_meta(uint64_t version) const;
        std::vector<std::pair<uint64_t, std::shared_ptr<const std::vector<uint8_t>>>> get_corpus_slot_payloads() const;
        static bool deserialize_corpus_meta(std::span<const uint8_t> bytes, corpus_snapshot& inout, std::vector<size_t>& dirty_slots);
        static std::vector<uint8_t> generate_input_from_snapshot(const corpus_snapshot& snapshot, random_generator& rng);
        static bool might_improve_snapshot(const corpus_snapshot& snapshot, std::span<const uint64_t> sorted_unique_coverage,
                                           uint64_t blocks, size_t input_size);

        uint64_t get_highest_score();
        double get_average_score();
        size_t get_corpus_size();

        static constexpr size_t max_corpus_size() noexcept
        {
            return 256;
        }

      private:
        struct corpus_entry
        {
            uint64_t slot_generation{0};
            std::shared_ptr<const std::vector<uint8_t>> data{};
            std::vector<uint32_t> feature_ids{};
            corpus_utility utility{};
            std::filesystem::path persisted_path{};
        };

        struct corpus_view_entry
        {
            uint64_t slot_generation{0};
            std::shared_ptr<const std::vector<uint8_t>> data{};
            corpus_utility utility{};
        };

        struct corpus_view
        {
            std::vector<corpus_view_entry> entries{};
            std::unordered_map<uint64_t, corpus_slot_mask> feature_masks{};
            uint64_t highest_score{};
        };

        struct victim_evaluation
        {
            size_t victim_index{};
            corpus_utility candidate_utility{};
            corpus_utility victim_utility{};
        };

        uint64_t generator_id_{};
        mutable std::shared_mutex mutex_{};
        std::mutex corpus_io_mutex_{};
        std::filesystem::path corpus_directory_{};
        std::string input_extension_{".bin"};
        std::atomic_uint64_t corpus_temp_counter_{1};
        std::atomic_uint64_t corpus_version_{1};
        uint64_t next_slot_generation_{1};
        std::shared_ptr<const corpus_view> published_view_{};
        bool pinned_{false};
        random_generator rng_{};
        std::vector<corpus_entry> corpus_{};
        std::vector<initial_input> initial_inputs_{};
        std::unordered_map<uint64_t, uint32_t> feature_ids_{};
        std::vector<corpus_slot_mask> feature_masks_{};
        uint64_t highest_score_{};

        std::shared_ptr<const corpus_view> get_corpus_view() const;
        void publish_view_locked();
        std::vector<uint8_t> generate_next_input();
        void load_seeds(const std::filesystem::path& explicit_directory);
        void store_input_entry(input_entry entry, const std::filesystem::path& existing_corpus_path = {});
        void sync_corpus_files(const std::filesystem::path& write_path, const std::shared_ptr<const std::vector<uint8_t>>& write_data,
                               const std::filesystem::path& remove_path);
        void add_slot_features(size_t slot);
        void remove_slot_features(size_t slot);
        corpus_utility compute_slot_utility(size_t slot) const;
        victim_evaluation evaluate_against_corpus(std::span<const uint64_t> coverage, uint64_t blocks, size_t input_size) const;
        static victim_evaluation evaluate_against_view(const corpus_view& view, std::span<const uint64_t> coverage, uint64_t blocks,
                                                       size_t input_size);
        static bool is_more_useful(const corpus_utility& left, const corpus_utility& right);
    };
} // namespace sogen::fuzzer
