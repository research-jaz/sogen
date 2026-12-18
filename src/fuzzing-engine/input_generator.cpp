#include "input_generator.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <cinttypes>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <unordered_set>

#include <utils/string.hpp>

namespace sogen::fuzzer
{
    namespace
    {
        constexpr size_t max_corpus_entries = input_generator::max_corpus_size();
        static_assert(max_corpus_entries <= corpus_slot_mask::bit_capacity,
                      "Corpus feature bitmasks require at most corpus_slot_mask::bit_capacity corpus entries");
        constexpr size_t max_input_size = 4 * 1024 * 1024;

        constexpr std::array<uint64_t, max_corpus_entries + 2> make_rarity_table()
        {
            std::array<uint64_t, max_corpus_entries + 2> table{};
            for (size_t i = 1; i < table.size(); ++i)
            {
                table[i] = 1'000'000ULL / i;
            }
            return table;
        }

        constexpr auto rarity_table = make_rarity_table();

        uint64_t hash_bytes(const std::span<const uint8_t> input)
        {
            uint64_t hash = 0xcbf29ce484222325ULL;
            for (const auto byte : input)
            {
                hash = (hash ^ byte) * 0x100000001b3ULL;
            }
            return hash;
        }

        bool is_temp_corpus_file(const std::filesystem::path& path)
        {
            const auto name = path.filename().string();
            return name.find(".tmp.") != std::string::npos;
        }

        std::atomic_uint64_t next_generator_id{1};

        bool is_managed_corpus_file(const std::filesystem::path& path)
        {
            const auto name = path.filename().string();
            return name.starts_with("corpus-") && !is_temp_corpus_file(path);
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

        std::filesystem::path make_corpus_file_path(const std::filesystem::path& directory, const std::span<const uint8_t> data,
                                                    const std::string_view extension)
        {
            return directory / sogen::utils::string::va("corpus-%016" PRIx64 "-%zu%.*s", hash_bytes(data), data.size(),
                                                        static_cast<int>(extension.size()), extension.data());
        }

        void write_corpus_file_atomically(const std::filesystem::path& target, const std::span<const uint8_t> data,
                                          const uint64_t unique_id)
        {
            std::error_code error{};
            std::filesystem::create_directories(target.parent_path(), error);

            auto temp = target;
            temp += ".tmp." + std::to_string(unique_id);
            {
                std::ofstream file{temp, std::ios::binary | std::ios::trunc};
                if (!file)
                {
                    return;
                }
                if (!data.empty())
                {
                    file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
                }
                file.flush();
                if (!file)
                {
                    file.close();
                    std::filesystem::remove(temp, error);
                    return;
                }
            }

            std::filesystem::rename(temp, target, error);
            if (error)
            {
                std::filesystem::remove(temp, error);
            }
        }

        std::filesystem::path resolve_seed_directory(const std::filesystem::path& explicit_directory)
        {
            if (!explicit_directory.empty())
            {
                return explicit_directory;
            }

            const char* path = std::getenv("FUZZ_SEEDS");
            return (path != nullptr && path[0] != '\0') ? std::filesystem::path{path} : std::filesystem::path{};
        }

        size_t choose_chunk_len(random_generator& rng, const size_t max_len)
        {
            if (max_len <= 1)
            {
                return max_len;
            }
            const auto bucket = rng.get<size_t>(3);
            size_t cap = 128;
            if (bucket == 0)
            {
                cap = 8;
            }
            else if (bucket == 1)
            {
                cap = 32;
            }
            const size_t limit = std::min(max_len, cap);
            return 1 + rng.get<size_t>(limit);
        }

        void mutate_ascii_number(random_generator& rng, std::vector<uint8_t>& input, const size_t pos)
        {
            size_t start = pos;
            while (start > 0 && input[start - 1] >= '0' && input[start - 1] <= '9')
            {
                --start;
            }
            if (start > 0 && (input[start - 1] == '-' || input[start - 1] == '+'))
            {
                --start;
            }
            size_t end = pos + 1;
            while (end < input.size() && input[end] >= '0' && input[end] <= '9')
            {
                ++end;
            }

            static constexpr std::array<std::string_view, 18> interesting_nums{
                "0",    "1",     "-1",    "2",     "16",    "127",     "128",        "255",         "256",
                "1024", "32767", "32768", "65535", "65536", "1000000", "2147483647", "-2147483648", "4294967295",
            };
            const auto replacement = interesting_nums[rng.get<size_t>(interesting_nums.size())];
            const size_t old_len = end - start;
            if (input.size() - old_len + replacement.size() > max_input_size)
            {
                return;
            }
            input.erase(input.begin() + static_cast<std::ptrdiff_t>(start), input.begin() + static_cast<std::ptrdiff_t>(end));
            input.insert(input.begin() + static_cast<std::ptrdiff_t>(start), replacement.begin(), replacement.end());
        }

        void mutate_input(random_generator& rng, std::vector<uint8_t>& input, const std::span<const uint8_t> donor = {})
        {
            if (input.empty())
            {
                const auto len = std::min<size_t>(rng.get_geometric<size_t>() + 1, 64);
                input.resize(len);
                rng.fill(input);
                return;
            }

            // Stack 1..N individual operators (geometric so single surgical mutations are common while
            // heavier havoc still occurs), avoiding unconditional multi-region binary trashing that breaks
            // structured parsers on every execution.
            const size_t ops = 1 + std::min<size_t>(rng.get_geometric<size_t>(), 7);
            for (size_t op_idx = 0; op_idx < ops; ++op_idx)
            {
                if (input.empty())
                {
                    input.push_back(rng.get<uint8_t>());
                }

                const auto op = rng.get<size_t>(12);
                switch (op)
                {
                case 0: {
                    // Single bit flip.
                    const auto pos = rng.get<size_t>(input.size());
                    input[pos] ^= static_cast<uint8_t>(1u << rng.get<size_t>(8));
                    break;
                }
                case 1: {
                    // Single byte replace (biased toward printable ASCII when replacing ASCII, else full byte).
                    const auto pos = rng.get<size_t>(input.size());
                    const uint8_t cur = input[pos];
                    if (cur >= 0x20 && cur <= 0x7E && rng.get<size_t>(2) == 0)
                    {
                        input[pos] = static_cast<uint8_t>(0x20 + rng.get<size_t>(0x5F));
                    }
                    else
                    {
                        input[pos] = rng.get<uint8_t>();
                    }
                    break;
                }
                case 2: {
                    // Small byte arithmetic (+/- 1..35) or ASCII integer boundary mutation on digits.
                    const auto pos = rng.get<size_t>(input.size());
                    if (input[pos] >= '0' && input[pos] <= '9' && rng.get<size_t>(2) == 0)
                    {
                        mutate_ascii_number(rng, input, pos);
                    }
                    else
                    {
                        const auto delta = static_cast<uint8_t>(1 + rng.get<size_t>(35));
                        input[pos] = rng.get<bool>() ? static_cast<uint8_t>(input[pos] + delta) : static_cast<uint8_t>(input[pos] - delta);
                    }
                    break;
                }
                case 3: {
                    // Interesting 8-bit value.
                    static constexpr std::array<uint8_t, 9> vals8{0, 1, 2, 0x20, 0x7f, 0x80, 0xfe, 0xff, 0x2f};
                    input[rng.get<size_t>(input.size())] = vals8[rng.get<size_t>(vals8.size())];
                    break;
                }
                case 4: {
                    // Interesting 16-bit value (unaligned).
                    if (input.size() >= 2)
                    {
                        static constexpr std::array<uint16_t, 9> vals16{0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff};
                        const auto value = vals16[rng.get<size_t>(vals16.size())];
                        const auto pos = rng.get<size_t>(input.size() - 1);
                        const bool le = rng.get<bool>();
                        input[pos] = static_cast<uint8_t>(le ? (value & 0xffu) : (value >> 8));
                        input[pos + 1] = static_cast<uint8_t>(le ? (value >> 8) : (value & 0xffu));
                    }
                    break;
                }
                case 5: {
                    // Interesting 32-bit value (unaligned).
                    if (input.size() >= 4)
                    {
                        static constexpr std::array<uint32_t, 14> vals32{
                            0, 1, 2, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff,
                        };
                        const auto value = vals32[rng.get<size_t>(vals32.size())];
                        const auto pos = rng.get<size_t>(input.size() - 3);
                        const bool le = rng.get<bool>();
                        for (size_t b = 0; b < 4; ++b)
                        {
                            const auto shift = le ? b : 3 - b;
                            input[pos + b] = static_cast<uint8_t>(value >> (shift * 8));
                        }
                    }
                    break;
                }
                case 6: {
                    // Delete a contiguous slice anywhere in the input.
                    if (input.size() > 1)
                    {
                        const auto len = choose_chunk_len(rng, input.size() - 1);
                        const auto pos = rng.get<size_t>(input.size() - len + 1);
                        input.erase(input.begin() + static_cast<std::ptrdiff_t>(pos),
                                    input.begin() + static_cast<std::ptrdiff_t>(pos + len));
                    }
                    break;
                }
                case 7: {
                    // Insert a duplicated slice from elsewhere in the input (preserves tags/tokens/headers).
                    if (input.size() < max_input_size)
                    {
                        const auto max_len = std::min(input.size(), max_input_size - input.size());
                        const auto len = choose_chunk_len(rng, max_len);
                        const auto src = rng.get<size_t>(input.size() - len + 1);
                        const auto dst = rng.get<size_t>(input.size() + 1);
                        std::vector<uint8_t> slice(input.begin() + static_cast<std::ptrdiff_t>(src),
                                                   input.begin() + static_cast<std::ptrdiff_t>(src + len));
                        input.insert(input.begin() + static_cast<std::ptrdiff_t>(dst), slice.begin(), slice.end());
                    }
                    break;
                }
                case 8: {
                    // Overwrite a slice with another slice copied from the input.
                    if (input.size() >= 2)
                    {
                        const auto len = choose_chunk_len(rng, input.size() / 2);
                        const auto src = rng.get<size_t>(input.size() - len + 1);
                        const auto dst = rng.get<size_t>(input.size() - len + 1);
                        std::vector<uint8_t> slice(input.begin() + static_cast<std::ptrdiff_t>(src),
                                                   input.begin() + static_cast<std::ptrdiff_t>(src + len));
                        std::copy(slice.begin(), slice.end(), input.begin() + static_cast<std::ptrdiff_t>(dst));
                    }
                    break;
                }
                case 9: {
                    // Insert random or repeated bytes at an arbitrary offset.
                    if (input.size() < max_input_size)
                    {
                        const auto max_len = std::min<size_t>(32, max_input_size - input.size());
                        const auto len = choose_chunk_len(rng, max_len);
                        const auto pos = rng.get<size_t>(input.size() + 1);
                        if (rng.get<bool>())
                        {
                            const auto fill_byte = rng.get<bool>() ? input[rng.get<size_t>(input.size())] : rng.get<uint8_t>();
                            input.insert(input.begin() + static_cast<std::ptrdiff_t>(pos), len, fill_byte);
                        }
                        else
                        {
                            std::vector<uint8_t> bytes(len);
                            rng.fill(bytes);
                            input.insert(input.begin() + static_cast<std::ptrdiff_t>(pos), bytes.begin(), bytes.end());
                        }
                    }
                    break;
                }
                case 10: {
                    // Overwrite a contiguous run with random or repeated bytes.
                    const auto len = choose_chunk_len(rng, std::min<size_t>(32, input.size()));
                    const auto pos = rng.get<size_t>(input.size() - len + 1);
                    if (rng.get<bool>())
                    {
                        const auto fill_byte = rng.get<uint8_t>();
                        std::fill_n(input.data() + pos, len, fill_byte);
                    }
                    else
                    {
                        rng.fill(std::span<uint8_t>(input.data() + pos, len));
                    }
                    break;
                }
                case 11: {
                    // Splice / cross-over with another corpus entry when available (fallback to ASCII number/bit flip).
                    if (!donor.empty() && input.size() < max_input_size)
                    {
                        const auto max_len = std::min(donor.size(), max_input_size - input.size());
                        const auto len = choose_chunk_len(rng, max_len);
                        const auto src = rng.get<size_t>(donor.size() - len + 1);
                        if (rng.get<bool>() && len <= input.size())
                        {
                            const auto dst = rng.get<size_t>(input.size() - len + 1);
                            std::memcpy(input.data() + dst, donor.data() + src, len);
                        }
                        else
                        {
                            const auto dst = rng.get<size_t>(input.size() + 1);
                            input.insert(input.begin() + static_cast<std::ptrdiff_t>(dst), donor.begin() + static_cast<std::ptrdiff_t>(src),
                                         donor.begin() + static_cast<std::ptrdiff_t>(src + len));
                        }
                    }
                    else
                    {
                        const auto pos = rng.get<size_t>(input.size());
                        input[pos] ^= static_cast<uint8_t>(1u << rng.get<size_t>(8));
                    }
                    break;
                }
                default:
                    break;
                }
            }
        }
    }

    input_generator::input_generator(const std::optional<uint32_t> seed, const std::filesystem::path& seed_directory,
                                     std::filesystem::path corpus_directory, std::string input_extension)
        : generator_id_(next_generator_id.fetch_add(1, std::memory_order_relaxed)),
          corpus_directory_(std::move(corpus_directory)),
          input_extension_(normalize_extension(std::move(input_extension))),
          pinned_(seed.has_value()),
          rng_(seed ? random_generator{*seed} : random_generator{})
    {
        this->corpus_.reserve(max_corpus_entries);
        if (!this->corpus_directory_.empty())
        {
            std::error_code error{};
            std::filesystem::create_directories(this->corpus_directory_, error);
        }
        this->load_seeds(seed_directory);
        this->publish_view_locked();
    }

    void input_generator::load_seeds(const std::filesystem::path& explicit_directory)
    {
        struct content_key
        {
            uint64_t hash{};
            size_t size{};

            bool operator==(const content_key&) const = default;
        };

        struct content_key_hash
        {
            size_t operator()(const content_key& k) const noexcept
            {
                return static_cast<size_t>(k.hash ^ (k.size * 0x9e3779b97f4a7c15ULL));
            }
        };

        std::unordered_set<content_key, content_key_hash> seen{};

        const auto load_directory = [&](const std::filesystem::path& directory, const bool is_corpus_dir) {
            if (directory.empty())
            {
                return;
            }

            std::error_code error{};
            if (!std::filesystem::is_directory(directory, error))
            {
                return;
            }

            std::vector<std::filesystem::path> files{};
            for (const auto& entry : std::filesystem::directory_iterator(directory, error))
            {
                if (entry.is_regular_file(error) && (!is_corpus_dir || !is_temp_corpus_file(entry.path())))
                {
                    files.push_back(entry.path());
                }
            }
            std::ranges::sort(files);

            for (const auto& path : files)
            {
                std::ifstream stream(path, std::ios::binary);
                if (!stream)
                {
                    continue;
                }

                std::vector<uint8_t> data((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
                if (data.empty() || data.size() > max_input_size)
                {
                    continue;
                }

                const content_key key{.hash = hash_bytes(data), .size = data.size()};
                if (!seen.insert(key).second)
                {
                    continue;
                }

                const auto size = data.size();
                this->initial_inputs_.push_back(initial_input{
                    .data = data,
                    .existing_corpus_path = is_corpus_dir ? path : std::filesystem::path{},
                });

                if (this->corpus_.size() < max_corpus_entries)
                {
                    corpus_entry entry{
                        .slot_generation = this->next_slot_generation_++,
                        .data = std::make_shared<const std::vector<uint8_t>>(std::move(data)),
                        .feature_ids = {},
                        .utility = {.blocks = 0, .input_size = size},
                        .persisted_path = is_corpus_dir ? path : std::filesystem::path{},
                    };
                    this->corpus_.emplace_back(std::move(entry));
                }
            }
        };

        load_directory(this->corpus_directory_, true);
        const auto resolved_seeds = resolve_seed_directory(explicit_directory);
        const size_t before_seeds = this->initial_inputs_.size();
        load_directory(resolved_seeds, false);
        if (!explicit_directory.empty() && this->initial_inputs_.size() == before_seeds && before_seeds == 0)
        {
            std::fprintf(stderr,
                         "Warning: --seeds directory '%s' does not exist or contains no usable seed files; starting from an empty seed\n",
                         explicit_directory.string().c_str());
        }
    }

    std::vector<initial_input> input_generator::take_initial_inputs_for_replay()
    {
        const std::unique_lock lock{this->mutex_};
        auto inputs = std::move(this->initial_inputs_);
        this->initial_inputs_.clear();
        if (!inputs.empty())
        {
            this->corpus_.clear();
            this->feature_ids_.clear();
            this->feature_masks_.clear();
            this->highest_score_ = 0;
            this->publish_view_locked();
        }
        return inputs;
    }

    std::shared_ptr<const input_generator::corpus_view> input_generator::get_corpus_view() const
    {
        struct thread_cache
        {
            uint64_t generator_id{0};
            uint64_t version{0};
            std::shared_ptr<const corpus_view> view{};
        };

        thread_local thread_cache cache{};

        const auto version = this->corpus_version_.load(std::memory_order_acquire);
        if (cache.generator_id == this->generator_id_ && cache.version == version && cache.view)
        {
            return cache.view;
        }

        const std::shared_lock lock{this->mutex_};
        cache.generator_id = this->generator_id_;
        cache.version = this->corpus_version_.load(std::memory_order_acquire);
        cache.view = this->published_view_;
        return cache.view;
    }

    void input_generator::publish_view_locked()
    {
        auto view = std::make_shared<corpus_view>();
        view->highest_score = this->highest_score_;
        view->entries.reserve(this->corpus_.size());
        for (const auto& entry : this->corpus_)
        {
            view->entries.push_back(corpus_view_entry{
                .slot_generation = entry.slot_generation,
                .data = entry.data,
                .utility = entry.utility,
            });
        }
        view->feature_masks.reserve(this->feature_ids_.size());
        for (const auto& [feature, id] : this->feature_ids_)
        {
            const auto& mask = this->feature_masks_[id];
            if (!mask.empty())
            {
                view->feature_masks.emplace(feature, mask);
            }
        }
        this->published_view_ = std::move(view);
        this->corpus_version_.fetch_add(1, std::memory_order_release);
    }

    void input_generator::store_replayed_input(initial_input input, input_score score)
    {
        input_entry entry{
            .data = std::move(input.data),
            .score = std::move(score),
        };
        this->store_input_entry(std::move(entry), input.existing_corpus_path);
    }

    bool input_generator::store_candidate(input_entry entry, const std::filesystem::path& existing_corpus_path)
    {
        const auto before = this->corpus_version_.load(std::memory_order_acquire);
        this->store_input_entry(std::move(entry), existing_corpus_path);
        return this->corpus_version_.load(std::memory_order_acquire) != before;
    }

    std::vector<uint8_t> input_generator::serialize_corpus_meta(const uint64_t version) const
    {
        const auto view = this->get_corpus_view();

        const uint64_t highest_score = view ? view->highest_score : 0;
        const auto entry_count = static_cast<uint32_t>(view ? view->entries.size() : 0);
        const auto feature_count = static_cast<uint32_t>(view ? view->feature_masks.size() : 0);

        const size_t total_size = sizeof(uint64_t) * 2 + sizeof(uint32_t) * 2 + static_cast<size_t>(entry_count) * (sizeof(uint64_t) * 5) +
                                  static_cast<size_t>(feature_count) * (sizeof(uint64_t) + sizeof(corpus_slot_mask));

        std::vector<uint8_t> buffer{};
        buffer.reserve(total_size);
        const auto append_pod = [&](const auto& value) {
            const auto offset = buffer.size();
            buffer.resize(offset + sizeof(value));
            std::memcpy(buffer.data() + offset, &value, sizeof(value));
        };

        append_pod(version);
        append_pod(highest_score);
        append_pod(entry_count);
        append_pod(feature_count);

        if (view)
        {
            for (const auto& entry : view->entries)
            {
                const uint64_t slot_generation = entry.slot_generation;
                const uint64_t unique_features = entry.utility.unique_features;
                const uint64_t rarity = entry.utility.rarity;
                const uint64_t blocks = entry.utility.blocks;
                const uint64_t input_size = entry.utility.input_size;
                append_pod(slot_generation);
                append_pod(unique_features);
                append_pod(rarity);
                append_pod(blocks);
                append_pod(input_size);
            }

            for (const auto& [feature, mask] : view->feature_masks)
            {
                append_pod(feature);
                append_pod(mask.words);
            }
        }

        return buffer;
    }

    std::vector<std::pair<uint64_t, std::shared_ptr<const std::vector<uint8_t>>>> input_generator::get_corpus_slot_payloads() const
    {
        const auto view = this->get_corpus_view();
        std::vector<std::pair<uint64_t, std::shared_ptr<const std::vector<uint8_t>>>> payloads{};
        if (!view)
        {
            return payloads;
        }
        payloads.reserve(view->entries.size());
        for (const auto& entry : view->entries)
        {
            payloads.emplace_back(entry.slot_generation, entry.data);
        }
        return payloads;
    }

    bool input_generator::deserialize_corpus_meta(const std::span<const uint8_t> bytes, corpus_snapshot& inout,
                                                  std::vector<size_t>& dirty_slots)
    {
        size_t offset = 0;
        const auto read_pod = [&](auto& value) -> bool {
            if (offset + sizeof(value) > bytes.size())
            {
                return false;
            }
            std::memcpy(&value, bytes.data() + offset, sizeof(value));
            offset += sizeof(value);
            return true;
        };

        uint64_t version = 0;
        uint64_t highest_score = 0;
        uint32_t entry_count = 0;
        uint32_t feature_count = 0;
        if (!read_pod(version) || !read_pod(highest_score) || !read_pod(entry_count) || !read_pod(feature_count))
        {
            return false;
        }
        if (entry_count > max_corpus_entries)
        {
            return false;
        }

        const size_t expected_size = offset + static_cast<size_t>(entry_count) * (sizeof(uint64_t) * 5) +
                                     static_cast<size_t>(feature_count) * (sizeof(uint64_t) + sizeof(corpus_slot_mask));
        if (expected_size != bytes.size())
        {
            return false;
        }

        dirty_slots.clear();
        inout.entries.resize(entry_count);

        for (uint32_t i = 0; i < entry_count; ++i)
        {
            uint64_t slot_generation = 0;
            uint64_t unique_features = 0;
            uint64_t rarity = 0;
            uint64_t blocks = 0;
            uint64_t input_size = 0;
            if (!read_pod(slot_generation) || !read_pod(unique_features) || !read_pod(rarity) || !read_pod(blocks) || !read_pod(input_size))
            {
                return false;
            }

            auto& entry = inout.entries[i];
            entry.utility = corpus_utility{
                .unique_features = static_cast<size_t>(unique_features),
                .rarity = rarity,
                .blocks = blocks,
                .input_size = static_cast<size_t>(input_size),
            };
            if (entry.slot_generation != slot_generation)
            {
                dirty_slots.push_back(i);
            }
        }

        inout.feature_masks.clear();
        inout.feature_masks.reserve(feature_count);
        for (uint32_t i = 0; i < feature_count; ++i)
        {
            uint64_t feature = 0;
            corpus_slot_mask mask{};
            if (!read_pod(feature) || !read_pod(mask.words))
            {
                return false;
            }
            inout.feature_masks.emplace(feature, mask);
        }

        inout.version = version;
        inout.highest_score = highest_score;
        return true;
    }

    std::vector<uint8_t> input_generator::generate_input_from_snapshot(const corpus_snapshot& snapshot, random_generator& rng)
    {
        std::vector<uint8_t> input{};
        std::span<const uint8_t> donor{};
        if (!snapshot.entries.empty())
        {
            auto index = rng.get<size_t>(snapshot.entries.size());
            if (snapshot.entries.size() > 1 && rng.get<size_t>(2) == 0)
            {
                const auto other = (index + 1 + rng.get<size_t>(snapshot.entries.size() - 1)) % snapshot.entries.size();
                if (is_more_useful(snapshot.entries[other].utility, snapshot.entries[index].utility))
                {
                    index = other;
                }
            }
            input = snapshot.entries[index].data;
            if (snapshot.entries.size() > 1)
            {
                const auto donor_idx = (index + 1 + rng.get<size_t>(snapshot.entries.size() - 1)) % snapshot.entries.size();
                donor = snapshot.entries[donor_idx].data;
            }
        }

        const auto mutation_seed = rng.get<uint32_t>();
        random_generator mutation_rng{mutation_seed};
        mutate_input(mutation_rng, input, donor);
        return input;
    }

    bool input_generator::might_improve_snapshot(const corpus_snapshot& snapshot, const std::span<const uint64_t> sorted_unique_coverage,
                                                 const uint64_t blocks, const size_t input_size)
    {
        if (snapshot.entries.size() < max_corpus_entries || blocks > snapshot.highest_score)
        {
            return true;
        }

        corpus_utility candidate{
            .blocks = blocks,
            .input_size = input_size,
        };
        std::array<size_t, max_corpus_entries> delta_unique{};
        std::array<uint64_t, max_corpus_entries> delta_rarity{};

        for (const auto feature : sorted_unique_coverage)
        {
            const auto it = snapshot.feature_masks.find(feature);
            if (it == snapshot.feature_masks.end() || it->second.empty())
            {
                ++candidate.unique_features;
                candidate.rarity += rarity_table[1];
                continue;
            }

            const auto& mask = it->second;
            const auto freq = mask.popcount();
            candidate.rarity += rarity_table[freq + 1];
            const auto delta = rarity_table[freq] - rarity_table[freq + 1];
            if (freq == 1)
            {
                const auto idx = mask.first_set_bit();
                ++delta_unique[idx];
                delta_rarity[idx] += delta;
                continue;
            }

            mask.for_each_set([&](const size_t idx) { delta_rarity[idx] += delta; });
        }

        auto adjusted = [&](const size_t idx) {
            auto u = snapshot.entries[idx].utility;
            u.unique_features -= delta_unique[idx];
            u.rarity -= delta_rarity[idx];
            return u;
        };

        auto victim_utility = adjusted(0);
        for (size_t i = 1; i < snapshot.entries.size(); ++i)
        {
            const auto current_utility = adjusted(i);
            if (is_more_useful(victim_utility, current_utility))
            {
                victim_utility = current_utility;
            }
        }

        return is_more_useful(candidate, victim_utility);
    }

    std::vector<uint8_t> input_generator::generate_next_input()
    {
        thread_local random_generator thread_rng{};
        auto& rng = this->pinned_ ? this->rng_ : thread_rng;

        std::shared_ptr<const std::vector<uint8_t>> base{};
        std::shared_ptr<const std::vector<uint8_t>> donor{};
        const auto view = this->get_corpus_view();
        if (view && !view->entries.empty())
        {
            auto index = rng.get<size_t>(view->entries.size());
            if (view->entries.size() > 1 && rng.get<size_t>(2) == 0)
            {
                const auto other = (index + 1 + rng.get<size_t>(view->entries.size() - 1)) % view->entries.size();
                if (is_more_useful(view->entries[other].utility, view->entries[index].utility))
                {
                    index = other;
                }
            }

            base = view->entries[index].data;
            if (view->entries.size() > 1)
            {
                const auto donor_idx = (index + 1 + rng.get<size_t>(view->entries.size() - 1)) % view->entries.size();
                donor = view->entries[donor_idx].data;
            }
        }
        const auto mutation_seed = rng.get<uint32_t>();

        auto input = base ? *base : std::vector<uint8_t>{};
        random_generator mutation_rng{mutation_seed};
        mutate_input(mutation_rng, input, donor ? std::span<const uint8_t>{*donor} : std::span<const uint8_t>{});
        return input;
    }

    void input_generator::access_input(const std::function<input_handler>& handler)
    {
        auto next_input = this->generate_next_input();
        auto score = handler(next_input);
        if (!score)
        {
            return;
        }

        input_entry e{};
        e.data = std::move(next_input);
        e.score = std::move(*score);

        this->store_input_entry(std::move(e));
    }

    uint64_t input_generator::get_highest_score()
    {
        const std::shared_lock lock{this->mutex_};
        return this->highest_score_;
    }

    double input_generator::get_average_score()
    {
        const std::shared_lock lock{this->mutex_};
        if (this->corpus_.empty())
        {
            return 0.0;
        }

        double score{0.0};
        for (const auto& entry : this->corpus_)
        {
            score += static_cast<double>(entry.utility.blocks);
        }

        return score / static_cast<double>(this->corpus_.size());
    }

    size_t input_generator::get_corpus_size()
    {
        const std::shared_lock lock{this->mutex_};
        return this->corpus_.size();
    }

    void input_generator::store_input_entry(input_entry entry, const std::filesystem::path& existing_corpus_path)
    {
        std::ranges::sort(entry.score.coverage);
        entry.score.coverage.erase(std::ranges::unique(entry.score.coverage).begin(), entry.score.coverage.end());

        // Lock-free fast-reject against the thread-local cached corpus snapshot (zero mutex/RMW traffic).
        if (const auto view = this->get_corpus_view();
            view && view->entries.size() >= max_corpus_entries && entry.score.blocks <= view->highest_score)
        {
            const auto eval = evaluate_against_view(*view, entry.score.coverage, entry.score.blocks, entry.data.size());
            if (!is_more_useful(eval.candidate_utility, eval.victim_utility))
            {
                return;
            }
        }

        std::filesystem::path write_path{};
        std::shared_ptr<const std::vector<uint8_t>> write_data{};
        std::filesystem::path remove_path{};

        {
            const std::unique_lock lock{this->mutex_};
            const auto previous_highest = this->highest_score_;
            this->highest_score_ = (std::max)(this->highest_score_, entry.score.blocks);

            const auto resolve_persisted_path = [&](const std::span<const uint8_t> data) -> std::filesystem::path {
                if (!existing_corpus_path.empty())
                {
                    return existing_corpus_path;
                }
                if (!this->corpus_directory_.empty())
                {
                    return make_corpus_file_path(this->corpus_directory_, data, this->input_extension_);
                }
                return {};
            };

            if (this->corpus_.size() < max_corpus_entries)
            {
                std::vector<uint32_t> ids{};
                ids.reserve(entry.score.coverage.size());
                for (const auto feature : entry.score.coverage)
                {
                    auto [it, inserted] = this->feature_ids_.emplace(feature, static_cast<uint32_t>(this->feature_masks_.size()));
                    if (inserted)
                    {
                        this->feature_masks_.emplace_back();
                    }
                    ids.push_back(it->second);
                }

                const auto slot = this->corpus_.size();
                const auto input_size = entry.data.size();
                auto shared_data = std::make_shared<const std::vector<uint8_t>>(std::move(entry.data));
                const auto target_path = resolve_persisted_path(*shared_data);
                if (!target_path.empty() && existing_corpus_path.empty())
                {
                    write_path = target_path;
                    write_data = shared_data;
                }

                this->corpus_.push_back(corpus_entry{
                    .slot_generation = this->next_slot_generation_++,
                    .data = std::move(shared_data),
                    .feature_ids = std::move(ids),
                    .utility = {.blocks = entry.score.blocks, .input_size = input_size},
                    .persisted_path = target_path,
                });
                this->add_slot_features(slot);
                this->corpus_[slot].utility = this->compute_slot_utility(slot);
                this->publish_view_locked();
            }
            else
            {
                const auto eval = this->evaluate_against_corpus(entry.score.coverage, entry.score.blocks, entry.data.size());
                if (!is_more_useful(eval.candidate_utility, eval.victim_utility))
                {
                    if (this->highest_score_ != previous_highest)
                    {
                        this->publish_view_locked();
                    }
                    return;
                }

                std::vector<uint32_t> ids{};
                ids.reserve(entry.score.coverage.size());
                for (const auto feature : entry.score.coverage)
                {
                    auto [it, inserted] = this->feature_ids_.emplace(feature, static_cast<uint32_t>(this->feature_masks_.size()));
                    if (inserted)
                    {
                        this->feature_masks_.emplace_back();
                    }
                    ids.push_back(it->second);
                }

                const auto slot = eval.victim_index;
                const auto input_size = entry.data.size();
                auto shared_data = std::make_shared<const std::vector<uint8_t>>(std::move(entry.data));
                const auto target_path = resolve_persisted_path(*shared_data);
                if (!target_path.empty() && existing_corpus_path.empty())
                {
                    write_path = target_path;
                    write_data = shared_data;
                }

                const auto evicted_path = this->corpus_[slot].persisted_path;
                this->remove_slot_features(slot);
                this->corpus_[slot] = corpus_entry{
                    .slot_generation = this->next_slot_generation_++,
                    .data = std::move(shared_data),
                    .feature_ids = std::move(ids),
                    .utility = {.blocks = entry.score.blocks, .input_size = input_size},
                    .persisted_path = target_path,
                };
                this->add_slot_features(slot);
                this->corpus_[slot].utility = this->compute_slot_utility(slot);
                this->publish_view_locked();

                if (!evicted_path.empty() && evicted_path != target_path && is_managed_corpus_file(evicted_path))
                {
                    const bool still_referenced =
                        std::ranges::any_of(this->corpus_, [&](const corpus_entry& item) { return item.persisted_path == evicted_path; });
                    if (!still_referenced)
                    {
                        remove_path = evicted_path;
                    }
                }
            }
        }

        if (!write_path.empty() || !remove_path.empty())
        {
            this->sync_corpus_files(write_path, write_data, remove_path);
        }
    }

    void input_generator::sync_corpus_files(const std::filesystem::path& write_path,
                                            const std::shared_ptr<const std::vector<uint8_t>>& write_data,
                                            const std::filesystem::path& remove_path)
    {
        const std::lock_guard io_lock{this->corpus_io_mutex_};
        std::error_code error{};

        if (!write_path.empty() && write_data)
        {
            bool still_in_corpus = false;
            {
                const std::shared_lock lock{this->mutex_};
                still_in_corpus =
                    std::ranges::any_of(this->corpus_, [&](const corpus_entry& item) { return item.persisted_path == write_path; });
            }
            if (still_in_corpus && !std::filesystem::exists(write_path, error))
            {
                const auto unique_id = this->corpus_temp_counter_.fetch_add(1, std::memory_order_relaxed);
                write_corpus_file_atomically(write_path, *write_data, unique_id);
            }
        }

        if (!remove_path.empty() && is_managed_corpus_file(remove_path))
        {
            bool still_referenced = false;
            {
                const std::shared_lock lock{this->mutex_};
                still_referenced =
                    std::ranges::any_of(this->corpus_, [&](const corpus_entry& item) { return item.persisted_path == remove_path; });
            }
            if (!still_referenced)
            {
                std::filesystem::remove(remove_path, error);
            }
        }
    }

    void input_generator::add_slot_features(const size_t slot)
    {
        for (const auto id : this->corpus_[slot].feature_ids)
        {
            auto& mask = this->feature_masks_[id];
            const auto old_mask = mask;
            assert(!old_mask.test(slot));
            const auto old_freq = old_mask.popcount();
            mask.set(slot);
            if (old_freq == 0)
            {
                continue;
            }

            const auto delta_rarity = rarity_table[old_freq] - rarity_table[old_freq + 1];
            if (old_freq == 1)
            {
                auto& other = this->corpus_[old_mask.first_set_bit()].utility;
                --other.unique_features;
                other.rarity -= delta_rarity;
                continue;
            }

            old_mask.for_each_set([&](const size_t idx) { this->corpus_[idx].utility.rarity -= delta_rarity; });
        }
    }

    void input_generator::remove_slot_features(const size_t slot)
    {
        for (const auto id : this->corpus_[slot].feature_ids)
        {
            auto& mask = this->feature_masks_[id];
            assert(mask.test(slot));
            const auto old_freq = mask.popcount();
            mask.clear(slot);
            if (mask.empty())
            {
                continue;
            }

            const auto new_freq = old_freq - 1;
            const auto delta_rarity = rarity_table[new_freq] - rarity_table[old_freq];
            if (new_freq == 1)
            {
                auto& other = this->corpus_[mask.first_set_bit()].utility;
                ++other.unique_features;
                other.rarity += delta_rarity;
                continue;
            }

            mask.for_each_set([&](const size_t idx) { this->corpus_[idx].utility.rarity += delta_rarity; });
        }
    }

    corpus_utility input_generator::compute_slot_utility(const size_t slot) const
    {
        const auto& entry = this->corpus_[slot];
        corpus_utility result{
            .blocks = entry.utility.blocks,
            .input_size = entry.utility.input_size,
        };
        for (const auto id : entry.feature_ids)
        {
            const auto freq = this->feature_masks_[id].popcount();
            assert(freq > 0);
            result.unique_features += freq == 1 ? 1 : 0;
            result.rarity += rarity_table[freq];
        }
        return result;
    }

    input_generator::victim_evaluation input_generator::evaluate_against_corpus(const std::span<const uint64_t> coverage,
                                                                                const uint64_t blocks, const size_t input_size) const
    {
        corpus_utility candidate{
            .blocks = blocks,
            .input_size = input_size,
        };
        std::array<size_t, max_corpus_entries> delta_unique{};
        std::array<uint64_t, max_corpus_entries> delta_rarity{};

        for (const auto feature : coverage)
        {
            const auto it = this->feature_ids_.find(feature);
            if (it == this->feature_ids_.end())
            {
                ++candidate.unique_features;
                candidate.rarity += rarity_table[1];
                continue;
            }

            const auto& mask = this->feature_masks_[it->second];
            if (mask.empty())
            {
                ++candidate.unique_features;
                candidate.rarity += rarity_table[1];
                continue;
            }

            const auto freq = mask.popcount();
            candidate.rarity += rarity_table[freq + 1];
            const auto delta = rarity_table[freq] - rarity_table[freq + 1];
            if (freq == 1)
            {
                const auto idx = mask.first_set_bit();
                ++delta_unique[idx];
                delta_rarity[idx] += delta;
                continue;
            }

            mask.for_each_set([&](const size_t idx) { delta_rarity[idx] += delta; });
        }

        size_t victim_index = 0;
        auto adjusted = [&](const size_t idx) {
            auto u = this->corpus_[idx].utility;
            u.unique_features -= delta_unique[idx];
            u.rarity -= delta_rarity[idx];
            return u;
        };

        auto victim_utility = adjusted(0);
        for (size_t i = 1; i < this->corpus_.size(); ++i)
        {
            const auto current_utility = adjusted(i);
            if (is_more_useful(victim_utility, current_utility))
            {
                victim_index = i;
                victim_utility = current_utility;
            }
        }

        return victim_evaluation{
            .victim_index = victim_index,
            .candidate_utility = candidate,
            .victim_utility = victim_utility,
        };
    }

    input_generator::victim_evaluation input_generator::evaluate_against_view(const corpus_view& view,
                                                                              const std::span<const uint64_t> coverage,
                                                                              const uint64_t blocks, const size_t input_size)
    {
        corpus_utility candidate{
            .blocks = blocks,
            .input_size = input_size,
        };
        std::array<size_t, max_corpus_entries> delta_unique{};
        std::array<uint64_t, max_corpus_entries> delta_rarity{};

        for (const auto feature : coverage)
        {
            const auto it = view.feature_masks.find(feature);
            if (it == view.feature_masks.end() || it->second.empty())
            {
                ++candidate.unique_features;
                candidate.rarity += rarity_table[1];
                continue;
            }

            const auto& mask = it->second;
            const auto freq = mask.popcount();
            candidate.rarity += rarity_table[freq + 1];
            const auto delta = rarity_table[freq] - rarity_table[freq + 1];
            if (freq == 1)
            {
                const auto idx = mask.first_set_bit();
                ++delta_unique[idx];
                delta_rarity[idx] += delta;
                continue;
            }

            mask.for_each_set([&](const size_t idx) { delta_rarity[idx] += delta; });
        }

        size_t victim_index = 0;
        auto adjusted = [&](const size_t idx) {
            auto u = view.entries[idx].utility;
            u.unique_features -= delta_unique[idx];
            u.rarity -= delta_rarity[idx];
            return u;
        };

        auto victim_utility = adjusted(0);
        for (size_t i = 1; i < view.entries.size(); ++i)
        {
            const auto current_utility = adjusted(i);
            if (is_more_useful(victim_utility, current_utility))
            {
                victim_index = i;
                victim_utility = current_utility;
            }
        }

        return victim_evaluation{
            .victim_index = victim_index,
            .candidate_utility = candidate,
            .victim_utility = victim_utility,
        };
    }

    bool input_generator::is_more_useful(const corpus_utility& left, const corpus_utility& right)
    {
        if (left.unique_features != right.unique_features)
        {
            return left.unique_features > right.unique_features;
        }
        if (left.rarity != right.rarity)
        {
            return left.rarity > right.rarity;
        }
        if (left.blocks != right.blocks)
        {
            return left.blocks > right.blocks;
        }
        return left.input_size < right.input_size;
    }
} // namespace sogen::fuzzer
