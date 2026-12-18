#include "std_include.hpp"
#include "snapshot_cache.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <random>

namespace sogen::fuzzer_app
{
    namespace
    {
        constexpr uint64_t snapshot_cache_magic = 0x534F47454E465A31ULL; // "SOGENFZ1"
        constexpr uint32_t snapshot_cache_version = 1;

        struct cache_header
        {
            uint64_t magic{snapshot_cache_magic};
            uint32_t version{snapshot_cache_version};
            uint32_t reserved{};
            uint64_t key{};
            uint64_t stop_address{};
            uint64_t state_size{};
        };

        void hash_bytes(uint64_t& hash, const void* data, const size_t size)
        {
            const auto* bytes = static_cast<const uint8_t*>(data);
            for (size_t i = 0; i < size; ++i)
            {
                hash ^= bytes[i];
                hash *= 1099511628211ULL;
            }
        }

        void hash_string(uint64_t& hash, const std::string_view value)
        {
            const uint64_t length = value.size();
            hash_bytes(hash, &length, sizeof(length));
            hash_bytes(hash, value.data(), value.size());
        }

        std::string normalize_windows_string(const std::string_view input)
        {
            std::string normalized(input);
            std::ranges::transform(normalized, normalized.begin(),
                                   [](const unsigned char ch) { return ch == '/' ? '\\' : static_cast<char>(std::tolower(ch)); });
            return normalized;
        }
    } // namespace

    uint64_t compute_snapshot_cache_key(const fuzzer_config& config, const std::string_view backend_name)
    {
        uint64_t hash = 1469598103934665603ULL;
        hash_bytes(hash, &snapshot_cache_version, sizeof(snapshot_cache_version));
        hash_string(hash, backend_name);
        hash_string(hash, normalize_windows_string(config.application));
        hash_string(hash, normalize_windows_string(config.input_file));
        hash_string(hash, config.snapshot_at);

        const uint64_t arg_count = config.arguments.size();
        hash_bytes(hash, &arg_count, sizeof(arg_count));
        for (const auto& arg : config.arguments)
        {
            hash_string(hash, arg);
        }

        std::error_code error{};
        if (!config.emulation_root.empty())
        {
            const auto canonical = std::filesystem::weakly_canonical(config.emulation_root, error);
            hash_string(hash, error ? config.emulation_root.string() : canonical.string());
        }
        if (!config.registry_path.empty())
        {
            const auto canonical = std::filesystem::weakly_canonical(config.registry_path, error);
            hash_string(hash, error ? config.registry_path.string() : canonical.string());
        }

        for (const auto& reg_file : config.registry_files)
        {
            hash_string(hash, reg_file.string());
            std::ifstream stream(reg_file, std::ios::binary);
            if (stream)
            {
                std::vector<char> contents((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
                hash_bytes(hash, contents.data(), contents.size());
            }
        }

        const uint8_t flags = (config.instruction_precision ? 1u : 0u) | (config.derive_after_open ? 2u : 0u) |
                              (config.derive_after_read ? 4u : 0u) | (config.preserve_entry_arguments ? 8u : 0u) |
                              (config.snapshot_match_input ? 16u : 0u) | (config.elevated ? 32u : 0u);
        hash_bytes(hash, &flags, sizeof(flags));
        return hash;
    }

    std::optional<cached_snapshot> load_cached_snapshot(const std::filesystem::path& path, const uint64_t expected_key)
    {
        std::ifstream file(path, std::ios::binary);
        if (!file)
        {
            return std::nullopt;
        }

        cache_header header{};
        file.read(reinterpret_cast<char*>(&header), sizeof(header));
        if (!file || header.magic != snapshot_cache_magic || header.version != snapshot_cache_version || header.key != expected_key ||
            header.state_size == 0)
        {
            return std::nullopt;
        }

        cached_snapshot snapshot{};
        snapshot.stop_address = header.stop_address;
        snapshot.state.resize(static_cast<size_t>(header.state_size));
        file.read(reinterpret_cast<char*>(snapshot.state.data()), static_cast<std::streamsize>(snapshot.state.size()));
        if (!file)
        {
            return std::nullopt;
        }

        return snapshot;
    }

    void save_cached_snapshot(const std::filesystem::path& path, const uint64_t key, const cached_snapshot& snapshot)
    {
        std::error_code error{};
        if (path.has_parent_path())
        {
            std::filesystem::create_directories(path.parent_path(), error);
        }

        auto temp = path;
        temp += ".tmp." + std::to_string(std::random_device{}());

        {
            std::ofstream file(temp, std::ios::binary | std::ios::trunc);
            if (!file)
            {
                throw std::runtime_error("Failed to open snapshot cache file for writing: " + temp.string());
            }

            const cache_header header{
                .key = key,
                .stop_address = snapshot.stop_address,
                .state_size = snapshot.state.size(),
            };
            file.write(reinterpret_cast<const char*>(&header), sizeof(header));
            file.write(reinterpret_cast<const char*>(snapshot.state.data()), static_cast<std::streamsize>(snapshot.state.size()));
            file.flush();
            if (!file)
            {
                file.close();
                std::filesystem::remove(temp, error);
                throw std::runtime_error("Failed to write snapshot cache file: " + temp.string());
            }
        }

        std::filesystem::rename(temp, path, error);
        if (error)
        {
            std::filesystem::remove(temp, error);
            throw std::runtime_error("Failed to publish snapshot cache file: " + error.message());
        }
    }
} // namespace sogen::fuzzer_app
