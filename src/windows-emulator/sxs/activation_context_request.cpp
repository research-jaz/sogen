#include "../std_include.hpp"
#include "activation_context_request.hpp"
#include "activation_context.hpp"
#include <address_utils.hpp>
#include <utils/finally.hpp>
#include "../windows_emulator.hpp"

namespace sogen::sxs
{
    namespace
    {
        using unicode_string64 = UNICODE_STRING<EmulatorTraits<Emu64>>;
        using unicode_string32 = UNICODE_STRING<EmulatorTraits<Emu32>>;

        struct sxs_stream64
        {
            uint32_t flags;
            uint32_t reserved;
            unicode_string64 path;
            uint64_t file_handle;
            uint64_t section_handle;
            uint64_t address;
            uint64_t size;
        };

#pragma pack(push, 4)

        struct sxs_stream32
        {
            uint32_t flags;
            unicode_string32 path;
            uint32_t reserved;
            uint32_t file_handle;
            uint32_t section_handle;
            uint32_t address;
            uint32_t padding;
            uint64_t size;
        };

        struct create_activation_context_request32
        {
            uint32_t flags;
            uint32_t processor_architecture;
            unicode_string32 culture_fallbacks;
            sxs_stream32 manifest;
            sxs_stream32 policy;
            unicode_string32 assembly_directory;
            unicode_string32 assembly_identity;
            uint64_t file_last_write_time;
            uint32_t resource_id;
            uint32_t output_address;
            uint32_t reserved;
            uint32_t reserved2;
            uint32_t result_flags;
        };

#pragma pack(pop)

        struct create_activation_context_request64
        {
            uint32_t flags;
            uint32_t processor_architecture;
            unicode_string64 culture_fallbacks;
            sxs_stream64 manifest;
            sxs_stream64 policy;
            unicode_string64 assembly_directory;
            unicode_string64 assembly_identity;
            uint64_t file_last_write_time;
            uint64_t resource_id;
            uint64_t output_address;
            uint64_t reserved;
            uint32_t reserved2;
            uint32_t result_flags;
        };

        // BaseSrv's SxS request follows the 0x18-byte CSR header, not PORT_MESSAGE.
        constexpr uint64_t csr_header_size = 0x18;
        static_assert(sizeof(sxs_stream32) == 0x28);
        static_assert(sizeof(create_activation_context_request32) == 0x8c);
        static_assert(offsetof(create_activation_context_request32, manifest) == 0x10);
        static_assert(offsetof(create_activation_context_request32, output_address) == 0x7c);
        static_assert(offsetof(create_activation_context_request32, result_flags) == 0x88);
        static_assert(sizeof(sxs_stream64) == 0x38);
        static_assert(sizeof(create_activation_context_request64) == 0xd0);
        static_assert(offsetof(create_activation_context_request64, manifest) == 0x18);
        static_assert(offsetof(create_activation_context_request64, assembly_directory) == 0x88);
        static_assert(offsetof(create_activation_context_request64, output_address) == 0xb8);
        static_assert(offsetof(create_activation_context_request64, result_flags) == 0xcc);

        template <typename Stream>
        bool read_stream(windows_emulator& win_emu, const Stream& stream, std::vector<std::byte>& contents)
        {
            constexpr uint64_t maximum_manifest_size = 16 * 1024 * 1024;
            if (stream.size == 0 || stream.size > maximum_manifest_size)
            {
                return false;
            }
            contents.resize(static_cast<size_t>(stream.size));
            if (stream.address != 0)
            {
                return win_emu.memory.try_read_memory(stream.address, contents.data(), contents.size());
            }
            if (auto* file = win_emu.process.files.get(stream.file_handle); file && file->handle)
            {
                const auto position = file->handle.tell();
                const auto restore = utils::finally([&] { file->handle.seek_to(position); });
                return file->handle.seek_to(0) && file->handle.read(contents) == contents.size();
            }
            const auto* section = win_emu.process.sections.get(stream.section_handle);
            if (!section)
            {
                return false;
            }
            if (section->backing_address != 0)
            {
                return win_emu.memory.try_read_memory(section->backing_address, contents.data(), contents.size());
            }
            std::vector<std::byte> section_contents{};
            if (section->file_name.empty() || !win_emu.file_sys.read_file(section->file_name, &section_contents) ||
                section_contents.size() < contents.size())
            {
                return false;
            }
            std::memcpy(contents.data(), section_contents.data(), contents.size());
            return true;
        }

        template <typename UnicodeString>
        bool read_string(const memory_manager& memory, const UnicodeString& string, std::u16string& value)
        {
            if (string.Length > string.MaximumLength || string.Length % sizeof(char16_t) != 0)
            {
                return false;
            }
            value.resize(string.Length / sizeof(char16_t));
            return value.empty() || memory.try_read_memory(string.Buffer, value.data(), string.Length);
        }

        template <typename Request>
        lpc_request_result create_activation_context(windows_emulator& win_emu, Request& data, const uint64_t request_address)
        {
            if (data.output_address == 0)
            {
                return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
            }

            uint16_t machine{};
            switch (data.processor_architecture)
            {
            case PROCESSOR_ARCHITECTURE_AMD64:
                machine = IMAGE_FILE_MACHINE_AMD64;
                break;
            case PROCESSOR_ARCHITECTURE_INTEL:
            case PROCESSOR_ARCHITECTURE_IA32_ON_WIN64:
                machine = IMAGE_FILE_MACHINE_I386;
                break;
            case PROCESSOR_ARCHITECTURE_ARM64:
                machine = IMAGE_FILE_MACHINE_ARM64;
                break;
            default:
                win_emu.log.warn("Unsupported activation context architecture: %u\n", data.processor_architecture);
                return {STATUS_NOT_SUPPORTED, lpc_request_result::reply_in_place};
            }

            std::vector<std::byte> manifest_contents{};
            std::vector<std::byte> policy_contents{};
            if (!read_stream(win_emu, data.manifest, manifest_contents) ||
                (data.policy.size != 0 && !read_stream(win_emu, data.policy, policy_contents)))
            {
                return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
            }

            std::u16string manifest_name{};
            std::u16string assembly_name{};
            std::u16string policy_name{};
            std::u16string language{};
            if (!read_string(win_emu.memory, data.manifest.path, manifest_name) ||
                !read_string(win_emu.memory, data.assembly_directory, assembly_name) ||
                !read_string(win_emu.memory, data.policy.path, policy_name) ||
                !read_string(win_emu.memory, data.culture_fallbacks, language))
            {
                return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
            }

            const windows_path manifest_path(manifest_name);
            const windows_path assembly_directory(assembly_name);
            if (!manifest_path.is_absolute() || !assembly_directory.is_absolute())
            {
                return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
            }

            mapped_module executable{};
            executable.module_path = assembly_directory / windows_path(manifest_path.leaf());
            executable.machine = machine;

            const activation_context_source manifest{.contents = manifest_contents, .path = manifest_path};
            std::optional<activation_context_source> config{};
            if (!policy_contents.empty())
            {
                config = activation_context_source{.contents = policy_contents, .path = windows_path(policy_name)};
            }
            if (const auto separator = language.find(u'\0'); separator != std::u16string::npos)
            {
                language.resize(separator);
            }

            std::vector<std::byte> blob{};
            try
            {
                blob = build_activation_context(win_emu.file_sys, executable, manifest, config,
                                                windows_path(win_emu.version.get_system_root()), u16_to_u8(language));
            }
            catch (const std::runtime_error& error)
            {
                win_emu.log.warn("Unable to create activation context: %s\n", error.what());
                return {STATUS_SXS_CANT_GEN_ACTCTX, lpc_request_result::reply_in_place};
            }
            catch (const std::bad_alloc&)
            {
                return {STATUS_NO_MEMORY, lpc_request_result::reply_in_place};
            }

            uint64_t address{};
            if constexpr (sizeof(data.output_address) == sizeof(uint32_t))
            {
                address = win_emu.memory.allocate_memory(static_cast<size_t>(page_align_up(blob.size())), memory_permission::read, false, 0,
                                                         memory_region_kind::file_section_view, UINT32_MAX);
            }
            else
            {
                address = win_emu.memory.allocate_memory(static_cast<size_t>(page_align_up(blob.size())), memory_permission::read, false, 0,
                                                         memory_region_kind::file_section_view);
            }
            if (address == 0)
            {
                return {STATUS_NO_MEMORY, lpc_request_result::reply_in_place};
            }

            using output_pointer = decltype(data.output_address);
            const auto output = static_cast<output_pointer>(address);
            if (!win_emu.memory.try_write_memory(address, blob.data(), blob.size()) ||
                !win_emu.memory.try_write_memory(data.output_address, &output, sizeof(output)))
            {
                win_emu.memory.release_memory(address, 0);
                return {STATUS_ACCESS_VIOLATION, lpc_request_result::reply_in_place};
            }

            data.result_flags = 1;
            win_emu.memory.write_memory(request_address, &data, sizeof(data));
            return {STATUS_SUCCESS, lpc_request_result::reply_in_place};
        }
    }

    lpc_request_result handle_create_activation_context(windows_emulator& win_emu, const lpc_request_context& request)
    {
        create_activation_context_request64 data{};
        const auto request_address = request.send_buffer + csr_header_size;
        if (request.send_buffer_length < csr_header_size + sizeof(data) ||
            !win_emu.memory.try_read_memory(request_address, &data, sizeof(data)))
        {
            return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
        }
        return create_activation_context(win_emu, data, request_address);
    }

    NTSTATUS handle_wow64_create_activation_context(windows_emulator& win_emu, const uint32_t request_address)
    {
        create_activation_context_request32 data{};
        if (request_address == 0 || !win_emu.memory.try_read_memory(request_address, &data, sizeof(data)))
        {
            return STATUS_INVALID_PARAMETER;
        }
        return create_activation_context(win_emu, data, request_address).status;
    }
}
