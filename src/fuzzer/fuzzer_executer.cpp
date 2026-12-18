#include "std_include.hpp"
#include "coverage_discovery.hpp"
#include "fuzzer_executer.hpp"

#include <utils/finally.hpp>
#include <utils/string.hpp>

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <sys/stat.h>

namespace sogen::fuzzer_app
{
    struct memory_testcase_buffer
    {
        std::vector<std::byte> bytes{};
    };

    namespace
    {
        const char* format_memory_operation(const memory_operation op)
        {
            const bool has_exec = (op & memory_permission::exec) != memory_permission::none;
            const bool has_write = (op & memory_permission::write) != memory_permission::none;
            const bool has_read = (op & memory_permission::read) != memory_permission::none;
            if (has_exec)
            {
                return "exec";
            }
            if (has_write)
            {
                return "write";
            }
            if (has_read)
            {
                return "read";
            }
            return "unknown";
        }

        const char* format_memory_violation_type(const memory_violation_type type)
        {
            switch (type)
            {
            case memory_violation_type::unmapped:
                return "unmapped";
            case memory_violation_type::protection:
                return "protection";
            }
            return "unknown";
        }

        std::string format_module_location(module_manager& mod_manager, const uint64_t address)
        {
            if (const auto* mod = mod_manager.find_by_address(address); mod != nullptr)
            {
                return utils::string::va("%s+0x%" PRIx64, mod->name.c_str(), address - mod->image_base);
            }
            return {};
        }

        struct compat_stat make_memory_file_stat(const size_t size)
        {
            struct compat_stat st{};

            st.st_mode = S_IFREG | 0644;
            st.st_nlink = 1;
            st.st_size = static_cast<int64_t>(size);
            constexpr timespec fixed_time{.tv_sec = 1700000000, .tv_nsec = 0};
            st.st_atimespec = fixed_time;
            st.st_mtimespec = fixed_time;
            st.st_ctimespec = fixed_time;
            return st;
        }

        class memory_testcase_file final : public i_file
        {
          public:
            memory_testcase_file(std::shared_ptr<memory_testcase_buffer> buffer, const bool append)
                : buffer_(std::move(buffer)),
                  append_(append)
            {
            }

            size_t read(const std::span<std::byte> out) override
            {
                const auto& data = this->buffer_->bytes;
                if (this->pos_ >= data.size() || out.empty())
                {
                    return 0;
                }
                const auto count = (std::min)(out.size(), data.size() - this->pos_);
                std::memcpy(out.data(), data.data() + this->pos_, count);
                this->pos_ += count;
                return count;
            }

            size_t write(const std::span<const std::byte> in) override
            {
                auto& data = this->buffer_->bytes;
                if (this->append_)
                {
                    this->pos_ = data.size();
                }
                if (in.empty())
                {
                    return 0;
                }
                if (this->pos_ + in.size() > data.size())
                {
                    data.resize(this->pos_ + in.size());
                }
                std::memcpy(data.data() + this->pos_, in.data(), in.size());
                this->pos_ += in.size();
                return in.size();
            }

            bool flush() override
            {
                return true;
            }

            bool seek(const int64_t offset, const int origin) override
            {
                int64_t base = 0;
                if (origin == SEEK_SET)
                {
                    base = 0;
                }
                else if (origin == SEEK_CUR)
                {
                    base = static_cast<int64_t>(this->pos_);
                }
                else if (origin == SEEK_END)
                {
                    base = static_cast<int64_t>(this->buffer_->bytes.size());
                }
                else
                {
                    return false;
                }

                const int64_t target = base + offset;
                if (target < 0)
                {
                    return false;
                }
                this->pos_ = static_cast<size_t>(target);
                return true;
            }

            int64_t tell() override
            {
                return static_cast<int64_t>(this->pos_);
            }

            int64_t size() override
            {
                return static_cast<int64_t>(this->buffer_->bytes.size());
            }

            bool resize(const uint64_t new_size) override
            {
                this->buffer_->bytes.resize(static_cast<size_t>(new_size));
                return true;
            }

            std::optional<struct compat_stat> stat() override
            {
                return make_memory_file_stat(this->buffer_->bytes.size());
            }

          private:
            std::shared_ptr<memory_testcase_buffer> buffer_{};
            size_t pos_{0};
            bool append_{false};
        };

        class memory_testcase_provider final : public mount_provider
        {
          public:
            explicit memory_testcase_provider(std::shared_ptr<memory_testcase_buffer> buffer)
                : buffer_(std::move(buffer))
            {
            }

            std::optional<struct compat_stat> stat(const windows_path& path) const override
            {
                if (!path.empty())
                {
                    return std::nullopt;
                }
                return make_memory_file_stat(this->buffer_->bytes.size());
            }

            std::vector<directory_entry> list(const windows_path&) const override
            {
                return {};
            }

            open_result open(const windows_path& path, const std::u16string& mode) override
            {
                if (!path.empty())
                {
                    return {.status = STATUS_OBJECT_PATH_NOT_FOUND};
                }
                if (!mode.empty() && mode.front() == u'w')
                {
                    this->buffer_->bytes.clear();
                }
                const bool append = mode.find(u'a') != std::u16string::npos;
                return {
                    .file = std::make_unique<memory_testcase_file>(this->buffer_, append),
                    .status = STATUS_SUCCESS,
                };
            }

            NTSTATUS create_directory(const windows_path&) override
            {
                return STATUS_ACCESS_DENIED;
            }

            NTSTATUS rename(const windows_path&, const windows_path&) override
            {
                return STATUS_ACCESS_DENIED;
            }

            NTSTATUS remove(const windows_path&) override
            {
                return STATUS_ACCESS_DENIED;
            }

          private:
            std::optional<std::filesystem::path> get_host_path(const windows_path&) const override
            {
                return std::nullopt;
            }

            std::shared_ptr<memory_testcase_buffer> buffer_{};
        };

        emulator_interfaces build_worker_interfaces(const fuzzer_config& config, const std::shared_ptr<memory_testcase_buffer>& buffer)
        {
            emulator_interfaces interfaces{};
            if (!config.input_file.empty() && buffer)
            {
                interfaces.mounts.push_back(provider_mount{
                    .guest_path = windows_path(config.input_file),
                    .provider = std::make_unique<memory_testcase_provider>(buffer),
                    .mode = filesystem_mode::read_write,
                });
            }
            return interfaces;
        }

        uint64_t hash_failure_identity(const std::string_view module_name, const uint64_t offset, const uint32_t status,
                                       const std::string_view kind)
        {
            uint64_t hash = 1469598103934665603ULL;
            const auto mix = [&](const void* data, const size_t size) {
                const auto* bytes = static_cast<const uint8_t*>(data);
                for (size_t i = 0; i < size; ++i)
                {
                    hash ^= bytes[i];
                    hash *= 1099511628211ULL;
                }
            };
            mix(kind.data(), kind.size());
            mix(module_name.data(), module_name.size());
            mix(&offset, sizeof(offset));
            mix(&status, sizeof(status));
            return hash;
        }

        std::filesystem::path create_worker_cow_dir(const std::filesystem::path& base)
        {
            const auto cow = base / "cow";
            std::filesystem::create_directories(cow);
            return cow;
        }

        constexpr bool is_fatal_first_chance_exception(const uint32_t status)
        {
            switch (status)
            {
            case 0x40000015u: // STATUS_FATAL_APP_EXIT
            case 0xC0000005u: // STATUS_ACCESS_VIOLATION
            case 0xC0000006u: // STATUS_IN_PAGE_ERROR
            case 0xC000001Du: // STATUS_ILLEGAL_INSTRUCTION
            case 0xC0000025u: // STATUS_NONCONTINUABLE_EXCEPTION
            case 0xC0000026u: // STATUS_INVALID_DISPOSITION
            case 0xC000008Cu: // STATUS_ARRAY_BOUNDS_EXCEEDED
            case 0xC0000094u: // STATUS_INTEGER_DIVIDE_BY_ZERO
            case 0xC0000096u: // STATUS_PRIVILEGED_INSTRUCTION
            case 0xC00000FDu: // STATUS_STACK_OVERFLOW
            case 0xC0000374u: // STATUS_HEAP_CORRUPTION
            case 0xC0000409u: // STATUS_STACK_BUFFER_OVERRUN
            case 0xC0000420u: // STATUS_ASSERTION_FAILURE
            case 0xC0000602u: // STATUS_FAIL_FAST_EXCEPTION
                return true;
            default:
                return false;
            }
        }

        constexpr bool is_crash_ntstatus(const uint32_t status)
        {
            if (status == 0x40000015u || status == 0xE06D7363u || status == 0x80000029u)
            {
                return true;
            }
            if (status >= 0x80000001u && status <= 0x80000004u)
            {
                return true;
            }
            return status >= 0xC0000000u && status <= 0xCFFFFFFFu;
        }

        bool is_exception_or_exit_syscall(const std::string_view name)
        {
            return name == "NtRaiseException" || name == "NtRaiseHardError" || name == "NtTerminateProcess" ||
                   name == "NtTerminateThread" || name == "NtContinue" || name == "NtContinueEx";
        }
    } // namespace

    emulator_executer::emulator_executer(const fuzzer_config& config, const cached_snapshot& snapshot, const bool collect_coverage,
                                         const bool warn_missing_coverage_module, const upfront_coverage_plan* coverage_plan)
        : config_(config),
          coverage_plan_(coverage_plan),
          temp_dir_("sogen-fuzzer-worker"),
          testcase_buffer_(config.input_file.empty() ? nullptr : std::make_shared<memory_testcase_buffer>()),
          emu_(create_emulator_backend(config), build_emulator_settings(config, create_worker_cow_dir(this->temp_dir_.path)), {},
               build_worker_interfaces(config, this->testcase_buffer_)),
          collect_coverage_(collect_coverage)
    {
        this->emu_.log.disable_output(true);

        utils::buffer_deserializer deserializer{snapshot.state};
        this->emu_.deserialize(deserializer);
        this->emu_.save_snapshot();

        if (snapshot.stop_address != 0)
        {
            const auto& entry_thread = this->emu_.current_thread();
            this->entry_thread_id_ = entry_thread.id;
            this->entry_is_compat_ = this->emu_.x64_emu().reg<uint16_t>(x86_register::cs) == 0x23;
            if (this->entry_is_compat_)
            {
                this->entry_sp_ = this->emu_.x64_emu().reg<uint32_t>(x86_register::esp);
                if (entry_thread.teb32)
                {
                    this->entry_stack_base_ = entry_thread.teb32->read().NtTib.StackBase;
                }
            }
            else
            {
                this->entry_sp_ = this->emu_.x64_emu().reg<uint64_t>(x86_register::rsp);
                if (entry_thread.teb64)
                {
                    this->entry_stack_base_ = entry_thread.teb64->read().NtTib.StackBase;
                }
            }

            this->stop_hook_ = this->emu_.x64_emu().hook_memory_execution(snapshot.stop_address, [this](cpu_interface&, uint64_t) {
                this->last_stop_hook_hit_ = true;
                this->emu_.stop();
            });
        }

        if (this->collect_coverage_)
        {
            this->install_coverage_hook(warn_missing_coverage_module);
        }

        if (this->coverage_plan_ != nullptr && !this->awaiting_dynamic_coverage_modules_.empty())
        {
            for (const auto& name : this->awaiting_dynamic_coverage_modules_)
            {
                if (const auto* blocks = this->coverage_plan_->find_static_blocks(name); blocks != nullptr && !blocks->block_rvas.empty())
                {
                    this->dynamic_module_static_blocks_.push_back(*blocks);
                }
            }
        }
        this->coverage_plan_ = nullptr;
    }

    emulator_executer::~emulator_executer()
    {
        for (auto* hook : this->coverage_hooks_)
        {
            this->emu_.emu().delete_hook(hook);
        }
        if (this->stop_hook_ != nullptr)
        {
            this->emu_.emu().delete_hook(this->stop_hook_);
        }
    }

    void emulator_executer::install_coverage_hook_for_module(const mapped_module& mod, std::vector<emulator_hook*>& hook_sink)
    {
        const uint64_t range_base = mod.image_base;
        const uint64_t range_size = mod.size_of_image;
        if (range_size == 0)
        {
            return;
        }

        if (this->emu_.emu().supports_exit_free_execution_coverage())
        {
            this->exit_free_coverage_ = true;

            struct exec_range
            {
                uint64_t start{};
                uint64_t length{};
                bool writable{};
            };

            std::vector<exec_range> exec_ranges{};
            for (const auto& section : mod.sections)
            {
                if (section.region.length > 0 && (section.region.permissions & memory_permission::exec) != memory_permission::none)
                {
                    exec_ranges.push_back(exec_range{
                        .start = section.region.start,
                        .length = section.region.length,
                        .writable = (section.region.permissions & memory_permission::write) != memory_permission::none,
                    });
                }
            }
            if (exec_ranges.empty())
            {
                exec_ranges.push_back(exec_range{.start = range_base, .length = range_size, .writable = false});
            }

            const auto on_block = [this](const uint64_t address) {
                if (this->active_coverage_handler_ != nullptr)
                {
                    this->run_fired_blocks_.push_back(address);
                    (*this->active_coverage_handler_)(address);
                }
            };

            const auto in_seedable_exec_section = [&](const uint64_t address) {
                for (const auto& range : exec_ranges)
                {
                    if (!range.writable && address >= range.start && address - range.start < range.length)
                    {
                        return true;
                    }
                }
                return false;
            };

            const auto in_any_exec_section = [&](const uint64_t address) {
                for (const auto& range : exec_ranges)
                {
                    if (address >= range.start && address - range.start < range.length)
                    {
                        return true;
                    }
                }
                return false;
            };

            if (this->config_.coverage_mode == coverage_instrumentation_mode::static_blocks && has_fast_decomp_support())
            {
                std::vector<uint64_t> owned_rvas{};
                std::span<const uint64_t> block_rvas{};
                if (this->coverage_plan_ != nullptr)
                {
                    if (const auto* blocks = this->coverage_plan_->find_static_blocks(mod.name);
                        blocks != nullptr && !blocks->block_rvas.empty())
                    {
                        block_rvas = blocks->block_rvas;
                    }
                }
                if (block_rvas.empty())
                {
                    for (const auto& entry : this->dynamic_module_static_blocks_)
                    {
                        if (module_name_matches(mod.name, entry.module_name) && !entry.block_rvas.empty())
                        {
                            block_rvas = entry.block_rvas;
                            break;
                        }
                    }
                }
                if (block_rvas.empty() && !mod.path.empty())
                {
                    try
                    {
                        if (const auto host_path = this->emu_.file_sys.translate(mod.path);
                            host_path && std::filesystem::is_regular_file(*host_path))
                        {
                            owned_rvas = discover_block_rvas_for_file(*host_path, 0);
                            block_rvas = owned_rvas;
                        }
                    }
                    catch (const std::exception& error)
                    {
                        std::fprintf(stderr, "Warning: static block discovery failed for %s (%s); falling back to dynamic coverage\n",
                                     mod.name.c_str(), error.what());
                    }
                }

                if (!block_rvas.empty())
                {
                    const bool has_ro_exec = std::ranges::any_of(exec_ranges, [](const exec_range& range) { return !range.writable; });
                    std::vector<uint64_t> block_vas{};
                    block_vas.reserve(block_rvas.size());
                    for (const auto rva : block_rvas)
                    {
                        if (rva >= range_size)
                        {
                            continue;
                        }
                        const auto va = range_base + rva;
                        if (has_ro_exec ? in_seedable_exec_section(va) : in_any_exec_section(va))
                        {
                            block_vas.push_back(va);
                        }
                    }

                    if (!block_vas.empty())
                    {
                        hook_sink.push_back(this->emu_.emu().hook_static_execution_coverage(range_base, range_size, block_vas, on_block));
                        return;
                    }
                }
            }

            for (const auto& range : exec_ranges)
            {
                hook_sink.push_back(this->emu_.emu().hook_execution_coverage(range.start, range.length, on_block));
            }

            // Restrict speculative export seeding to read-only executable code sections so data exports
            // (e.g. staticMetaObject, vtables, singleton pointers in .bss/.data/.rdata) on DLLs without
            // NX_COMPAT are never overwritten with INT3.
            std::vector<uint64_t> entry_seeds{};
            entry_seeds.reserve(mod.exports.size() + 1);
            if (in_seedable_exec_section(mod.entry_point))
            {
                entry_seeds.push_back(mod.entry_point);
            }
            for (const auto& symbol : mod.exports)
            {
                if (in_seedable_exec_section(symbol.address))
                {
                    entry_seeds.push_back(symbol.address);
                }
            }
            if (!entry_seeds.empty())
            {
                this->emu_.emu().seed_execution_coverage(entry_seeds);
            }
            return;
        }

        hook_sink.push_back(this->emu_.emu().hook_basic_block([this, range_base, range_size](cpu_interface&, const basic_block& block) {
            if (this->active_coverage_handler_ == nullptr)
            {
                return;
            }
            if (block.address < range_base || block.address - range_base >= range_size)
            {
                return;
            }
            if (this->visited_blocks_.emplace(block.address).second)
            {
                (*this->active_coverage_handler_)(block.address);
            }
        }));
    }

    void emulator_executer::install_coverage_hook(const bool warn_missing_module)
    {
        std::span<const std::string> target_modules{};
        if (this->coverage_plan_ != nullptr && !this->coverage_plan_->modules.empty())
        {
            target_modules = this->coverage_plan_->modules;
        }
        else if (!this->config_.coverage_modules.empty())
        {
            target_modules = this->config_.coverage_modules;
        }

        if (!target_modules.empty())
        {
            for (const auto& target_name : target_modules)
            {
                bool found = false;
                for (const auto& [_, mod] : this->emu_.mod_manager.modules())
                {
                    if (module_name_matches(mod.name, target_name))
                    {
                        this->install_coverage_hook_for_module(mod, this->coverage_hooks_);
                        found = true;
                        break;
                    }
                }

                if (!found)
                {
                    this->awaiting_dynamic_coverage_modules_.push_back(target_name);
                    if (warn_missing_module)
                    {
                        std::fprintf(stderr, "Warning: --coverage-module '%s' is not loaded at snapshot time; waiting for dynamic load\n",
                                     target_name.c_str());
                    }
                }
            }
            return;
        }

        if (this->emu_.mod_manager.executable != nullptr)
        {
            this->install_coverage_hook_for_module(*this->emu_.mod_manager.executable, this->coverage_hooks_);
            return;
        }

        if (!this->emu_.emu().supports_exit_free_execution_coverage())
        {
            this->coverage_hooks_.push_back(this->emu_.emu().hook_basic_block([this](cpu_interface&, const basic_block& block) {
                if (this->active_coverage_handler_ == nullptr)
                {
                    return;
                }
                if (this->visited_blocks_.emplace(block.address).second)
                {
                    (*this->active_coverage_handler_)(block.address);
                }
            }));
        }
    }

    std::string emulator_executer::format_crash_details(const uint64_t rip, const std::optional<std::string>& fault_line)
    {
        std::string out{};
        auto& cpu = this->emu_.x64_emu();
        auto& mods = this->emu_.mod_manager;
        const auto cs = cpu.reg<uint16_t>(x86_register::cs);
        const bool is64 = (cs | 3u) == 0x33;

        if (fault_line && !fault_line->empty())
        {
            out += "  fault: " + *fault_line + "\n";
        }

        std::array<uint8_t, 16> insn_bytes{};
        size_t insn_len = 0;
        for (; insn_len < insn_bytes.size(); ++insn_len)
        {
            if (!cpu.try_read_memory(rip + insn_len, &insn_bytes[insn_len], 1))
            {
                break;
            }
        }
        if (insn_len > 0)
        {
            out += "  insn: ";
            for (size_t i = 0; i < insn_len; ++i)
            {
                out += utils::string::va(" %02x", insn_bytes[i]);
            }
            const auto loc = format_module_location(mods, rip);
            if (!loc.empty())
            {
                out += utils::string::va(" (rip=0x%" PRIx64 ", %s)\n", rip, loc.c_str());
            }
            else
            {
                out += utils::string::va(" (rip=0x%" PRIx64 ")\n", rip);
            }
        }

        uint64_t sp = 0;
        uint64_t bp = 0;
        if (is64)
        {
            const auto rax = cpu.reg<uint64_t>(x86_register::rax);
            const auto rbx = cpu.reg<uint64_t>(x86_register::rbx);
            const auto rcx = cpu.reg<uint64_t>(x86_register::rcx);
            const auto rdx = cpu.reg<uint64_t>(x86_register::rdx);
            const auto rsi = cpu.reg<uint64_t>(x86_register::rsi);
            const auto rdi = cpu.reg<uint64_t>(x86_register::rdi);
            bp = cpu.reg<uint64_t>(x86_register::rbp);
            sp = cpu.reg<uint64_t>(x86_register::rsp);
            const auto r8 = cpu.reg<uint64_t>(x86_register::r8);
            const auto r9 = cpu.reg<uint64_t>(x86_register::r9);
            const auto r10 = cpu.reg<uint64_t>(x86_register::r10);
            const auto r11 = cpu.reg<uint64_t>(x86_register::r11);
            const auto r12 = cpu.reg<uint64_t>(x86_register::r12);
            const auto r13 = cpu.reg<uint64_t>(x86_register::r13);
            const auto r14 = cpu.reg<uint64_t>(x86_register::r14);
            const auto r15 = cpu.reg<uint64_t>(x86_register::r15);
            const auto rflags = cpu.reg<uint64_t>(x86_register::eflags);
            out += utils::string::va("  regs:  rax=0x%016" PRIx64 " rbx=0x%016" PRIx64 " rcx=0x%016" PRIx64 " rdx=0x%016" PRIx64 "\n"
                                     "         rsi=0x%016" PRIx64 " rdi=0x%016" PRIx64 " rbp=0x%016" PRIx64 " rsp=0x%016" PRIx64 "\n"
                                     "         r8 =0x%016" PRIx64 " r9 =0x%016" PRIx64 " r10=0x%016" PRIx64 " r11=0x%016" PRIx64 "\n"
                                     "         r12=0x%016" PRIx64 " r13=0x%016" PRIx64 " r14=0x%016" PRIx64 " r15=0x%016" PRIx64 "\n"
                                     "         rip=0x%016" PRIx64 " rflags=0x%" PRIx64 " cs=0x%x\n",
                                     rax, rbx, rcx, rdx, rsi, rdi, bp, sp, r8, r9, r10, r11, r12, r13, r14, r15, rip, rflags, cs);
        }
        else
        {
            const auto eax = cpu.reg<uint32_t>(x86_register::eax);
            const auto ebx = cpu.reg<uint32_t>(x86_register::ebx);
            const auto ecx = cpu.reg<uint32_t>(x86_register::ecx);
            const auto edx = cpu.reg<uint32_t>(x86_register::edx);
            const auto esi = cpu.reg<uint32_t>(x86_register::esi);
            const auto edi = cpu.reg<uint32_t>(x86_register::edi);
            bp = cpu.reg<uint32_t>(x86_register::ebp);
            sp = cpu.reg<uint32_t>(x86_register::esp);
            const auto eflags = cpu.reg<uint32_t>(x86_register::eflags);
            out += utils::string::va("  regs:  eax=0x%08" PRIx32 " ebx=0x%08" PRIx32 " ecx=0x%08" PRIx32 " edx=0x%08" PRIx32 "\n"
                                     "         esi=0x%08" PRIx32 " edi=0x%08" PRIx32 " ebp=0x%08" PRIx32 " esp=0x%08" PRIx32 "\n"
                                     "         eip=0x%08" PRIx32 " eflags=0x%08" PRIx32 " cs=0x%x\n",
                                     eax, ebx, ecx, edx, esi, edi, static_cast<uint32_t>(bp), static_cast<uint32_t>(sp),
                                     static_cast<uint32_t>(rip), eflags, cs);
        }

        const size_t ptr_size = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
        const char* sp_name = is64 ? "rsp" : "esp";
        const auto read_ptr = [&](const uint64_t addr, uint64_t& value) -> bool {
            if (is64)
            {
                return cpu.try_read_memory(addr, &value, sizeof(uint64_t));
            }
            uint32_t value32 = 0;
            if (!cpu.try_read_memory(addr, &value32, sizeof(uint32_t)))
            {
                return false;
            }
            value = value32;
            return true;
        };

        std::string stack_lines{};
        for (size_t i = 0; i < 12; ++i)
        {
            uint64_t word = 0;
            if (!read_ptr(sp + i * ptr_size, word))
            {
                break;
            }
            const auto loc = format_module_location(mods, word);
            if (i % 4 == 0)
            {
                stack_lines += i == 0 ? "  stack:" : "\n        ";
            }
            if (is64)
            {
                stack_lines += utils::string::va(" [%s+0x%02zx]=0x%" PRIx64, sp_name, i * ptr_size, word);
            }
            else
            {
                stack_lines += utils::string::va(" [%s+0x%02zx]=0x%08" PRIx32, sp_name, i * ptr_size, static_cast<uint32_t>(word));
            }
            if (!loc.empty())
            {
                stack_lines += " (" + loc + ")";
            }
        }
        if (!stack_lines.empty())
        {
            out += stack_lines + "\n";
        }

        std::string frame_chain{};
        uint64_t cur_bp = bp;
        for (size_t depth = 0; depth < 8 && cur_bp >= 0x10000 && (cur_bp % ptr_size) == 0; ++depth)
        {
            uint64_t next_bp = 0;
            uint64_t ret_addr = 0;
            if (!read_ptr(cur_bp, next_bp) || !read_ptr(cur_bp + ptr_size, ret_addr))
            {
                break;
            }
            const auto loc = format_module_location(mods, ret_addr);
            if (loc.empty() && ret_addr == 0)
            {
                break;
            }
            frame_chain += depth == 0 ? "  frames:" : " ->";
            frame_chain += utils::string::va(" 0x%" PRIx64, ret_addr);
            if (!loc.empty())
            {
                frame_chain += " (" + loc + ")";
            }
            if (next_bp <= cur_bp || next_bp - cur_bp > 0x100000)
            {
                break;
            }
            cur_bp = next_bp;
        }
        if (!frame_chain.empty())
        {
            out += frame_chain + "\n";
        }

        std::string callers{};
        size_t caller_count = 0;
        constexpr size_t scan_bytes = 0x400;
        for (size_t off = 0; off < scan_bytes && caller_count < 16; off += ptr_size)
        {
            uint64_t word = 0;
            if (!read_ptr(sp + off, word))
            {
                break;
            }
            const auto loc = format_module_location(mods, word);
            if (loc.empty())
            {
                continue;
            }
            if (caller_count == 0)
            {
                callers += "  callers (stack scan):\n";
            }
            callers += utils::string::va("         %s+0x%03zx: 0x%" PRIx64 " (%s)\n", sp_name, off, word, loc.c_str());
            ++caller_count;
        }
        out += callers;
        return out;
    }

    void emulator_executer::record_failure(const uint64_t rip, const uint32_t status, const std::string_view kind)
    {
        const auto* mod = this->emu_.mod_manager.find_by_address(rip);
        if (mod != nullptr)
        {
            const auto rva = rip - mod->image_base;
            this->failure_signature_ = hash_failure_identity(mod->name, rva, status, kind);
            this->failure_site_ = utils::string::va("%.*s:%s+0x%" PRIx64 " (status=0x%08" PRIx32 ")", static_cast<int>(kind.size()),
                                                    kind.data(), mod->name.c_str(), rva, status);
        }
        else
        {
            this->failure_signature_ = hash_failure_identity({}, rip, status, kind);
            this->failure_site_ =
                utils::string::va("%.*s:0x%" PRIx64 " (status=0x%08" PRIx32 ")", static_cast<int>(kind.size()), kind.data(), rip, status);
        }
    }

    fuzzer::execution_result emulator_executer::execute(const std::span<const uint8_t> data,
                                                        const std::function<fuzzer::coverage_functor>& coverage_handler)
    {
        return this->execute_internal(data, coverage_handler, {});
    }

    fuzzer::execution_result emulator_executer::execute_internal(const std::span<const uint8_t> data,
                                                                 const std::function<fuzzer::coverage_functor>& coverage_handler,
                                                                 const std::function<void()>& after_restore)
    {
        this->active_coverage_handler_ = &coverage_handler;
        this->visited_blocks_.clear();
        this->run_fired_blocks_.clear();
        this->failure_signature_ = 0;
        this->failure_site_.clear();
        this->failure_details_.clear();
        this->last_stop_rip_ = 0;
        this->last_stop_hook_hit_ = false;

        std::vector<emulator_hook*> dynamic_coverage_hooks{};
        std::unordered_set<uint64_t> dynamic_installed_bases{};
        std::optional<utils::callback_id_type> dynamic_module_callback_id{};
        const auto clear_state = utils::finally([&] {
            this->active_coverage_handler_ = nullptr;
            this->emu_.callbacks.on_exception = {};
            this->emu_.callbacks.on_first_chance_exception = {};
            this->emu_.callbacks.on_unhandled_exception = {};
            this->emu_.callbacks.on_hard_error = {};
            this->emu_.callbacks.on_fast_fail = {};
            this->emu_.callbacks.on_memory_violate = {};
            this->emu_.callbacks.on_idle = {};
            this->emu_.callbacks.on_syscall = {};
            if (dynamic_module_callback_id)
            {
                this->emu_.callbacks.on_module_load.remove(*dynamic_module_callback_id);
            }
            if (!dynamic_coverage_hooks.empty())
            {
                for (auto* hook : dynamic_coverage_hooks)
                {
                    this->emu_.emu().delete_hook(hook);
                }
                dynamic_coverage_hooks.clear();
                if (this->coverage_hooks_.empty())
                {
                    this->exit_free_coverage_ = false;
                }
            }
        });

        try
        {
            this->emu_.restore_snapshot();
            if (after_restore)
            {
                after_restore();
            }

            if (this->testcase_buffer_)
            {
                this->testcase_buffer_->bytes.resize(data.size());
                if (!data.empty())
                {
                    std::memcpy(this->testcase_buffer_->bytes.data(), data.data(), data.size());
                }
            }
        }
        catch (const std::bad_alloc&)
        {
            if (this->exit_free_coverage_ && !this->in_full_coverage_measurement_ && !this->run_fired_blocks_.empty())
            {
                this->emu_.emu().rearm_execution_coverage_blocks(this->run_fired_blocks_);
            }
            return fuzzer::execution_result::success;
        }

        if (!this->testcase_buffer_ && !this->config_.preserve_entry_arguments)
        {
            const auto alloc_size = static_cast<size_t>(page_align_up(std::max<size_t>(data.size(), 1)));
            const auto memory = this->emu_.memory.allocate_memory(alloc_size, memory_permission::read_write);
            if (memory == 0)
            {
                this->record_failure(this->emu_.x64_emu().read_instruction_pointer(), static_cast<uint32_t>(STATUS_NO_MEMORY), "alloc");
                return fuzzer::execution_result::error;
            }
            if (!data.empty())
            {
                this->emu_.x64_emu().write_memory(memory, data.data(), data.size());
            }
            this->emu_.x64_emu().reg(x86_register::rcx, memory);
            this->emu_.x64_emu().reg<uint64_t>(x86_register::rdx, data.size());
        }

        bool has_exception = false;
        uint64_t exception_rip = 0;
        uint32_t exception_status = 0;
        std::string failure_kind = "unhandled-exception";
        uint64_t last_fault_rip = 0;
        uint32_t last_fault_status = 0;
        std::optional<std::string> last_violation_line{};
        std::string last_fault_details{};

        if (this->capture_failure_details_)
        {
            this->emu_.callbacks.on_memory_violate = [&](const uint64_t address, const uint64_t length, const memory_operation operation,
                                                         const memory_violation_type type) {
                last_violation_line =
                    utils::string::va("%s at 0x%" PRIx64 " (size=%" PRIu64 ", type=%s)", format_memory_operation(operation), address,
                                      length, format_memory_violation_type(type));
            };
        }

        this->emu_.callbacks.on_first_chance_exception = [&](const NTSTATUS status, const uint64_t address) {
            const auto code = static_cast<uint32_t>(status);
            if (!is_fatal_first_chance_exception(code))
            {
                last_violation_line.reset();
                return;
            }
            last_fault_rip = address;
            last_fault_status = code;
            if (this->capture_failure_details_)
            {
                const auto fault_info = code == static_cast<uint32_t>(STATUS_ACCESS_VIOLATION) ? last_violation_line : std::nullopt;
                last_violation_line.reset();
                last_fault_details = this->format_crash_details(address, fault_info);
            }
            if (!this->config_.ignore_handled_exceptions && !has_exception)
            {
                has_exception = true;
                exception_rip = address;
                exception_status = code;
                failure_kind = "exception";
                if (this->capture_failure_details_)
                {
                    this->failure_details_ = last_fault_details;
                }
                this->emu_.stop();
            }
        };

        this->emu_.callbacks.on_unhandled_exception = [&](const NTSTATUS status, const uint64_t address) {
            has_exception = true;
            exception_rip = address != 0 ? address : last_fault_rip;
            exception_status = static_cast<uint32_t>(status);
            failure_kind = "unhandled-exception";
            if (this->capture_failure_details_ && this->failure_details_.empty())
            {
                this->failure_details_ =
                    !last_fault_details.empty() ? last_fault_details : this->format_crash_details(exception_rip, std::nullopt);
            }
            this->emu_.stop();
        };

        this->emu_.callbacks.on_fast_fail = [&](const uint32_t fail_code) {
            has_exception = true;
            exception_rip = this->emu_.active_cpu().read_instruction_pointer();
            exception_status = static_cast<uint32_t>(STATUS_FAIL_FAST_EXCEPTION);
            failure_kind = utils::string::va("fast-fail(0x%" PRIx32 ")", fail_code);
            if (this->capture_failure_details_ && this->failure_details_.empty())
            {
                this->failure_details_ = this->format_crash_details(exception_rip, std::nullopt);
            }
            this->emu_.stop();
        };

        this->emu_.callbacks.on_hard_error = [&](const NTSTATUS status) {
            if (!has_exception)
            {
                has_exception = true;
                exception_rip = last_fault_rip != 0 ? last_fault_rip : this->emu_.active_cpu().read_instruction_pointer();
                exception_status = static_cast<uint32_t>(status);
                failure_kind = "hard-error";
                if (this->capture_failure_details_ && this->failure_details_.empty())
                {
                    this->failure_details_ =
                        !last_fault_details.empty() ? last_fault_details : this->format_crash_details(exception_rip, std::nullopt);
                }
            }
            this->emu_.stop();
        };

        if (!this->awaiting_dynamic_coverage_modules_.empty())
        {
            dynamic_module_callback_id = this->emu_.callbacks.on_module_load.add([&](mapped_module& mod) {
                if (dynamic_installed_bases.contains(mod.image_base))
                {
                    return;
                }
                const bool wanted = std::ranges::any_of(this->awaiting_dynamic_coverage_modules_, [&](const std::string& target_name) {
                    return module_name_matches(mod.name, target_name);
                });
                if (wanted)
                {
                    dynamic_installed_bases.insert(mod.image_base);
                    this->install_coverage_hook_for_module(mod, dynamic_coverage_hooks);
                }
            });
        }

        const auto deadline = this->config_.timeout_ms != 0
                                  ? std::optional{std::chrono::steady_clock::now() + std::chrono::milliseconds(this->config_.timeout_ms)}
                                  : std::nullopt;

        bool stopped_on_idle = false;
        this->emu_.callbacks.on_idle = [&]() -> bool {
            bool waiting_for_ui_message = false;
            bool has_reachable_timer = false;
            const auto guest_now = this->emu_.clock().steady_now();
            const auto remaining = deadline
                                       ? std::max(std::chrono::steady_clock::duration::zero(), *deadline - std::chrono::steady_clock::now())
                                       : std::chrono::steady_clock::duration::zero();
            constexpr auto infinite = utils::clock::steady_time_point::min();

            for (const auto& [_, thread] : this->emu_.process.threads)
            {
                if (thread.is_terminated())
                {
                    continue;
                }
                if (thread.await_host_condition || thread.awaits_restored_host_condition)
                {
                    return false;
                }
                if (thread.await_msg.has_value() || thread.await_msg_mask.has_value())
                {
                    waiting_for_ui_message = true;
                }
                if (thread.await_time && *thread.await_time != infinite)
                {
                    if (!deadline || *thread.await_time <= guest_now + remaining)
                    {
                        has_reachable_timer = true;
                    }
                }
            }

            // Headless fuzzing never delivers interactive UI messages; stop immediately when
            // all threads are idle waiting on a message loop / modal dialog or beyond the timeout.
            if (waiting_for_ui_message || !has_reachable_timer)
            {
                stopped_on_idle = true;
                return true;
            }
            return false;
        };

        if (this->entry_sp_ != 0 && this->entry_stack_base_ > this->entry_sp_)
        {
            this->emu_.callbacks.on_syscall = [&](const uint32_t, const std::string_view syscall_name) -> instruction_hook_continuation {
                if (last_fault_rip != 0)
                {
                    return instruction_hook_continuation::run_instruction;
                }
                const auto& thread = this->emu_.current_thread();
                if (thread.id != this->entry_thread_id_)
                {
                    if (const auto* entry_thread = this->emu_.process.find_thread_by_id(this->entry_thread_id_);
                        entry_thread != nullptr && (entry_thread->await_msg.has_value() || entry_thread->await_msg_mask.has_value()))
                    {
                        stopped_on_idle = true;
                        this->emu_.stop();
                        return instruction_hook_continuation::skip_instruction;
                    }
                    return instruction_hook_continuation::run_instruction;
                }

                // On x64, RtlUnwindEx exits a function via NtContinue(ContextRecord, ...) with ContextRecord->Rsp
                // restored to the catching caller's frame (above entry_sp_). Catch that unwind immediately before
                // the caller's catch block can push deeper frames or open an error dialog.
                if (!this->entry_is_compat_ && (syscall_name == "NtContinue" || syscall_name == "NtContinueEx"))
                {
                    const auto context_ptr = this->emu_.x64_emu().reg<uint64_t>(x86_register::r10);
                    uint64_t target_sp = 0;
                    if (context_ptr != 0 &&
                        this->emu_.memory.try_read_memory(context_ptr + offsetof(CONTEXT64, Rsp), &target_sp, sizeof(target_sp)) &&
                        target_sp > this->entry_sp_ && target_sp <= this->entry_stack_base_)
                    {
                        this->last_stop_hook_hit_ = true;
                        this->emu_.stop();
                        return instruction_hook_continuation::skip_instruction;
                    }
                    return instruction_hook_continuation::run_instruction;
                }

                if (is_exception_or_exit_syscall(syscall_name))
                {
                    return instruction_hook_continuation::run_instruction;
                }

                uint64_t current_sp = 0;
                if (this->entry_is_compat_)
                {
                    if (thread.wow64_cpu_reserved)
                    {
                        current_sp =
                            thread.wow64_cpu_reserved->field<uint32_t>(offsetof(WOW64_CPURESERVED, Context) + offsetof(WOW64_CONTEXT, Esp))
                                .read();
                    }
                }
                else
                {
                    current_sp = this->emu_.x64_emu().reg<uint64_t>(x86_register::rsp);
                }

                // Non-local returns (longjmp, C++ exceptions, SEH RtlUnwind) unwind the stack past
                // the --snapshot-at frame without executing its return address; stop on the first syscall.
                if (current_sp > this->entry_sp_ && current_sp <= this->entry_stack_base_)
                {
                    this->last_stop_hook_hit_ = true;
                    this->emu_.stop();
                    return instruction_hook_continuation::skip_instruction;
                }
                return instruction_hook_continuation::run_instruction;
            };
        }

        const auto finalize_error = [&]() {
            if (this->exit_free_coverage_ && !this->in_full_coverage_measurement_ && !this->run_fired_blocks_.empty())
            {
                this->emu_.emu().rearm_execution_coverage_blocks(this->run_fired_blocks_);
            }
            return fuzzer::execution_result::error;
        };

        try
        {
            this->emu_.start(this->config_.max_instructions, deadline);
            this->last_stop_rip_ = this->emu_.active_cpu().read_instruction_pointer();
            const auto* mod = this->emu_.mod_manager.find_by_address(this->last_stop_rip_);
            const auto exit_code = this->emu_.process.exit_status.value_or(0);
            const auto has_exit = this->emu_.process.exit_status.has_value();
            const auto cs = this->emu_.x64_emu().reg<uint16_t>(x86_register::cs);
            this->last_stop_info_ = utils::string::va("%s+0x%" PRIx64 " cs=0x%x exit=%s(0x%x)", mod ? mod->name.c_str() : "?",
                                                      mod ? this->last_stop_rip_ - mod->image_base : this->last_stop_rip_, cs,
                                                      has_exit ? "yes" : "no", exit_code);
        }
        catch (const std::bad_alloc&)
        {
            if (this->exit_free_coverage_ && !this->in_full_coverage_measurement_ && !this->run_fired_blocks_.empty())
            {
                this->emu_.emu().rearm_execution_coverage_blocks(this->run_fired_blocks_);
            }
            return fuzzer::execution_result::success;
        }
        catch (const std::exception& e)
        {
            this->last_stop_rip_ = this->emu_.active_cpu().read_instruction_pointer();
            this->record_failure(this->last_stop_rip_, exception_status, e.what());
            return finalize_error();
        }
        catch (...)
        {
            this->last_stop_rip_ = this->emu_.active_cpu().read_instruction_pointer();
            this->record_failure(this->last_stop_rip_, exception_status, "unknown-emulator-exception");
            return finalize_error();
        }

        if (has_exception)
        {
            this->record_failure(exception_rip, exception_status, failure_kind);
            return finalize_error();
        }

        if (this->emu_.process.exit_status.has_value())
        {
            const auto exit_code = static_cast<uint32_t>(*this->emu_.process.exit_status);
            if (is_crash_ntstatus(exit_code))
            {
                const auto rip = last_fault_rip != 0 ? last_fault_rip : this->last_stop_rip_;
                if (this->capture_failure_details_ && this->failure_details_.empty())
                {
                    this->failure_details_ =
                        !last_fault_details.empty() ? last_fault_details : this->format_crash_details(rip, std::nullopt);
                }
                this->record_failure(rip, exit_code, "crash-exit");
                return finalize_error();
            }
            if (last_fault_rip != 0)
            {
                if (this->capture_failure_details_ && this->failure_details_.empty())
                {
                    this->failure_details_ =
                        !last_fault_details.empty() ? last_fault_details : this->format_crash_details(last_fault_rip, std::nullopt);
                }
                this->record_failure(last_fault_rip, last_fault_status, "crash-exit");
                return finalize_error();
            }
            if (this->stop_hook_ != nullptr && exit_code != 0)
            {
                if (this->capture_failure_details_ && this->failure_details_.empty())
                {
                    this->failure_details_ = this->format_crash_details(this->last_stop_rip_, std::nullopt);
                }
                this->record_failure(this->last_stop_rip_, exit_code, "unexpected-exit");
                return finalize_error();
            }
        }

        if (deadline && !this->last_stop_hook_hit_ && !stopped_on_idle && !this->emu_.process.exit_status.has_value() &&
            std::chrono::steady_clock::now() >= *deadline)
        {
            return fuzzer::execution_result::timeout;
        }

        return fuzzer::execution_result::success;
    }

    void emulator_executer::restore_snapshot()
    {
        try
        {
            this->emu_.restore_snapshot();
        }
        catch (const std::bad_alloc&)
        {
        }
    }

    fuzzer::execution_result emulator_executer::execute_full_coverage(const std::span<const uint8_t> data,
                                                                      const std::function<fuzzer::coverage_functor>& coverage_handler)
    {
        if (!this->exit_free_coverage_)
        {
            return this->execute(data, coverage_handler);
        }

        const auto previously_fired = this->emu_.emu().begin_full_execution_coverage();
        this->in_full_coverage_measurement_ = true;
        const auto restore_mode = utils::finally([&] {
            this->in_full_coverage_measurement_ = false;
            this->emu_.emu().end_full_execution_coverage(previously_fired);
        });

        const auto result = this->execute(data, coverage_handler);
        if (result == fuzzer::execution_result::error && !this->run_fired_blocks_.empty())
        {
            std::unordered_set<uint64_t> prev_set(previously_fired.begin(), previously_fired.end());
            std::vector<uint64_t> newly_fired{};
            newly_fired.reserve(this->run_fired_blocks_.size());
            for (const auto address : this->run_fired_blocks_)
            {
                if (!prev_set.contains(address))
                {
                    newly_fired.push_back(address);
                }
            }
            if (!newly_fired.empty())
            {
                this->emu_.emu().rearm_execution_coverage_blocks(newly_fired);
            }
        }

        return result;
    }

    std::vector<coverage_module_target> emulator_executer::probe_executed_app_local_modules(
        const std::span<const std::vector<uint8_t>> inputs)
    {
        std::vector<coverage_module_target> discovered{};
        const auto is_already_discovered = [&](const std::string_view name) {
            return std::ranges::any_of(discovered,
                                       [&](const coverage_module_target& entry) { return module_name_matches(entry.module_name, name); });
        };
        const auto resolve_mod_host_path = [&](const mapped_module& mod) -> std::optional<std::filesystem::path> {
            if (!mod.path.empty())
            {
                std::error_code ec{};
                if (const auto translated = this->emu_.file_sys.translate(mod.path);
                    translated && std::filesystem::is_regular_file(*translated, ec))
                {
                    return translated;
                }
            }
            return std::nullopt;
        };
        const auto record_discovered = [&](const std::string& name, std::optional<std::filesystem::path> host_path) {
            if (name.empty() || is_already_discovered(name))
            {
                return;
            }
            discovered.push_back(coverage_module_target{
                .module_name = name,
                .host_path = std::move(host_path),
            });
        };

        const auto probe_budget = std::chrono::milliseconds(15000);
        const auto probe_started = std::chrono::steady_clock::now();
        const std::function<fuzzer::coverage_functor> noop_coverage = [](uint64_t) {};

        if (this->emu_.emu().supports_exit_free_execution_coverage())
        {
            struct stripped_range
            {
                uint64_t start{};
                size_t size{};
                memory_permission original_permissions{};
            };

            struct candidate_module
            {
                uint64_t base{};
                uint64_t size{};
                std::string name{};
                std::optional<std::filesystem::path> host_path{};
                std::vector<stripped_range> ranges{};
                bool restored{false};
            };

            std::vector<candidate_module> candidates{};
            bool dep_temporarily_enabled = false;

            const auto strip_module = [&](const mapped_module& mod) {
                if (mod.size_of_image == 0 || !is_app_local_coverage_module(mod.path.string(), mod.name) || is_already_discovered(mod.name))
                {
                    return;
                }
                for (const auto& existing : candidates)
                {
                    if (existing.base == mod.image_base)
                    {
                        return;
                    }
                }

                candidate_module cand{
                    .base = mod.image_base,
                    .size = mod.size_of_image,
                    .name = mod.name,
                    .host_path = resolve_mod_host_path(mod),
                };

                const auto committed = this->emu_.memory.get_committed_regions(mod.image_base);
                if (!committed.empty())
                {
                    for (const auto& region : committed)
                    {
                        if (region.length == 0 || region.permissions.extended == memory_permission_ext::guard ||
                            (region.permissions.common & memory_permission::exec) == memory_permission::none)
                        {
                            continue;
                        }
                        const auto start = page_align_down(region.start);
                        const auto end = page_align_up(region.start + region.length);
                        if (end <= start)
                        {
                            continue;
                        }
                        const auto stripped = (region.permissions.common & ~memory_permission::exec) | memory_permission::read;
                        if (this->emu_.memory.protect_memory(start, static_cast<size_t>(end - start), nt_memory_permission{stripped}))
                        {
                            cand.ranges.push_back(stripped_range{
                                .start = start,
                                .size = static_cast<size_t>(end - start),
                                .original_permissions = region.permissions.common,
                            });
                        }
                    }
                }
                else
                {
                    for (const auto& section : mod.sections)
                    {
                        if (section.region.length == 0 || (section.region.permissions & memory_permission::exec) == memory_permission::none)
                        {
                            continue;
                        }
                        const auto start = page_align_down(section.region.start);
                        const auto end = page_align_up(section.region.start + section.region.length);
                        if (end <= start)
                        {
                            continue;
                        }
                        const auto stripped = (section.region.permissions & ~memory_permission::exec) | memory_permission::read;
                        if (this->emu_.memory.protect_memory(start, static_cast<size_t>(end - start), nt_memory_permission{stripped}))
                        {
                            cand.ranges.push_back(stripped_range{
                                .start = start,
                                .size = static_cast<size_t>(end - start),
                                .original_permissions = section.region.permissions,
                            });
                        }
                    }
                }

                if (!cand.ranges.empty())
                {
                    candidates.push_back(std::move(cand));
                }
            };

            const auto restore_candidate = [&](candidate_module& cand) {
                if (cand.restored)
                {
                    return;
                }
                for (const auto& range : cand.ranges)
                {
                    (void)this->emu_.memory.protect_memory(range.start, range.size, nt_memory_permission{range.original_permissions});
                }
                cand.restored = true;
            };

            const auto restore_all_candidates = [&]() {
                for (auto& cand : candidates)
                {
                    restore_candidate(cand);
                }
                candidates.clear();
            };

            auto* const violation_hook = this->emu_.emu().hook_memory_violation(
                [&](cpu_interface&, const uint64_t address, const size_t, const memory_operation operation,
                    const memory_violation_type type) -> memory_violation_continuation {
                    if (operation != memory_operation::exec || type != memory_violation_type::protection)
                    {
                        return memory_violation_continuation::stop;
                    }
                    for (auto& cand : candidates)
                    {
                        if (!cand.restored && address >= cand.base && address - cand.base < cand.size)
                        {
                            restore_candidate(cand);
                            record_discovered(cand.name, cand.host_path);
                            return memory_violation_continuation::restart;
                        }
                    }
                    if (dep_temporarily_enabled)
                    {
                        const auto page = page_align_down(address);
                        const auto info = this->emu_.memory.get_region_info(page);
                        if (info.is_committed && info.permissions.common != memory_permission::none && !info.permissions.is_guarded() &&
                            (info.permissions.common & memory_permission::exec) == memory_permission::none)
                        {
                            if (this->emu_.memory.protect_memory(page, static_cast<size_t>(page_align_up(1)),
                                                                 nt_memory_permission{info.permissions.common | memory_permission::exec}))
                            {
                                return memory_violation_continuation::restart;
                            }
                        }
                    }
                    return memory_violation_continuation::stop;
                });

            const auto cleanup_violation_hook = utils::finally([&] {
                restore_all_candidates();
                this->emu_.emu().delete_hook(violation_hook);
            });

            for (size_t i = 0; i < inputs.size(); ++i)
            {
                if (i > 0 && (std::chrono::steady_clock::now() - probe_started) >= probe_budget)
                {
                    break;
                }

                std::optional<utils::callback_id_type> load_cb_id{};
                const auto cleanup_load_cb = utils::finally([&] {
                    if (load_cb_id)
                    {
                        this->emu_.callbacks.on_module_load.remove(*load_cb_id);
                    }
                    restore_all_candidates();
                });

                (void)this->execute_internal(inputs[i], noop_coverage, [&] {
                    candidates.clear();
                    dep_temporarily_enabled = false;
                    if (!this->emu_.memory.is_dep_enabled())
                    {
                        this->emu_.memory.set_dep_enabled(true);
                        dep_temporarily_enabled = true;
                    }
                    for (const auto& [_, mod] : this->emu_.mod_manager.modules())
                    {
                        strip_module(mod);
                    }
                    load_cb_id = this->emu_.callbacks.on_module_load.add([&](mapped_module& mod) { strip_module(mod); });
                });
            }

            return discovered;
        }

        uint64_t cached_base = 0;
        uint64_t cached_size = 0;
        auto* const bb_hook = this->emu_.emu().hook_basic_block([&](cpu_interface&, const basic_block& block) {
            if (cached_size != 0 && block.address >= cached_base && block.address - cached_base < cached_size)
            {
                return;
            }
            if (const auto* mod = this->emu_.mod_manager.find_by_address(block.address); mod != nullptr)
            {
                cached_base = mod->image_base;
                cached_size = mod->size_of_image;
                if (is_app_local_coverage_module(mod->path.string(), mod->name))
                {
                    record_discovered(mod->name, resolve_mod_host_path(*mod));
                }
            }
        });
        const auto cleanup_bb_hook = utils::finally([&] { this->emu_.emu().delete_hook(bb_hook); });

        for (size_t i = 0; i < inputs.size(); ++i)
        {
            if (i > 0 && (std::chrono::steady_clock::now() - probe_started) >= probe_budget)
            {
                break;
            }
            cached_base = 0;
            cached_size = 0;
            (void)this->execute_internal(inputs[i], noop_coverage, {});
        }

        return discovered;
    }

    std::vector<coverage_module_target> probe_executed_app_local_modules(const fuzzer_config& config, const cached_snapshot& snapshot,
                                                                         const std::span<const std::vector<uint8_t>> inputs)
    {
        emulator_executer probe{config, snapshot, false, false};
        return probe.probe_executed_app_local_modules(inputs);
    }

    campaign_handler::campaign_handler(const fuzzer_config& config, cached_snapshot snapshot, const std::atomic_bool& stop_flag,
                                       upfront_coverage_plan coverage_plan)
        : config_(config),
          snapshot_(std::move(snapshot)),
          coverage_plan_(std::move(coverage_plan)),
          stop_flag_(stop_flag),
          coverage_worker_limit_(effective_coverage_worker_count(config, effective_worker_count(config)))
    {
    }

    std::unique_ptr<fuzzer::executer> campaign_handler::make_executer()
    {
        return this->make_executer(this->next_worker_.fetch_add(1, std::memory_order_relaxed));
    }

    std::unique_ptr<fuzzer::executer> campaign_handler::make_executer(const size_t worker_index)
    {
        const bool collect_coverage = worker_index < this->coverage_worker_limit_;
        return std::make_unique<emulator_executer>(this->config_, this->snapshot_, collect_coverage, worker_index == 0,
                                                   &this->coverage_plan_);
    }

    void campaign_handler::release_worker_init_state()
    {
        this->snapshot_ = {};
        std::vector<std::byte>{}.swap(this->snapshot_.state);
        this->coverage_plan_ = {};
    }

    bool campaign_handler::stop()
    {
        return this->stop_flag_.load(std::memory_order_acquire);
    }

    int replay_input_file(const fuzzer_config& config, cached_snapshot snapshot, upfront_coverage_plan coverage_plan)
    {
        std::ifstream stream(config.replay_input, std::ios::binary);
        if (!stream)
        {
            std::fprintf(stderr, "Failed to open replay input: %s\n", config.replay_input.string().c_str());
            return 1;
        }

        const std::vector<uint8_t> data((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        const bool collect_coverage = !config.coverage_workers.has_value() || *config.coverage_workers > 0;
        emulator_executer executer{config, snapshot, collect_coverage, collect_coverage, &coverage_plan};
        executer.set_capture_failure_details(config.verbose);
        std::vector<std::byte>{}.swap(snapshot.state);
        coverage_plan = {};

        const auto count = std::max<size_t>(config.replay_count, 1);
        const auto started = std::chrono::steady_clock::now();
        size_t crashes = 0;
        std::unordered_set<uint64_t> unique_coverage{};
        std::unordered_set<uint64_t> printed_crash_sigs{};

        for (size_t i = 0; i < count; ++i)
        {
            const auto iter_start = std::chrono::steady_clock::now();
            const auto before_cov = unique_coverage.size();
            const auto result = executer.execute(data, [&](const uint64_t address) { unique_coverage.insert(address); });
            const auto iter_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - iter_start).count();
            if (config.verbose)
            {
                std::printf("Replay %zu/%zu: %" PRId64 " ms%s, stop_hook=%s, rip=0x%" PRIx64 " (%s), cov=%zu (+%zu)\n", i + 1, count,
                            static_cast<int64_t>(iter_ms), result == fuzzer::execution_result::timeout ? " (timeout)" : "",
                            executer.last_stop_hook_hit() ? "hit" : "miss", executer.last_stop_rip(), executer.last_stop_info().c_str(),
                            unique_coverage.size(), unique_coverage.size() - before_cov);
            }
            if (result == fuzzer::execution_result::error)
            {
                ++crashes;
                const auto sig = executer.failure_signature();
                std::printf("Replay %zu/%zu: CRASH sig=0x%016" PRIx64 " site=%s\n", i + 1, count, sig, executer.failure_site().c_str());
                if (config.verbose && !executer.failure_details().empty() && printed_crash_sigs.insert(sig).second)
                {
                    std::printf("%s", executer.failure_details().c_str());
                }
            }
        }

        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
        std::printf("Replayed %zu iteration(s) in %" PRId64 " ms - Coverage: %zu - Crashes: %zu\n", count, static_cast<int64_t>(elapsed_ms),
                    unique_coverage.size(), crashes);
        return crashes == 0 ? 0 : 2;
    }
} // namespace sogen::fuzzer_app
