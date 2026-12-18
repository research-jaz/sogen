#include "std_include.hpp"
#include "snapshot_derivation.hpp"

#include <registry/registry_file.hpp>
#include <utils/finally.hpp>

#include <algorithm>
#include <chrono>
#include <fstream>
#include <stdexcept>
#include <unordered_set>

namespace sogen::fuzzer_app
{
    namespace
    {
        std::vector<uint8_t> load_initial_seed_bytes(const fuzzer_config& config)
        {
            const auto try_read = [](const std::filesystem::path& file_path) -> std::optional<std::vector<uint8_t>> {
                std::ifstream stream(file_path, std::ios::binary);
                if (!stream)
                {
                    return std::nullopt;
                }
                std::vector<uint8_t> data((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
                return data;
            };

            if (!config.replay_input.empty())
            {
                if (auto data = try_read(config.replay_input))
                {
                    return *data;
                }
            }

            if (!config.seed_directory.empty())
            {
                std::error_code error{};
                std::vector<std::filesystem::path> files{};
                for (const auto& entry : std::filesystem::directory_iterator(config.seed_directory, error))
                {
                    if (entry.is_regular_file(error))
                    {
                        files.push_back(entry.path());
                    }
                }
                std::ranges::sort(files);
                for (const auto& file : files)
                {
                    if (auto data = try_read(file); data && !data->empty())
                    {
                        return *data;
                    }
                }
            }

            return {0x00};
        }

        bool guest_path_matches(const std::u16string_view candidate, const windows_path& target)
        {
            return windows_path(candidate) == target;
        }

        uint64_t try_read_return_address(x86_64_emulator& emu)
        {
            const auto cs = emu.reg<uint16_t>(x86_register::cs);
            uint64_t candidate = 0;
            if ((cs | 3u) != 0x33)
            {
                const auto esp = emu.reg<uint32_t>(x86_register::esp);
                uint32_t ret32 = 0;
                if (!emu.try_read_memory(esp, &ret32, sizeof(ret32)))
                {
                    return 0;
                }
                candidate = ret32;
            }
            else
            {
                const auto rsp = emu.reg<uint64_t>(x86_register::rsp);
                if (!emu.try_read_memory(rsp, &candidate, sizeof(candidate)))
                {
                    return 0;
                }
            }

            std::byte probe{};
            if (candidate == 0 || !emu.try_read_memory(candidate, &probe, sizeof(probe)))
            {
                return 0;
            }
            return candidate;
        }

        std::string extract_lower_filename_leaf(const std::string_view path)
        {
            const auto pos = path.find_last_of("\\/");
            const auto leaf = pos == std::string_view::npos ? path : path.substr(pos + 1);
            std::string out(leaf);
            for (auto& ch : out)
            {
                if (ch >= 'A' && ch <= 'Z')
                {
                    ch = static_cast<char>(ch - 'A' + 'a');
                }
            }
            return out;
        }

        bool path_string_matches_leaf(const std::string_view candidate, const std::string_view lower_leaf)
        {
            if (lower_leaf.empty() || candidate.size() < lower_leaf.size())
            {
                return false;
            }
            const auto tail = candidate.substr(candidate.size() - lower_leaf.size());
            if (tail != lower_leaf)
            {
                return false;
            }
            if (candidate.size() == lower_leaf.size())
            {
                return true;
            }
            const char prev = candidate[candidate.size() - lower_leaf.size() - 1];
            return prev == '\\' || prev == '/';
        }

        bool pointer_matches_input_leaf(x86_64_emulator& emu, const uint64_t ptr, const std::string_view lower_leaf)
        {
            if (ptr < 0x10000)
            {
                return false;
            }

            std::array<char, 260> ascii{};
            size_t ascii_len = 0;
            if (emu.try_read_memory(ptr, ascii.data(), 1))
            {
                for (; ascii_len < ascii.size(); ++ascii_len)
                {
                    char ch = 0;
                    if (!emu.try_read_memory(ptr + ascii_len, &ch, 1) || ch == '\0')
                    {
                        break;
                    }
                    if (static_cast<unsigned char>(ch) < 0x20 || static_cast<unsigned char>(ch) >= 0x7F)
                    {
                        ascii_len = 0;
                        break;
                    }
                    ascii[ascii_len] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
                }
                if (ascii_len > 0 && path_string_matches_leaf({ascii.data(), ascii_len}, lower_leaf))
                {
                    return true;
                }
            }

            std::string utf16_ascii{};
            utf16_ascii.reserve(260);
            for (size_t i = 0; i < 260; ++i)
            {
                uint16_t ch = 0;
                if (!emu.try_read_memory(ptr + i * sizeof(uint16_t), &ch, sizeof(ch)) || ch == 0)
                {
                    break;
                }
                if (ch < 0x20 || ch >= 0x7F)
                {
                    utf16_ascii.clear();
                    break;
                }
                utf16_ascii.push_back((ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : static_cast<char>(ch));
            }
            return !utf16_ascii.empty() && path_string_matches_leaf(utf16_ascii, lower_leaf);
        }

        bool argument_matches_input_leaf(x86_64_emulator& emu, const uint64_t ptr, const bool is64, const std::string_view lower_leaf)
        {
            if (pointer_matches_input_leaf(emu, ptr, lower_leaf))
            {
                return true;
            }
            if (ptr < 0x10000)
            {
                return false;
            }

            // Also inspect common path-object layouts (std::string/std::wstring/std::filesystem::path,
            // UNICODE_STRING, and C++ path wrapper structs with vtables) one indirection deep.
            const size_t step = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
            for (size_t offset = 0; offset <= 48; offset += step)
            {
                if (offset > 0 && pointer_matches_input_leaf(emu, ptr + offset, lower_leaf))
                {
                    return true;
                }
                uint64_t nested = 0;
                if (is64)
                {
                    if (!emu.try_read_memory(ptr + offset, &nested, sizeof(uint64_t)))
                    {
                        break;
                    }
                }
                else
                {
                    uint32_t nested32 = 0;
                    if (!emu.try_read_memory(ptr + offset, &nested32, sizeof(uint32_t)))
                    {
                        break;
                    }
                    nested = nested32;
                }
                if (pointer_matches_input_leaf(emu, nested, lower_leaf))
                {
                    return true;
                }
            }

            return false;
        }

        bool entry_arguments_match_input(x86_64_emulator& emu, const std::string_view lower_leaf)
        {
            if (lower_leaf.empty())
            {
                return true;
            }

            std::vector<uint64_t> candidates{};
            const auto cs = emu.reg<uint16_t>(x86_register::cs);
            const bool is64 = (cs | 3u) == 0x33;
            if (is64)
            {
                candidates.push_back(emu.reg<uint64_t>(x86_register::rcx));
                candidates.push_back(emu.reg<uint64_t>(x86_register::rdx));
                candidates.push_back(emu.reg<uint64_t>(x86_register::r8));
                candidates.push_back(emu.reg<uint64_t>(x86_register::r9));
                const auto rsp = emu.reg<uint64_t>(x86_register::rsp);
                for (size_t i = 0; i < 4; ++i)
                {
                    uint64_t slot = 0;
                    if (emu.try_read_memory(rsp + 0x28 + i * sizeof(uint64_t), &slot, sizeof(slot)))
                    {
                        candidates.push_back(slot);
                    }
                }
            }
            else
            {
                candidates.push_back(emu.reg<uint32_t>(x86_register::ecx));
                candidates.push_back(emu.reg<uint32_t>(x86_register::edx));
                candidates.push_back(emu.reg<uint32_t>(x86_register::eax));
                const auto esp = emu.reg<uint32_t>(x86_register::esp);
                for (size_t i = 0; i < 6; ++i)
                {
                    uint32_t slot = 0;
                    if (emu.try_read_memory(esp + 4 + i * sizeof(uint32_t), &slot, sizeof(slot)))
                    {
                        candidates.push_back(slot);
                    }
                }
            }

            return std::ranges::any_of(candidates,
                                       [&](const uint64_t ptr) { return argument_matches_input_leaf(emu, ptr, is64, lower_leaf); });
        }
    } // namespace

    cached_snapshot derive_snapshot(const fuzzer_config& config)
    {
        scoped_temp_directory temp_dir{"sogen-fuzzer-derive"};
        const auto cow_layer = temp_dir.path / "cow";
        std::filesystem::create_directories(cow_layer);

        std::filesystem::path testcase_host_path{};
        if (!config.input_file.empty())
        {
            testcase_host_path = temp_dir.path / "input.bin";
            const auto seed_bytes = load_initial_seed_bytes(config);
            std::ofstream stream(testcase_host_path, std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(seed_bytes.data()), static_cast<std::streamsize>(seed_bytes.size()));
        }

        auto emu_settings = build_emulator_settings(config, cow_layer, testcase_host_path);
        auto app_settings = build_application_settings(config);

        windows_emulator win_emu{create_emulator_backend(config), std::move(app_settings), emu_settings};
        for (const auto& reg_file : config.registry_files)
        {
            import_registry_file(win_emu.registry, reg_file);
        }

        win_emu.setup_process_if_necessary();

        bool target_reached = false;
        bool has_exception = false;
        bool used_entry_hook = false;
        std::string derivation_error{};
        emulator_hook* entry_hook = nullptr;
        std::optional<utils::callback_id_type> verbose_module_cb_id{};

        const auto cleanup_hooks = utils::finally([&] {
            if (entry_hook != nullptr)
            {
                win_emu.emu().delete_hook(entry_hook);
                entry_hook = nullptr;
            }
            if (verbose_module_cb_id)
            {
                win_emu.callbacks.on_module_load.remove(*verbose_module_cb_id);
            }
            win_emu.callbacks.on_exception = {};
            win_emu.callbacks.on_first_chance_exception = {};
            win_emu.callbacks.on_unhandled_exception = {};
            win_emu.callbacks.on_hard_error = {};
            win_emu.callbacks.on_file_opened = {};
            win_emu.callbacks.on_before_file_read = {};
            win_emu.callbacks.on_idle = {};
        });

        if (config.verbose)
        {
            win_emu.callbacks.on_first_chance_exception = [&](const uint32_t code, const uint64_t address) {
                const auto* mod = win_emu.mod_manager.find_by_address(address);
                if (mod != nullptr)
                {
                    std::fprintf(stderr, "[derive] First-chance exception 0x%08X at 0x%" PRIx64 " (%s+0x%" PRIx64 ")\n", code, address,
                                 mod->name.c_str(), address - mod->image_base);
                }
                else
                {
                    std::fprintf(stderr, "[derive] First-chance exception 0x%08X at 0x%" PRIx64 "\n", code, address);
                }
                auto& emu = win_emu.x64_emu();
                const auto cs = emu.reg<uint16_t>(x86_register::cs);
                const bool is64 = (cs | 3u) == 0x33;
                const uint64_t sp = is64 ? emu.reg<uint64_t>(x86_register::rsp) : emu.reg<uint32_t>(x86_register::esp);
                const uint64_t bp = is64 ? emu.reg<uint64_t>(x86_register::rbp) : emu.reg<uint32_t>(x86_register::ebp);
                const uint64_t scan_base = (code == 0xC00000FDu && is64) ? (sp + 0x130) : sp;
                std::fprintf(stderr, "[derive]   cs=0x%x sp=0x%" PRIx64 " bp=0x%" PRIx64 " stack:", cs, sp, bp);
                const size_t step = is64 ? 8 : 4;
                size_t printed = 0;
                for (size_t i = 0; i < 128 && printed < 20; ++i)
                {
                    uint64_t val = 0;
                    if (is64)
                    {
                        emu.try_read_memory(scan_base + i * step, &val, 8);
                    }
                    else
                    {
                        uint32_t v32 = 0;
                        emu.try_read_memory(scan_base + i * step, &v32, 4);
                        val = v32;
                    }
                    if (const auto* smod = win_emu.mod_manager.find_by_address(val))
                    {
                        std::fprintf(stderr, " [%zu]%s+0x%" PRIx64, i, smod->name.c_str(), val - smod->image_base);
                        ++printed;
                    }
                }
                std::fprintf(stderr, "\n");
            };

            verbose_module_cb_id = win_emu.callbacks.on_module_load.add([&](mapped_module& mod) {
                std::fprintf(stderr, "[derive] Loaded module %s at 0x%" PRIx64 " (%s)\n", mod.name.c_str(), mod.image_base,
                             mod.path.string().c_str());
            });
            win_emu.callbacks.on_hard_error = [&](const NTSTATUS status) {
                std::fprintf(stderr, "[derive] Hard error 0x%08X (loaded %zu modules)\n", static_cast<uint32_t>(status),
                             win_emu.mod_manager.modules().size());
            };
        }

        win_emu.callbacks.on_unhandled_exception = [&](const uint32_t code, const uint64_t address) {
            has_exception = true;
            if (config.verbose)
            {
                const auto* mod = win_emu.mod_manager.find_by_address(address);
                if (mod != nullptr)
                {
                    std::fprintf(stderr, "[derive] Unhandled exception 0x%08X at 0x%" PRIx64 " (%s+0x%" PRIx64 ")\n", code, address,
                                 mod->name.c_str(), address - mod->image_base);
                }
                else
                {
                    std::fprintf(stderr, "[derive] Unhandled exception 0x%08X at 0x%" PRIx64 "\n", code, address);
                }
            }
            win_emu.stop();
        };

        const auto input_leaf = extract_lower_filename_leaf(config.input_file);
        const auto arm_entry_hook = [&](const uint64_t address) {
            if (entry_hook != nullptr || address == 0)
            {
                return;
            }
            used_entry_hook = true;
            entry_hook = win_emu.x64_emu().hook_memory_execution(address, [&](cpu_interface&, uint64_t) {
                if (config.snapshot_match_input && !entry_arguments_match_input(win_emu.x64_emu(), input_leaf))
                {
                    return;
                }
                target_reached = true;
                win_emu.stop();
            });
        };

        const auto log_trigger_stack = [&](const char* label) {
            if (!config.verbose)
            {
                return;
            }
            auto& emu = win_emu.x64_emu();
            const auto& thread = win_emu.current_thread();
            uint64_t sp = 0;
            bool is32 = false;
            if (thread.wow64_cpu_reserved)
            {
                const auto wow_esp =
                    thread.wow64_cpu_reserved->field<uint32_t>(offsetof(WOW64_CPURESERVED, Context) + offsetof(WOW64_CONTEXT, Esp)).read();
                const auto wow_eip =
                    thread.wow64_cpu_reserved->field<uint32_t>(offsetof(WOW64_CPURESERVED, Context) + offsetof(WOW64_CONTEXT, Eip)).read();
                if (wow_esp != 0)
                {
                    sp = wow_esp;
                    is32 = true;
                    const auto* eip_mod = win_emu.mod_manager.find_by_address(wow_eip);
                    std::fprintf(stderr, "[derive] %s (wow64) eip=0x%x (%s+0x%" PRIx64 ") esp=0x%x stack:", label, wow_eip,
                                 eip_mod ? eip_mod->name.c_str() : "?", eip_mod ? wow_eip - eip_mod->image_base : wow_eip, wow_esp);
                }
            }
            if (!is32)
            {
                sp = emu.reg<uint64_t>(x86_register::rsp);
                const auto rip = emu.read_instruction_pointer();
                const auto* rip_mod = win_emu.mod_manager.find_by_address(rip);
                std::fprintf(stderr, "[derive] %s rip=0x%" PRIx64 " (%s+0x%" PRIx64 ") rsp=0x%" PRIx64 " stack:", label, rip,
                             rip_mod ? rip_mod->name.c_str() : "?", rip_mod ? rip - rip_mod->image_base : rip, sp);
            }
            const size_t step = is32 ? 4 : 8;
            size_t printed = 0;
            for (size_t i = 0; i < 256 && printed < 24; ++i)
            {
                uint64_t val = 0;
                if (is32)
                {
                    uint32_t v32 = 0;
                    if (!emu.try_read_memory(sp + i * step, &v32, 4))
                    {
                        break;
                    }
                    val = v32;
                }
                else if (!emu.try_read_memory(sp + i * step, &val, 8))
                {
                    break;
                }
                if (const auto* smod = win_emu.mod_manager.find_by_address(val))
                {
                    std::fprintf(stderr, " [%zu]%s+0x%" PRIx64, i, smod->name.c_str(), val - smod->image_base);
                    ++printed;
                }
            }
            std::fprintf(stderr, "\n");
        };

        const bool defer_snapshot_at_until_open = !config.snapshot_at.empty() && config.derive_after_open && !config.input_file.empty();
        const bool use_file_trigger = !config.input_file.empty() && config.snapshot_at.empty() &&
                                      (config.derive_after_open || config.derive_after_read || !win_emu.mod_manager.executable);

        const auto arm_snapshot_at_target = [&]() {
            if (const auto address = parse_hex_address(config.snapshot_at))
            {
                arm_entry_hook(*address);
            }
            else if (const auto spec = parse_module_rva(config.snapshot_at))
            {
                for (const auto& [base, mod] : win_emu.mod_manager.modules())
                {
                    if (module_name_matches(mod.name, spec->module_name))
                    {
                        arm_entry_hook(base + spec->rva);
                        break;
                    }
                }
                if (entry_hook == nullptr)
                {
                    win_emu.callbacks.on_module_load.add([&, spec = *spec](mapped_module& mod) {
                        if (module_name_matches(mod.name, spec.module_name))
                        {
                            arm_entry_hook(mod.image_base + spec.rva);
                        }
                    });
                }
            }
            else if (const auto export_spec = parse_module_export(config.snapshot_at))
            {
                const auto resolve_and_arm = [&](const mapped_module& mod) {
                    const auto exported = mod.find_export(export_spec->export_name);
                    if (exported == 0)
                    {
                        derivation_error = "Snapshot target export not found: " + config.snapshot_at;
                        win_emu.stop();
                        return;
                    }
                    arm_entry_hook(exported);
                };

                bool found_module = false;
                for (const auto& [_, mod] : win_emu.mod_manager.modules())
                {
                    if (module_name_matches(mod.name, export_spec->module_name))
                    {
                        found_module = true;
                        resolve_and_arm(mod);
                        break;
                    }
                }
                if (!found_module)
                {
                    win_emu.callbacks.on_module_load.add([&, export_spec = *export_spec](mapped_module& mod) {
                        if (module_name_matches(mod.name, export_spec.module_name))
                        {
                            const auto exported = mod.find_export(export_spec.export_name);
                            if (exported == 0)
                            {
                                derivation_error = "Snapshot target export not found: " + config.snapshot_at;
                                win_emu.stop();
                                return;
                            }
                            arm_entry_hook(exported);
                        }
                    });
                }
            }
            else if (win_emu.mod_manager.executable)
            {
                const auto exported = win_emu.mod_manager.executable->find_export(config.snapshot_at);
                if (exported == 0)
                {
                    throw std::runtime_error("Snapshot target export not found: " + config.snapshot_at);
                }
                arm_entry_hook(exported);
            }
        };

        if (defer_snapshot_at_until_open)
        {
            const windows_path target_path(config.input_file);
            bool armed = false;
            win_emu.callbacks.on_file_opened = [&, target_path, armed](guest_cpu&, const std::u16string_view opened) mutable {
                if (!armed && guest_path_matches(opened, target_path))
                {
                    armed = true;
                    arm_snapshot_at_target();
                }
            };
        }
        else if (!config.snapshot_at.empty())
        {
            arm_snapshot_at_target();
        }
        else if (use_file_trigger)
        {
            const windows_path target_path(config.input_file);
            if (config.derive_after_open && !config.derive_after_read)
            {
                win_emu.callbacks.on_file_opened = [&, target_path](guest_cpu&, const std::u16string_view opened) {
                    if (guest_path_matches(opened, target_path))
                    {
                        log_trigger_stack("on_file_opened");
                        target_reached = true;
                        win_emu.stop();
                    }
                };
            }
            else
            {
                win_emu.callbacks.on_before_file_read = [&, target_path](guest_cpu&, const std::u16string_view read_path) {
                    if (guest_path_matches(read_path, target_path))
                    {
                        log_trigger_stack("on_before_file_read");
                        target_reached = true;
                        win_emu.stop();
                        return true;
                    }
                    return false;
                };
            }
        }
        else if (win_emu.mod_manager.executable)
        {
            const auto exported = win_emu.mod_manager.executable->find_export("vulnerable");
            if (exported != 0)
            {
                arm_entry_hook(exported);
            }
            else if (!config.input_file.empty())
            {
                const windows_path target_path(config.input_file);
                win_emu.callbacks.on_before_file_read = [&, target_path](guest_cpu&, const std::u16string_view read_path) {
                    if (guest_path_matches(read_path, target_path))
                    {
                        target_reached = true;
                        win_emu.stop();
                        return true;
                    }
                    return false;
                };
            }
            else
            {
                throw std::runtime_error(
                    "No snapshot target specified; provide --snapshot-at, --input-file, or export a 'vulnerable' symbol");
            }
        }

        if (!derivation_error.empty())
        {
            throw std::runtime_error(derivation_error);
        }

        std::unordered_set<hwnd> dismissed_dialogs{};
        win_emu.callbacks.on_idle = [&]() -> bool {
            bool waiting_for_ui_message = false;
            for (const auto& [_, thread] : win_emu.process.threads)
            {
                if (thread.is_terminated())
                {
                    continue;
                }
                if (thread.await_msg.has_value() || thread.await_msg_mask.has_value())
                {
                    waiting_for_ui_message = true;
                }
            }

            if (!waiting_for_ui_message)
            {
                return false;
            }

            constexpr uint32_t ws_popup = 0x80000000u;
            constexpr uint32_t ws_child = 0x40000000u;
            constexpr uint32_t ws_disabled = 0x08000000u;
            constexpr uint32_t ws_caption = 0x00C00000u;
            constexpr uint32_t bs_defpushbutton = 0x00000001u;
            constexpr uint32_t bs_typemask = 0x0000000Fu;
            constexpr uint32_t wm_close = 0x0010u;
            constexpr uint32_t wm_lbuttondown = 0x0201u;
            constexpr uint32_t wm_lbuttonup = 0x0202u;
            constexpr uint32_t mk_lbutton = 0x0001u;

            const auto lower_ascii = [](const std::u16string_view text) {
                std::string out{};
                out.reserve(text.size());
                for (const auto ch : text)
                {
                    if (ch == u'&')
                    {
                        continue;
                    }
                    if (ch >= u'A' && ch <= u'Z')
                    {
                        out.push_back(static_cast<char>(ch - u'A' + u'a'));
                    }
                    else if (ch < 0x80)
                    {
                        out.push_back(static_cast<char>(ch));
                    }
                }
                return out;
            };

            const auto button_priority = [&](const std::string& label, const uint32_t style) -> int {
                if (label.find("quit") != std::string::npos || label.find("exit") != std::string::npos ||
                    label.find("order") != std::string::npos || label.find("buy") != std::string::npos ||
                    label.find("register") != std::string::npos || label.find("registration") != std::string::npos)
                {
                    return -1;
                }
                if (label == "ok" || label.find("continue") != std::string::npos || label.find("try") != std::string::npos ||
                    label.find("trial") != std::string::npos || label.find("accept") != std::string::npos ||
                    label.find("agree") != std::string::npos || label == "yes" || label.find("skip") != std::string::npos ||
                    label.find("later") != std::string::npos)
                {
                    return 3;
                }
                if ((style & bs_typemask) == bs_defpushbutton)
                {
                    return 2;
                }
                if (label.find("close") != std::string::npos || label.find("cancel") != std::string::npos)
                {
                    return 1;
                }
                return 0;
            };

            for (const auto& [_, win] : win_emu.process.windows)
            {
                if (win.thread_id == 0 || (win.style & (ws_child | ws_disabled)) != 0 || win.width <= 0 || win.height <= 0 ||
                    !win_emu.process.is_window_effectively_visible(win.handle))
                {
                    continue;
                }

                const bool is_standard_dialog = win.class_name == u"#32770";
                const bool is_modal_popup = (win.style & ws_popup) != 0 && (win.style & ws_caption) == ws_caption;
                if (!is_standard_dialog && !is_modal_popup)
                {
                    continue;
                }

                if (!dismissed_dialogs.insert(win.handle).second)
                {
                    continue;
                }

                auto* owner_thread = win_emu.process.find_thread_by_id(win.thread_id);
                if (!owner_thread)
                {
                    continue;
                }

                hwnd best_button = 0;
                uint32_t best_button_centre = 0;
                int best_priority = 0;
                for (const auto& [_, child] : win_emu.process.windows)
                {
                    const bool is_button = child.class_name == u"Button" || child.class_name == u"TButton";
                    if (config.verbose && child.parent_handle == win.handle && is_button)
                    {
                        std::fprintf(stderr, "[derive]   dialog child button hwnd=0x%" PRIx64 " name='%s' style=0x%08X visible=%d\n",
                                     child.handle, u16_to_u8(child.name).c_str(), child.style,
                                     win_emu.process.is_window_effectively_visible(child.handle) ? 1 : 0);
                    }
                    if (child.parent_handle != win.handle || (child.style & ws_disabled) != 0 ||
                        !win_emu.process.is_window_effectively_visible(child.handle))
                    {
                        continue;
                    }
                    if (!is_button)
                    {
                        continue;
                    }
                    const int priority = button_priority(lower_ascii(child.name), child.style);
                    if (priority > best_priority)
                    {
                        best_priority = priority;
                        best_button = child.handle;
                        best_button_centre = static_cast<uint32_t>(((child.height / 2) << 16) | (child.width / 2));
                    }
                }

                if (best_button != 0)
                {
                    if (config.verbose)
                    {
                        std::fprintf(stderr, "[derive] Dismissing dialog hwnd=0x%" PRIx64 " ('%s') via button hwnd=0x%" PRIx64 "\n",
                                     win.handle, u16_to_u8(win.name).c_str(), best_button);
                    }
                    msg down_msg{};
                    down_msg.window = best_button;
                    down_msg.message = wm_lbuttondown;
                    down_msg.wParam = mk_lbutton;
                    down_msg.lParam = best_button_centre;
                    owner_thread->post_message(win_emu, down_msg);

                    msg up_msg{};
                    up_msg.window = best_button;
                    up_msg.message = wm_lbuttonup;
                    up_msg.lParam = best_button_centre;
                    owner_thread->post_message(win_emu, up_msg);
                }
                else
                {
                    if (config.verbose)
                    {
                        std::fprintf(stderr, "[derive] Closing dialog hwnd=0x%" PRIx64 " ('%s') via WM_CLOSE\n", win.handle,
                                     u16_to_u8(win.name).c_str());
                    }
                    msg close_msg{};
                    close_msg.window = win.handle;
                    close_msg.message = wm_close;
                    owner_thread->post_message(win_emu, close_msg);
                }
            }

            return false;
        };

        const auto derive_timeout = effective_derive_timeout_ms(config);
        const auto deadline = derive_timeout != 0
                                  ? std::optional{std::chrono::steady_clock::now() + std::chrono::milliseconds(derive_timeout)}
                                  : std::nullopt;

        win_emu.start(0, deadline);

        if (!derivation_error.empty())
        {
            throw std::runtime_error(derivation_error);
        }
        if (has_exception)
        {
            throw std::runtime_error("Guest raised an exception before reaching snapshot target");
        }
        if (!target_reached)
        {
            if (config.verbose)
            {
                const auto rip = win_emu.x64_emu().read_instruction_pointer();
                const auto* mod = win_emu.mod_manager.find_by_address(rip);
                std::fprintf(stderr, "[derive] Stopped without reaching target: exit_status=%s rip=0x%" PRIx64 " (%s)\n",
                             win_emu.process.exit_status ? std::to_string(*win_emu.process.exit_status).c_str() : "none", rip,
                             mod ? mod->name.c_str() : "?");
            }
            throw std::runtime_error("Snapshot derivation stopped before reaching target");
        }

        if (entry_hook != nullptr)
        {
            win_emu.emu().delete_hook(entry_hook);
            entry_hook = nullptr;
        }

        cached_snapshot result{};
        if (used_entry_hook)
        {
            result.stop_address = try_read_return_address(win_emu.x64_emu());
        }

        win_emu.prepare_serialization();
        utils::buffer_serializer serializer{};
        win_emu.serialize(serializer);
        result.state = serializer.move_buffer();
        return result;
    }
} // namespace sogen::fuzzer_app
