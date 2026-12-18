#include "std_include.hpp"

namespace sogen::test
{
    TEST(ExceptionTest, SecondChanceExceptionCodeBecomesExitStatus)
    {
        constexpr NTSTATUS sample_fail_fast_code = 0xE0001234;

        auto emu = create_sample_emulator({.fail_fast = true});
        emu.start();

        ASSERT_TERMINATED_WITH_STATUS(emu, sample_fail_fast_code);
    }

    TEST(ExceptionTest, FirstChanceExceptionCallbackReportsAccessViolationRip)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto code = emu.memory.allocate_memory(0x1000, memory_permission::all);
        ASSERT_NE(code, 0u);

        // mov rax, [0]; ret
        const std::array<uint8_t, 9> stub{0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0xC3};
        emu.x64_emu().write_memory(code, stub.data(), stub.size());
        emu.x64_emu().reg<uint64_t>(x86_register::rip, code);

        std::optional<NTSTATUS> observed_status{};
        uint64_t observed_rip = 0;
        emu.callbacks.on_first_chance_exception = [&](const NTSTATUS status, const uint64_t address) {
            observed_status = status;
            observed_rip = address;
            emu.stop();
        };

        emu.start();

        ASSERT_TRUE(observed_status.has_value());
        EXPECT_EQ(*observed_status, STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(observed_rip, code);
    }
} // namespace sogen::test
