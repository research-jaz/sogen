#include "std_include.hpp"

namespace sogen::syscalls
{
    BOOL handle_NtWow64IsProcessorFeaturePresent(const syscall_context& c, uint32_t feature);
}

namespace sogen::test
{
    TEST(ProcessorFeatureSyscallTest, ReturnsTheRequestedFeatureThroughTheSyscallResultRegister)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        auto& cpu = emu.vcpu(0).x64_cpu();

        cpu.reg(x86_register::r10, PF_SSE3_INSTRUCTIONS_AVAILABLE);
        forward_syscall(context, &syscalls::handle_NtWow64IsProcessorFeaturePresent);
        EXPECT_EQ(TRUE, cpu.reg<uint64_t>(x86_register::rax));

        cpu.reg(x86_register::r10, PF_SECOND_LEVEL_ADDRESS_TRANSLATION);
        forward_syscall(context, &syscalls::handle_NtWow64IsProcessorFeaturePresent);
        EXPECT_EQ(FALSE, cpu.reg<uint64_t>(x86_register::rax));

        cpu.reg(x86_register::r10, PROCESSOR_FEATURE_MAX);
        forward_syscall(context, &syscalls::handle_NtWow64IsProcessorFeaturePresent);
        EXPECT_EQ(FALSE, cpu.reg<uint64_t>(x86_register::rax));
    }
} // namespace sogen::test
