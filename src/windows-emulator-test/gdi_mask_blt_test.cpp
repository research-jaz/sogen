#include "std_include.hpp"

namespace sogen::syscalls
{
    uint64_t handle_NtGdiCreateCompatibleDC(const syscall_context& c, hdc dc);
    uint64_t handle_NtGdiCreateBitmap(const syscall_context& c, uint32_t width, uint32_t height, uint32_t planes, uint32_t bits_pixel,
                                      emulator_pointer bits);
    uint64_t handle_NtGdiSelectBitmap(const syscall_context& c, hdc dc, handle bitmap);
    uint64_t handle_NtGdiCreateSolidBrush(const syscall_context& c, uint32_t color, uint64_t unused);
    uint64_t handle_NtGdiSelectBrushLocal(const syscall_context& c, hdc dc, uint32_t brush, emulator_pointer old_brush_ptr);
    COLORREF handle_NtGdiSetPixel(const syscall_context& c, hdc dc, int x, int y, COLORREF color);
    COLORREF handle_NtGdiGetPixel(const syscall_context& c, hdc dc, int x, int y);
    BOOL handle_NtGdiMaskBlt(const syscall_context& c, hdc dst_dc, int x_dst, int y_dst, int width, int height, hdc src_dc, int x_src,
                             int y_src, uint32_t mask, int x_mask, int y_mask, DWORD rop4, DWORD cr_back_color);
}

namespace sogen::test
{
    namespace
    {
        constexpr COLORREF gray = 0x777777;
        constexpr COLORREF red = 0x0000FF;
        constexpr COLORREF blue = 0xFF0000;
        constexpr COLORREF green = 0x00FF00;
        constexpr DWORD source_copy_pattern_copy = 0xF0CC0020;
        constexpr DWORD source_copy_both = 0xCCCC0020;

        class GdiMaskBltTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                this->emu.setup_process_if_necessary();
            }

            syscall_context context()
            {
                return {.win_emu = this->emu, .emu = this->emu.vcpu(0).cpu, .vcpu = this->emu.vcpu(0), .proc = this->emu.process};
            }

            std::pair<hdc, uint32_t> make_surface(const uint32_t width, const uint32_t height, const uint32_t bits_per_pixel = 32)
            {
                const auto dc = static_cast<hdc>(syscalls::handle_NtGdiCreateCompatibleDC(this->context(), 0));
                EXPECT_NE(0u, dc);
                const auto bitmap =
                    static_cast<uint32_t>(syscalls::handle_NtGdiCreateBitmap(this->context(), width, height, 1, bits_per_pixel, 0));
                EXPECT_NE(0u, bitmap);
                syscalls::handle_NtGdiSelectBitmap(this->context(), dc, make_handle(bitmap));
                return {dc, bitmap};
            }

            void set_pixel(const hdc dc, const int x, const int y, const COLORREF color)
            {
                ASSERT_NE(0xFFFFFFFFu, syscalls::handle_NtGdiSetPixel(this->context(), dc, x, y, color));
            }

            COLORREF pixel(const hdc dc, const int x, const int y)
            {
                return syscalls::handle_NtGdiGetPixel(this->context(), dc, x, y);
            }

            windows_emulator emu = create_sample_emulator();
        };
    }

    TEST_F(GdiMaskBltTest, DecodesForegroundAndBackgroundRop3Bytes)
    {
        const auto [destination, destination_bitmap] = this->make_surface(2, 1);
        const auto [source, source_bitmap] = this->make_surface(2, 1);
        const auto [mask_dc, mask] = this->make_surface(2, 1, 1);
        (void)destination_bitmap;
        (void)source_bitmap;

        this->set_pixel(destination, 0, 0, gray);
        this->set_pixel(destination, 1, 0, gray);
        this->set_pixel(source, 0, 0, red);
        this->set_pixel(source, 1, 0, blue);
        this->set_pixel(mask_dc, 0, 0, 0);
        this->set_pixel(mask_dc, 1, 0, 0xFFFFFF);

        const auto brush = static_cast<uint32_t>(syscalls::handle_NtGdiCreateSolidBrush(this->context(), green, 0));
        ASSERT_NE(0u, brush);
        syscalls::handle_NtGdiSelectBrushLocal(this->context(), destination, brush, 0);

        ASSERT_TRUE(syscalls::handle_NtGdiMaskBlt(this->context(), destination, 0, 0, 2, 1, source, 0, 0, mask, 0, 0,
                                                  source_copy_pattern_copy, 0x123456));
        EXPECT_EQ(green, this->pixel(destination, 0, 0));
        EXPECT_EQ(blue, this->pixel(destination, 1, 0));
    }

    TEST_F(GdiMaskBltTest, ClipsNegativeSourceCoordinatesBeforeReadingPixels)
    {
        const auto [destination, destination_bitmap] = this->make_surface(3, 1);
        const auto [source, source_bitmap] = this->make_surface(2, 1);
        (void)destination_bitmap;
        (void)source_bitmap;

        for (int x = 0; x < 3; ++x)
        {
            this->set_pixel(destination, x, 0, gray);
        }
        this->set_pixel(source, 0, 0, red);
        this->set_pixel(source, 1, 0, blue);

        ASSERT_TRUE(syscalls::handle_NtGdiMaskBlt(this->context(), destination, 0, 0, 3, 1, source, -1, 0, 0, 0, 0, source_copy_both, 0));
        EXPECT_EQ(gray, this->pixel(destination, 0, 0));
        EXPECT_EQ(red, this->pixel(destination, 1, 0));
        EXPECT_EQ(blue, this->pixel(destination, 2, 0));
    }
} // namespace sogen::test
