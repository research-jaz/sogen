#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    int sogen_fast_decomp_discover_block_rvas_file(const char* path, size_t jobs, uint64_t** out_rvas, size_t* out_count, char* err_buf,
                                                   size_t err_buf_len);

    int sogen_fast_decomp_discover_block_rvas_bytes(const uint8_t* data, size_t len, size_t jobs, uint64_t** out_rvas, size_t* out_count,
                                                    char* err_buf, size_t err_buf_len);

    void sogen_fast_decomp_free_block_rvas(uint64_t* rvas, size_t count);

#ifdef __cplusplus
}
#endif
