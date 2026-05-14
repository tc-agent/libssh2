/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Thin C++ entry point so libFuzzer (a C++ library) can link cleanly
 * against the C implementation in ssh2_packet_fuzzer.c without exposing
 * libssh2's internal headers to a C++ compile.
 */
#include <stddef.h>
#include <stdint.h>

extern "C" int packet_fuzzer_main(const uint8_t *data, size_t size);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return packet_fuzzer_main(data, size);
}
