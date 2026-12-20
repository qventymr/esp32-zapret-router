// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#include <stddef.h>
int desync_tls_find_sni(const uint8_t *, size_t, size_t *, size_t *);
