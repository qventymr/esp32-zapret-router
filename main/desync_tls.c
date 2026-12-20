// SPDX-License-Identifier: MIT
#include <string.h>
#include "desync_tls.h"


static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t rd24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

int desync_tls_find_sni(const uint8_t *buf, size_t len, size_t *sni_off, size_t *sni_len)
{
    *sni_off = 0;
    *sni_len = 0;

    if (len < 44 || buf[0] != 0x16 || buf[1] != 0x03) {
        return -1;
    }

    size_t rec_len = rd16(buf + 3);
    if (rec_len + 5 > len) {
        rec_len = len - 5;
    }

    const uint8_t *p = buf + 5;
    size_t rem = rec_len;
    if (rem < 4 || p[0] != 0x01) {
        return -1;
    }

    size_t hs_len = rd24(p + 1);
    if (hs_len + 4 > rem) {
        hs_len = rem - 4;
    }
    p += 4;
    rem = hs_len;

    if (rem < 2 + 32 + 1) {
        return -1;
    }

    size_t pos = 2 + 32;
    size_t sid_len = p[pos++];
    if (pos + sid_len + 2 > rem) {
        return -1;
    }
    pos += sid_len;

    size_t cs_len = rd16(p + pos);
    pos += 2;
    if (pos + cs_len + 1 > rem) {
        return -1;
    }
    pos += cs_len;

    size_t comp_len = p[pos++];
    if (pos + comp_len > rem) {
        return -1;
    }
    pos += comp_len;

    if (pos + 2 > rem) {
        return -1;
    }
    size_t ext_total = rd16(p + pos);
    pos += 2;
    size_t ext_end = pos + ext_total;
    if (ext_end > rem) {
        ext_end = rem;
    }

    while (pos + 4 <= ext_end) {
        uint16_t etype = rd16(p + pos);
        uint16_t elen = rd16(p + pos + 2);
        size_t body = pos + 4;
        if (body + elen > ext_end) {
            break;
        }
        if (etype == 0x0000 && elen >= 5) {
            size_t nlen = rd16(p + body + 3);
            if (p[body + 2] == 0x00 && 5 + nlen <= elen && nlen > 0) {
                *sni_off = (size_t)(p + body + 5 - buf);
                *sni_len = nlen;
                return 0;
            }
        }
        pos = body + elen;
    }

    return -1;
}


