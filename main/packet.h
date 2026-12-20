#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct {
    size_t header, cut, video, domain_cut;
} split_t;

split_t inspect_packet(const uint8_t *ip, size_t n, unsigned mode);
void make_segments(const uint8_t *ip, size_t n, split_t plan, uint8_t *a, uint8_t *b);
int udp443(const uint8_t *ip, size_t n);


void make_slice(const uint8_t *ip, size_t n, size_t header, size_t begin,
                size_t end, unsigned index, uint8_t *out);
int valid_tcp4(const uint8_t *ip, size_t n);
