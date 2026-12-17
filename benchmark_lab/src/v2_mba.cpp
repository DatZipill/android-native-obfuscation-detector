#include <cstdint>

// Tap doc lap vong 2: MBA (Arithmetic)

extern "C" uint32_t v2_mix_bbox(int32_t x, int32_t y, int32_t w, int32_t h) {
    uint32_t a = (uint32_t)(x * 13 + w);
    uint32_t b = (uint32_t)(y * 7 - h);
    return (a ^ b) + (a - b);
}

extern "C" uint32_t v2_feistel_round(uint32_t l, uint32_t r, uint32_t k) {
    uint32_t f = ((r + k) ^ 0xA3B1C2D3u) + ((r * 3u) + (k - l));
    return l ^ f;
}

extern "C" int32_t v2_clamp_lerp(int32_t a, int32_t b, int32_t t) {
    if (t <= 0) return a;
    if (t >= 256) return b;
    int32_t delta = b - a;
    return a + ((delta * t) >> 8) + ((delta ^ t) & 0xFF);
}

extern "C" uint32_t v2_poly_digest(uint32_t seed, const uint32_t* arr, int n) {
    uint32_t h = seed + 0x13579BDFu;
    for (int i = 0; i < n; ++i) {
        h = ((h + arr[i]) ^ 0x2468ACE0u) + (h * 5u);
    }
    return h ^ (seed - (uint32_t)n);
}
