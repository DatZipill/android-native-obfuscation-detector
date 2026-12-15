#include <cstdint>

// 1. Biến đổi tuyến tính affine đơn giản
extern "C" uint32_t hm_linear_affine(uint32_t x, uint32_t y) {
    return (7u * x) - (3u * y) + 19u;
}

// 2. Bước trộn băm số nguyên (hash mixing với shift + XOR + nhân)
extern "C" uint32_t hm_hash_step(uint32_t h) {
    h ^= (h >> 16);
    h = (h + 0x7ED55D16u) + (h << 12);
    h ^= (h >> 19);
    return h;
}

// 3. Biểu thức kết hợp đa biến + hằng số
extern "C" uint32_t hm_crc_like_mix(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t p = (a + b) ^ 0xCAFEBABEu;
    uint32_t q = (c - a) + (b * 5u);
    return (p + q) ^ (c & 0x0F0F0F0Fu);
}

// 4. Số học nằm trong vòng lặp (đa basic block, khác kiểu single-block cũ)
extern "C" uint32_t hm_loop_accumulator(uint32_t seed, int rounds) {
    uint32_t acc = seed ^ 0x12345678u;
    for (int i = 0; i < rounds; ++i) {
        acc = (acc + (uint32_t)i * 3u) ^ (acc + 0x9E3779B9u);
    }
    return acc;
}

// 5. Số học rẽ nhánh if-else
extern "C" uint32_t hm_branch_select(uint32_t x, uint32_t y) {
    if (x > y) {
        return (x - y) + ((x ^ 0x55AA55AAu) + 42u);
    } else {
        return (y - x) + ((y ^ 0xAA55AA55u) + 99u);
    }
}
