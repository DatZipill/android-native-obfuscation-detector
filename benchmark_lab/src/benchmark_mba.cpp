#include <cstdint>

// Hàm 1: Phép tính số học và XOR cơ bản
// Mục tiêu: Đối chiếu xem a + b và XOR bị biến đổi thành chuỗi logic AND/OR/NOT thế nào
extern "C" uint32_t mba_simple_ops(uint32_t a, uint32_t b) {
    uint32_t sum = a + b;
    uint32_t result = (sum ^ 0x5A5A5A5A) + (a * 3);
    return result;
}

// Hàm 2: Biểu thức đa thức kết hợp phép nhân và trừ
extern "C" uint32_t mba_polynomial_ops(uint32_t x, uint32_t y) {
    uint32_t part1 = (x * 5) + (y * 7);
    uint32_t part2 = (x - y) ^ 0x1337BEEF;
    return part1 + part2;
}

// Hàm 3: Hòa trộn số học 3 biến đầu vào với các hằng số bitmask
extern "C" uint32_t mba_bitwise_mix(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t t1 = (a + b) ^ (b - c);
    uint32_t t2 = (a * 3) + (c & 0xAA55AA55);
    return t1 + t2;
}
