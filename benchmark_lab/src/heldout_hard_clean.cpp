#include <cstdint>

// Tập Clean "khó" (Adversarial Clean) để stress-test False Positive trên code thật sạch:

// 1. Vòng lặp XOR theo byte hợp pháp (không phải String Encryption vì không có chuỗi mã hóa)
extern "C" void hc_clean_xor_stream(const uint8_t* in, uint8_t* out, int len, const uint8_t* key, int klen) {
    if (!in || !out || !key || len <= 0 || klen <= 0) return;
    for (int i = 0; i < len; ++i) {
        out[i] = in[i] ^ key[i % klen];
    }
}

// 2. Thuật toán mã hóa TEA sạch (nhiều phép dịch bit, XOR, cộng -> stress-test MBA Detector)
extern "C" uint32_t hc_clean_tea_rounds(uint32_t v0, uint32_t v1, const uint32_t k[4]) {
    uint32_t sum = 0;
    const uint32_t delta = 0x9E3779B9u;
    for (int i = 0; i < 8; ++i) {
        sum += delta;
        v0 += ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]);
        v1 += ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]);
    }
    return v0 ^ v1;
}

// 3. Switch-case sạch gồm 8 nhánh (stress-test CFF Detector ngưỡng in-degree >= 6)
extern "C" int hc_clean_big_switch(int cmd, int a, int b) {
    int res = 0;
    switch (cmd) {
        case 0: res = a + b + 1; break;
        case 1: res = a - b + 2; break;
        case 2: res = (a * 3) ^ b; break;
        case 3: res = (b * 5) + a; break;
        case 4: res = (a & 0xFF) + (b & 0xFF); break;
        case 5: res = (a | 0x0F) - b; break;
        case 6: res = (a ^ b) + 17; break;
        case 7: res = a + (b << 2); break;
        default: res = -1; break;
    }
    return res + cmd;
}
