#include <cstdint>

// Tap doc lap vong 2: Ham sach mang tinh chat thuc te (crypto/codec/parser)

// 1. Tinh CRC32 chuan (nhieu XOR & shift tu nhien -> stress-test MBA + String)
extern "C" uint32_t v2_crc32_compute(const uint8_t* data, int len) {
    if (!data || len <= 0) return 0;
    uint32_t crc = 0xFFFFFFFFu;
    for (int i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

// 2. Giai nen Run-Length Encoding (vong lap long + dieu kien bien)
extern "C" int v2_rle_decode(const uint8_t* src, int slen, uint8_t* dst, int dcap) {
    if (!src || !dst || slen <= 0 || dcap <= 0) return -1;
    int si = 0, di = 0;
    while (si + 1 < slen) {
        uint8_t count = src[si++];
        uint8_t val = src[si++];
        if (count == 0) continue;
        for (int k = 0; k < count; ++k) {
            if (di >= dcap) return -2;
            dst[di++] = val;
        }
    }
    return di;
}

// 3. Finite-State Machine phan tich chuoi INI (while + switch 7 trang thai sach)
extern "C" int v2_fsm_ini_parser(const char* txt, int len) {
    if (!txt || len <= 0) return 0;
    int state = 0;
    int pairs = 0;
    int sections = 0;
    for (int i = 0; i < len; ++i) {
        char ch = txt[i];
        switch (state) {
            case 0: // line start
                if (ch == '[') { state = 1; sections++; }
                else if (ch == '#' || ch == ';') { state = 2; }
                else if (ch != ' ' && ch != '\n' && ch != '\r') { state = 3; }
                break;
            case 1: // inside [section]
                if (ch == ']') state = 4;
                else if (ch == '\n') state = 0;
                break;
            case 2: // comment until EOL
                if (ch == '\n') state = 0;
                break;
            case 3: // reading key
                if (ch == '=') state = 5;
                else if (ch == '\n') state = 0;
                break;
            case 4: // trailing section line
                if (ch == '\n') state = 0;
                break;
            case 5: // reading value
                if (ch == '\n' || i == len - 1) { pairs++; state = 0; }
                else if (ch == '"') state = 6;
                break;
            case 6: // quoted value
                if (ch == '"') state = 5;
                break;
            default:
                state = 0;
                break;
        }
    }
    return (sections << 16) ^ pairs;
}

// 4. Rolling XOR stream hop phap theo byte (stress-test String Loop-XOR sach)
extern "C" void v2_xor_pad_block(uint8_t* dst, const uint8_t* src, int n, uint8_t iv) {
    if (!dst || !src || n <= 0) return;
    uint8_t prev = iv;
    for (int i = 0; i < n; ++i) {
        uint8_t out = src[i] ^ prev;
        dst[i] = out;
        prev = (uint8_t)(prev + out + 13u);
    }
}
