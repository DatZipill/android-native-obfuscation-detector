#include <cstdint>

// Tap doc lap vong 2: Control Flow Flattening

// 1. So sanh 2 chuoi version dang ASCII "1.2.10"
extern "C" int v2_semver_cmp(const uint8_t* a, int alen, const uint8_t* b, int blen) {
    if (!a || !b) return 0;
    int i = 0, j = 0;
    while (i < alen || j < blen) {
        int va = 0, vb = 0;
        while (i < alen && a[i] != '.') {
            if (a[i] >= '0' && a[i] <= '9') va = va * 10 + (a[i] - '0');
            ++i;
        }
        while (j < blen && b[j] != '.') {
            if (b[j] >= '0' && b[j] <= '9') vb = vb * 10 + (b[j] - '0');
            ++j;
        }
        if (va < vb) return -1;
        if (va > vb) return 1;
        ++i;
        ++j;
    }
    return 0;
}

// 2. Dong goi ban tin TLV voi nhieu nhanh kiem tra dieu kien
extern "C" int v2_tlv_pack(uint8_t tag, const uint8_t* val, int vlen, uint8_t* out, int cap) {
    if (!out || cap < 4) return -1;
    if (tag == 0 || tag == 0xFF) return -2;
    if (vlen < 0 || vlen > 65535) return -3;
    if (vlen > 0 && !val) return -4;

    int hdr_len = (vlen < 128) ? 2 : 4;
    if (hdr_len + vlen > cap) return -5;

    out[0] = tag;
    if (vlen < 128) {
        out[1] = (uint8_t)vlen;
    } else {
        out[1] = 0x82;
        out[2] = (uint8_t)((vlen >> 8) & 0xFF);
        out[3] = (uint8_t)(vlen & 0xFF);
    }
    for (int k = 0; k < vlen; ++k) {
        out[hdr_len + k] = val[k];
    }
    return hdr_len + vlen;
}

// 3. Dem hang xom khac 0 trong luoi 2D (vong lap 2 chieu + kiem tra 4 huong)
extern "C" int v2_grid_neighbor_count(const int* grid, int rows, int cols, int thresh) {
    if (!grid || rows <= 0 || cols <= 0) return 0;
    int score = 0;
    for (int r = 0; r < rows; ++r) {
        for (int c = 0; c < cols; ++c) {
            int val = grid[r * cols + c];
            if (val <= thresh) continue;
            int nb = 0;
            if (r > 0 && grid[(r - 1) * cols + c] > 0) nb++;
            if (r + 1 < rows && grid[(r + 1) * cols + c] > 0) nb++;
            if (c > 0 && grid[r * cols + (c - 1)] > 0) nb++;
            if (c + 1 < cols && grid[r * cols + (c + 1)] > 0) nb++;
            if (nb >= 2) score += nb;
        }
    }
    return score;
}

// 4. Ham nho (de kiem tra hanh vi voi nguong blocks >= 10)
extern "C" int v2_tiny_clamp(int x, int lo, int hi) {
    if (lo > hi) return lo;
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}
