#include <cstdint>

// 1. Chuỗi kiểm tra điều kiện lồng nhau (rất phổ biến trong JNI validation)
extern "C" int hc_nested_validation(const int* cfg, int len, int flag) {
    if (!cfg || len < 4) return -1;
    int score = 0;
    if (cfg[0] > 0) {
        if (cfg[1] < 100) {
            score += cfg[0] + cfg[1];
            if (flag & 1) {
                score ^= cfg[2];
            } else {
                score -= cfg[2];
            }
            if (cfg[3] == 0) {
                score += 77;
            } else if (cfg[3] < 0) {
                score -= 33;
            } else {
                score += cfg[3] * 2;
            }
        } else {
            score = cfg[1] - cfg[0];
        }
    } else {
        score = -10;
    }
    return score;
}

// 2. Bộ phân tích giao thức byte-stream (while + switch 5 opcode)
extern "C" int hc_protocol_parser(const uint8_t* pkt, int len) {
    if (!pkt || len <= 0) return 0;
    int idx = 0;
    int state = 0;
    int acc = 1;
    while (idx < len) {
        uint8_t op = pkt[idx++];
        switch (op & 0x07) {
            case 0: acc += state + 3; state = 1; break;
            case 1: acc ^= (idx * 5); state = 2; break;
            case 2: acc -= (state + 7); state = 3; break;
            case 3: acc = (acc << 1) + 1; state = 4; break;
            case 4: acc += (op + 11); state = 0; break;
            default: acc ^= 0x55; break;
        }
    }
    return acc + state;
}

// 3. Tìm kiếm nhị phân (while với 3 nhánh if/else if/else)
extern "C" int hc_binary_search(const int* arr, int n, int target) {
    if (!arr || n <= 0) return -1;
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (arr[mid] == target) return mid;
        if (arr[mid] < target) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

// 4. Vòng lặp 2 chiều có điều kiện lọc
extern "C" int hc_matrix_filter(const int* mat, int rows, int cols, int limit) {
    if (!mat || rows <= 0 || cols <= 0) return 0;
    int total = 0;
    for (int r = 0; r < rows; ++r) {
        for (int c = 0; c < cols; ++c) {
            int v = mat[r * cols + c];
            if (v > limit) {
                total += v;
            } else if (v < -limit) {
                total -= v;
            } else if (v == 0) {
                total += 1;
            }
        }
    }
    return total;
}

// 5. Hàm nhỏ với 1 vòng lặp (kiểm tra recall trên hàm ít nhánh)
extern "C" int hc_tiny_gcd(int a, int b) {
    while (b != 0) {
        int t = a % b;
        a = b;
        b = t;
    }
    return a;
}
