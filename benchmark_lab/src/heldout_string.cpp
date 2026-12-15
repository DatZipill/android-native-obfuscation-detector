#include <cstdint>
#include <cstdio>
#include <cstring>

// 1. Chuỗi ngắn (short token) - kiểm tra độ nhạy với chuỗi < 16 bytes
extern "C" bool hs_short_token(const char* tok) {
    if (!tok) return false;
    return (strcmp(tok, "KEY_9911") == 0) || (strcmp(tok, "ADM_OK") == 0);
}

// 2. Nhiều chuỗi HTTP header / JSON payload dài
extern "C" int hs_http_headers(int mode, char* out, int cap) {
    if (!out || cap <= 0) return -1;
    const char* auth = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.heldout";
    const char* agent = "X-Device-Fingerprint: Android-ARM64-OMVLL-Heldout-2026";
    const char* url = (mode == 1)
        ? "https://gateway.prod.example.org/v3/telemetry/upload"
        : "https://backup.stage.example.org/v3/healthcheck/ping";
    return snprintf(out, cap, "%s\n%s\n%s", auth, agent, url);
}

// 3. Switch-case ánh xạ mã lỗi sang chuỗi thông báo
extern "C" const char* hs_error_lookup_table(int err_code) {
    switch (err_code) {
        case 100: return "ERR_NETWORK_TIMEOUT: Remote socket closed unexpectedly";
        case 200: return "ERR_SIGNATURE_INVALID: ELF verification digest mismatch";
        case 300: return "ERR_LICENSE_EXPIRED: Subscription window has terminated";
        case 400: return "ERR_SANDBOX_VIOLATION: Debugger or instrumentation attached";
        default:  return "ERR_UNKNOWN_INTERNAL: Unhandled native runtime exception";
    }
}

// 4. Tạo đường dẫn cấu hình hệ thống với snprintf
extern "C" int hs_config_builder(const char* base_dir, char* dst, int dst_len) {
    if (!base_dir || !dst || dst_len <= 0) return 0;
    const char* sub = "/etc/security/keystore_v2_encrypted.dat";
    return snprintf(dst, dst_len, "%s%s?mode=strict&cipher=aes256", base_dir, sub);
}

// 5. Hàm tính checksum không dùng chuỗi (nằm cùng file để test false positive cấp hàm)
extern "C" uint32_t hs_buffer_checksum(const uint8_t* buf, int len) {
    if (!buf || len <= 0) return 0;
    uint32_t acc = 0x811C9DC5u;
    for (int i = 0; i < len; ++i) {
        acc ^= buf[i];
        acc *= 0x01000193u;
    }
    return acc;
}
