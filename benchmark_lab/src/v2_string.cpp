#include <cstdint>
#include <cstdio>
#include <cstring>

// Tap doc lap vong 2: String Encryption

extern "C" int v2_build_ua_header(const char* app, int ver, char* out, int cap) {
    if (!app || !out || cap <= 0) return -1;
    const char* prefix = "User-Agent: NativeClient-ARM64/2026";
    const char* scope = "X-Auth-Scope: offline_telemetry_sync_v2";
    return snprintf(out, cap, "%s (%s; build=%d)\n%s", prefix, app, ver, scope);
}

extern "C" const char* v2_map_http_reason(int code) {
    switch (code) {
        case 200: return "HTTP_200_OK: Request completed cleanly on upstream";
        case 401: return "HTTP_401_UNAUTHORIZED: Missing or rotated session token";
        case 403: return "HTTP_403_FORBIDDEN: Attestation policy blocked endpoint";
        case 404: return "HTTP_404_NOT_FOUND: Requested manifest resource absent";
        case 503: return "HTTP_503_UNAVAILABLE: Backend edge cluster overloaded";
        default:  return "HTTP_UNKNOWN_STATUS: Unmapped transport status code";
    }
}

extern "C" bool v2_check_pkg_whitelist(const char* pkg) {
    if (!pkg) return false;
    return (strcmp(pkg, "com.example.secureservice.prod") == 0) ||
           (strcmp(pkg, "org.hust.soict.nativeverifier") == 0);
}

extern "C" const char* v2_get_db_pragma() {
    return "PRAGMA cipher_page_size = 4096; PRAGMA kdf_iter = 64000; PRAGMA cipher_hmac_algorithm = HMAC_SHA512;";
}

// Ham sach khong dung chuoi (nang tai kiem tra false positive muc ham)
extern "C" uint32_t v2_sum_u16_le(const uint8_t* p, int n) {
    if (!p || n <= 1) return 0;
    uint32_t acc = 0x5A5Au;
    for (int i = 0; i + 1 < n; i += 2) {
        uint32_t w = (uint32_t)p[i] | ((uint32_t)p[i + 1] << 8);
        acc = (acc + w) ^ (acc >> 3);
    }
    return acc;
}
