#include <cstring>
#include <cstdio>

// Hàm 1: Kiểm tra khóa bản quyền (so sánh chuỗi nhạy cảm)
extern "C" bool check_license_key(const char* key) {
    const char* valid_key = "LICENSE-KEY-9988-7766-ABCD";
    const char* server_url = "https://auth.internal.corp/api/v2/verify";

    if (key == nullptr) {
        return false;
    }
    // So sánh chuỗi nhập vào với key bản quyền
    return (strcmp(key, valid_key) == 0);
}

// Hàm 2: Trả về chuỗi kết nối cơ sở dữ liệu dựa trên môi trường
extern "C" const char* get_database_url(int env_type) {
    if (env_type == 1) {
        return "mongodb://admin:SuperSecretPass2026@prod.db.internal:27017";
    } else if (env_type == 2) {
        return "postgres://app_user:AppSecret999@staging.db.internal:5432";
    } else {
        return "sqlite://localhost/dev_local.db";
    }
}

// Hàm 3: Ghi nhận thông điệp cảnh báo bảo mật vào bộ đệm
extern "C" int format_alert_message(int alert_level, char* out_buf, int max_len) {
    const char* msg;
    if (alert_level >= 3) {
        msg = "CRITICAL_ALERT: Unauthorized memory tampering detected!";
    } else if (alert_level == 2) {
        msg = "WARNING_ALERT: Unusual API request pattern observed.";
    } else {
        msg = "INFO_NOTICE: Routine system diagnostic check passed.";
    }

    if (out_buf == nullptr || max_len <= 0) {
        return 0;
    }
    return snprintf(out_buf, max_len, "[SEC_LOG] %s", msg);
}
