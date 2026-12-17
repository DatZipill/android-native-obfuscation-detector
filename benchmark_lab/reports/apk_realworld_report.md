# Báo cáo Kiểm thử Thực tế trên Thư viện & APK ARM64 Sản phẩm

**Mục tiêu:** Đo tỷ lệ báo nhầm (*False Positive* / *Specificity*) của bộ 3 Detector trên mã C/C++ ARM64 thật ngoài benchmark, **tách biệt rõ**:
1. **AntennaPod (`libconscrypt_jni.so`):** Tập thư viện đã thúc đẩy bổ sung XREF (`43 → 2`).
2. **Thư viện độc lập hoàn toàn chưa từng xem (`ndk:libz_real.so` & `split_config.arm64_v8a.apk`):** Chỉ đo sau khi đã đóng băng 100% logic & ngưỡng XREF.

---

## 1. AntennaPod APK — `libconscrypt_jni.so` (`2.05 MB`, `2998` hàm BoringSSL sạch)

* **Thời gian chạy:** `scan_apk.py` (Capstone trên `.dynsym`): **`1.75s`** (`1746.5 ms`) trước XREF → **`2.62s`** (`2622.5 ms`) sau XREF. Chạy **PyGhidra Headless** đầy đủ bị **timeout sau `300s`** (minh họa giới hạn mở rộng của Ghidra trên thư viện `>= 2 MB`).

| Detector | Mức File *(Truth = CLEAN)* | Số hàm gắn cờ (Trước → Sau XREF) | Specificity Hàm | Ghi chú |
| :--- | :---: | :---: | :---: | :--- |
| **CFF (Dominator)** | 🟢 **`CLEAN` (Đúng)** | `0 / 2998` | **100.00%** `[99.9–100.0%]` | 0 FP trên Conscrypt *(nhưng xem FP ở `libz` mục 2)* |
| **MBA** | ❌ **`CONFIRMED` (FP)** | `33 / 2998` | **98.90%** | `BN_count_low_zero_bits` (80.9%), `EVP_EncodeBlock` (74.3%)... |
| **String (+ XREF)** | ❌ **`CONFIRMED` (FP)** | `43 → 2 / 2998` *(-95.3% FP)* | `98.57%` → **`99.93%`** | Còn **`CTR_DRBG_init`**, **`ED25519_verify`** (nạp bảng `.rodata` entropy 6.0) |

---

## 2. Đo XREF & 3 Detector Độc lập trên Thư viện Thật Chưa từng Xem

> **Nguyên tắc:** Không sửa bất kỳ ngưỡng hay dòng logic XREF nào trước/sau khi chạy đo trên các thư viện dưới đây.

| Nguồn thư viện (`.so` ARM64 sạch) | Kích thước & Hàm (`.dynsym`) | Max Entropy | String Enc (Trước → Sau XREF) | MBA | CFF (Dominator) | Nhận xét trung thực |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`libz_real.so`** *(đóng gói từ `libz.a` trong Android NDK r29 — thư viện nén `zlib` thật)* | `281.6 KB` (`132` hàm) | `6.000` | ❌ `CONFIRMED(8)` → ❌ **`CONFIRMED(1)`** *(chỉ còn `crc32_z`, giảm 87.5% FP hàm)* | ❌ **`CONFIRMED(6)`** *(Spec hàm `95.5%`)* | ❌ **`CONFIRMED(3)`** *(`deflate_fast` 48b/5back/97.9%dom, `deflate_slow` 64b/4back/98.4%dom, `inflateBack` 256b/7back/94.5%dom)* | **Phát hiện quan trọng:** XREF cắt được 7/8 hàm `Loop-XOR` của `zlib`, chỉ vướng `crc32_z` (tra bảng CRC32). Đồng thời `zlib` có vòng `while` + `switch` giải nén nén lớn làm **CFF Dominator báo nhầm 3 hàm**. |
| **`split_config.arm64_v8a.apk` — `libapp.so`** | `13.1 MB` (`0` hàm export) | `6.000` | ⚠️ `SUSPICIOUS(0)` | 🟢 `CLEAN(0)` | 🟢 `CLEAN(0)` | Bị strip `.symtab` hoàn toàn, `.dynsym` scanner không có hàm nào để quét. |
| **`split_config.arm64_v8a.apk` — `libbarhopper_v3.so`** | `4.2 MB` (`8` hàm export) | `6.000` | ⚠️ `SUSPICIOUS(0)` | 🟢 `CLEAN(0)` | 🟢 `CLEAN(0)` | Release strip `.symtab`, chỉ còn 8 wrapper JNI. |
| **`split_config.arm64_v8a.apk` — `libflutter.so`** | `10.2 MB` (`44` hàm export) | `6.000` | ⚠️ `SUSPICIOUS(0)` | 🟢 `CLEAN(0)` | 🟢 `CLEAN(0)` | Release strip `.symtab`, chỉ quét được 44 hàm export. |
| **`split_config.arm64_v8a.apk` — `libimage_processing_util_jni.so`** | `28.3 KB` (`6` hàm export) | `4.917` | 🟢 `CLEAN(0)` | 🟢 `CLEAN(0)` | 🟢 `CLEAN(0)` | Sạch hoàn toàn cả 3 detector. |

---

## 3. Kết luận trung thực từ kiểm thử thực tế

1. **Hiệu quả & giới hạn của String XREF:** Trên các thư viện giữ symbol (`Conscrypt`: `43 → 2`, `zlib`: `8 → 1`), XREF cắt giảm **87.5%–95.3%** số hàm Loop-XOR báo nhầm, **nhưng không loại bỏ được các hàm vừa XOR byte vừa tra bảng hằng số hợp lệ** (như bảng CRC32 trong `crc32_z` hay bảng hằng `CTR_DRBG_init`/`ED25519_verify`) nên ở **mức file** cả `Conscrypt` lẫn `libz_real.so` vẫn bị báo `CONFIRMED` sai.
2. **CFF Dominator Tree vẫn có FP trên thư viện nén/state-machine thật:** `libz_real.so` (`deflate_fast`, `deflate_slow`, `inflateBack`) chứng minh rằng các hàm nén/giải nén dùng vòng lặp `while` lớn bao toàn hàm (`dom >= 94%`) kèm nhiều đường `continue`/`break` (`back_edges = 4..7`) vẫn thỏa điều kiện Dominator hiện tại.
3. **Điểm mù của `.dynsym` Capstone scanner trên APK release:** Trên các APK phát hành thương mại đã strip `.symtab` (`split_config.arm64_v8a.apk`), chế độ nhanh chỉ quét được phần nổi `.dynsym` (`0–44` hàm), trong khi **Ghidra Headless** lại vượt `timeout 300s` với các `.so` kích thước lớn `>= 2 MB` (`libconscrypt_jni.so`, `libbarhopper_v3.so`, `libflutter.so`). Do đó hiện tại tool chỉ phù hợp tốt nhất cho file vừa/nhỏ hoặc file còn symbol.
