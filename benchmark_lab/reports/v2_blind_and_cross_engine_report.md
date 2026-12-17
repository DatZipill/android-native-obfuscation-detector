# Báo cáo Tập V2 (Ngưỡng khóa, Ca khó Mô phỏng Lỗi Đã Biết), Ma trận Build & Đối chiếu 2 Engine

Báo cáo này ghi nhận toàn bộ kết quả đánh giá bổ sung với thái độ trung thực về phạm vi dữ liệu:
1. Giải trình nguồn gốc từng ngưỡng của 3 detector.
2. Đối chiếu chéo trực tiếp giữa **PyGhidra Headless (`run_all_detectors.py`)** và **Capstone Fast Scanner (`scanner.py`)** trên **23 file `.so`**.
3. Đánh giá **Tập V2 (`output_v2_blind/`)**: giữ nguyên **100% ngưỡng khóa**, chứa các hàm C++ mới mô phỏng đúng những dạng lỗi đã thấy ở Vòng 1 (*CRC32 bit-twiddling, FSM 7 trạng thái, rolling XOR stream*). Vì mang tính kiểm thử lặp lại các mẫu lỗi đã biết thay vì sinh ngẫu nhiên từ bên thứ ba, chỉ số cần kèm **khoảng tin cậy Wilson 95%**.
4. Quét độ nhạy trên **Ma trận cấu hình build (`output_matrix/`: `-O0/-O1/-O3` và `ArithmeticOpt 1/2`)**.
5. Thực thi máy ảo CPU **Unicorn ARM64** kiểm chứng bộ rút gọn Z3 độc lập với bộ giải mã Capstone.

---

## 1. Giải trình Nguồn gốc Ngưỡng của 3 Detector

| Detector | Ngưỡng / Luật hiện hành | Nguồn dữ liệu hiệu chỉnh & lý do | Script |
| :--- | :--- | :--- | :--- |
| **String Encryption** | `Max Entropy (64B, step 16) > 5.5` trên `.rodata`, `.data`, `.data.rel.ro` **VÀ** hàm `Loop-XOR` (`eor`/`xor` + `ldrb`/`strb`) có **XREF** tới vùng Entropy `> 5.5` | Tách giữa `libbench_string_clean.so` (`Max = 4.9471`) và `libbench_string_obf.so` (`Max = 5.9062`) ở Tuần 2; bổ sung XREF sau FP trên `libconscrypt_jni.so`. | `detect_string.py` |
| **MBA** | `total_insns >= 15` và `logic_ratio >= 25%` trên 1 Basic Block (mnemonic ARM64) | Loại các block siêu ngắn ở `cff_clean` (`1/2 = 50%`) và `cff_obf` (`2/7 = 28.6%`); phân tách `mba_clean` (`<= 20.0%`) với `mba_obf` (`30.6%–46.3%`) ở Tuần 3. | `detect_mba.py` |
| **CFF** | `blocks >= 10`, `back_edges >= 4` ($u \to h \mid h \in \text{Dom}[u]$), `dom_subtree >= 80%` | Loại hàm nhỏ 1–5 blocks; thay `in-degree >= 6` sau Vòng 1 dựa trên `hc_protocol_parser` sạch (`1 back-edge`, `77.8% dom`) vs bản CFF (`12 back-edges`, `97.8% dom`). | `detect_cff.py` |

---

## 2. Đối chiếu PyGhidra Headless (`run_all_detectors.py`) vs `scanner.py` (23 file `.so`)

| Nhóm benchmark | Số file | Fast (`scanner.py`) | PyGhidra Headless | Khớp File (`detected`) [Wilson 95%] | Khớp Tập Hàm [Wilson 95%] | Sai khác kỹ thuật |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Tập Gốc (`output/`)** | 6 | `1.3–18.7 ms` | `10.4–11.5s` | **18 / 18 (100%)** `[82.4–100%]` | **18 / 18 (100%)** | Khớp tuyệt đối |
| **Vòng 1 (`output_heldout/` đơn)** | 7 | `1.3–43.8 ms` | `9.1–10.3s` | **21 / 21 (100%)** `[84.5–100%]` | **21 / 21 (100%)** | Khớp tuyệt đối sau fix `tbnz` + XREF |
| **Vòng 1 (`libheldout_all_obf.so`)** | 1 | `80.3 ms` | `11.0s` | **3 / 3 (100%)** | `0 / 3` | Capstone dừng sớm ở inline jump-table (`+G=['hs_buffer_checksum', 'hs_short_token']`) |
| **Vòng 2 (`output_v2_blind/` đơn)** | 7 | `2.3–43.5 ms` | `9.8–14.3s` | **21 / 21 (100%)** `[84.5–100%]` | **21 / 21 (100%)** | Khớp tuyệt đối |
| **Vòng 2 (`libv2_all_obf.so`)** | 1 | `80.5 ms` | `10.6s` | **3 / 3 (100%)** | `0 / 3` | Ghidra bắt đủ thêm `v2_get_db_pragma`, `v2_poly_digest`, `v2_clamp_lerp`, `v2_sum_u16_le` |
| **Cấu hình `-O0 CFF`** | 1 | `13.8 ms` | `14.8s` | **3 / 3 (100%)** | `3 / 3` *(STR: F=CLEAN, G=SUSPICIOUS)* | Cả 2 engine cùng báo **CFF CLEAN** ở `-O0` |
| **Tổng 23 file** | **23** | **TB `18.0 ms`** | **TB `10.8s`** | **69 / 69 (`100%`)** `[94.7–100%]` | **63 / 69 (`91.3%`)** `[82.3–96.0%]` | Chế độ nhanh bỏ sót hàm trên file chồng 3 pass `all_obf` |

---

## 3. Kết quả Tập V2 (Ngưỡng khóa, Ca khó Mô phỏng Lỗi Đã Biết — `8 files, 17 hàm, -O2`)

| File V2 (`-O2`) | String Enc (+XREF) | MBA | CFF (Dominator) | Đánh giá |
| :--- | :---: | :---: | :---: | :--- |
| `libv2_clean_real.so` | `SUSPICIOUS(0)` | ❌ `CONFIRMED(1)` (`v2_crc32_compute`) | `CLEAN(0)` *(FSM 7-state)* | ❌ **1 FP MBA** |
| `libv2_string_clean.so` | `CLEAN(0)` | `CLEAN(0)` | `CLEAN(0)` | ✅ Đúng |
| `libv2_string_obf.so` | `CONFIRMED(4)` | `CLEAN(0)` | `CLEAN(0)` | ✅ Đúng |
| `libv2_mba_clean.so` | `CLEAN(0)` | `CLEAN(0)` | `CLEAN(0)` | ✅ Đúng |
| `libv2_mba_obf.so` | `CLEAN(0)` | `CONFIRMED(4)` | `CLEAN(0)` | ✅ Đúng |
| `libv2_cff_clean.so` | `CLEAN(0)` | `CLEAN(0)` | `CLEAN(0)` | ✅ Đúng |
| `libv2_cff_obf.so` | `SUSPICIOUS(0)` | `CLEAN(0)` | `CONFIRMED(4)` | ✅ Đúng |
| `libv2_all_obf.so` | `CONFIRMED(3)` | `CONFIRMED(11)` | `CONFIRMED(7)` | ✅ Đúng |

* **Mức File (24 lượt):** **`23 / 24` (`95.8%`, 95% CI: `[79.8%–99.3%]`)** — String: `8/8 (100%, [67.6–100%])`; CFF: `8/8 (100%, [67.6–100%])`; MBA: `7/8 (87.5%, [52.9–97.8%])`.
* **Mức Hàm (`clean_real` + single-pass):**
  * **String:** `4/4` (`P=100%`, `R=100% [51.0–100%]`, `F1=100%`).
  * **MBA:** `4/4` (`P=80.0%`, `R=100% [51.0–100%]`, `F1=88.9%`, FP: `v2_crc32_compute`).
  * **CFF:** `4/4` (`P=100%`, `R=100% [51.0–100%]`, `F1=100%`).

---

## 4. Ma trận Cấu hình Compiler & O-MVLL (`output_matrix/`, `14` files)

| Cấu hình | Clean Real | String Obf | MBA Obf | CFF Obf | Đánh giá |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`-O0`** | ✅ CLEAN | ✅ `CONFIRMED(4)` | ✅ `CONFIRMED(4)` | ❌ **`CLEAN(0)` (Sót 100%)** | `3/4` |
| **`-O1`** | ✅ CLEAN | ✅ `CONFIRMED(4)` | ✅ `CONFIRMED(4)` | ✅ `CONFIRMED(4)` | `4/4` |
| **`-O3`** | ❌ **`MBA FP(1)`** | ❌ **`String(3)+MBA FP(1)`** | ✅ `CONFIRMED(4)` | ✅ `CONFIRMED(4)` | `2/4` |
| **`-O2 MBA Opt(1)` / `Opt(2)`** | — | — | ⚠️ `Opt(1)`: **`1/4`** hàm; `Opt(2)`: **`4/4`** hàm | — | `2/2` file (Recall Opt(1) = `25%`) |

* **Tổng hợp:** **`11 / 14` (`78.6%`, 95% CI: `[52.4%–92.4%]`)**.

---

## 5. Xác minh Z3 qua Thực thi Unicorn ARM64 CPU thật (`verify_mba_z3.py`)

* Thay vì chỉ dựa vào interpreter tự viết dùng chung parser toán hạng với Capstone lifter, `verify_mba_z3.py` thực thi trực tiếp machine code trong `libbench_mba_obf.so` bằng CPU ảo **Unicorn (`UC_ARCH_ARM64`)** trên `1000` input/hàm + `5000` fuzz samples + `1000` biểu thức đại số ngẫu nhiên:
  * **`mba_simple_ops`:** `5000/5000` AST & **`1000/1000` Unicorn CPU** khớp 100% biểu thức C++ gốc (`0.372s` Z3 32-bit `UNSAT`).
  * **`mba_polynomial_ops`:** `5000/5000` AST & **`1000/1000` Unicorn CPU** khớp 100% biểu thức C++ gốc (`0.965s` Z3 32-bit `UNSAT`).
  * **`mba_bitwise_mix`:** `5000/5000` AST & **`1000/1000` Unicorn CPU** khớp 100% biểu thức C++ gốc (`0.053s` Z3 32-bit `UNSAT`).
