# Báo cáo Tập Kiểm thử Vòng 1 (Validation Round 1 — 18 hàm mới)

> **Lưu ý phương pháp luận (Cập nhật trung thực):** Tập dữ liệu này ban đầu được tạo để làm tập kiểm thử độc lập sau Tuần 5. Tuy nhiên, do kết quả ban đầu bộc lộ ca báo nhầm `hc_protocol_parser` ở CFF và hàm `hs_buffer_checksum` ở String Encryption, tập này **đã được dùng làm tập kiểm chứng vòng 1 (Validation Set)** để thúc đẩy nâng cấp CFF sang **Dominator Tree + Back-edge** và bổ sung **kiểm tra XREF** cho String Encryption. Do đó, khả năng tổng quát hóa thực sự (không chạm vào ngưỡng hay thuật toán sau khi đo) được đánh giá tách biệt ở **Tập Độc lập Vòng 2 (`output_v2_blind/`)**.

**Mục tiêu ban đầu:** Kiểm tra bộ 3 Detector trên **18 hàm C++ hoàn toàn mới** (đa dạng phong cách + code sạch dễ gây nhầm lẫn), khóa nguyên ngưỡng của Tuần 2–5 khi đo vòng 1, sau đó ghi nhận cả kết quả **Trước nâng cấp** (`CFF in-degree >= 6`, `String chưa XREF`) lẫn **Sau nâng cấp** (`CFF Dominator + Back-edge >= 4 & Dom >= 80%`, `String + XREF`).  
**Script build & đánh giá:** `benchmark_lab/build_heldout.sh`, `benchmark_lab/scripts/eval_heldout.py`.

---

## 1. Thiết kế Tập Kiểm thử Vòng 1 (18 hàm mới, 8 file `.so`)

| File nguồn | Số hàm | Phong cách kiểm thử |
| :--- | :---: | :--- |
| `heldout_string.cpp` | 5 | Chuỗi ngắn (`KEY_9911`), chuỗi HTTP header/JSON, `switch-case` bảng lỗi, `snprintf` path, và hàm checksum FNV-1a không dùng chuỗi (`hs_buffer_checksum`) |
| `heldout_mba.cpp` | 5 | Affine (`7x - 3y + 19`), hàm băm shift-XOR (`hm_hash_step`), đa biến (`hm_crc_like_mix`), số học trong vòng lặp (`hm_loop_accumulator`), rẽ nhánh `if-else` (`hm_branch_select`) |
| `heldout_cff.cpp` | 5 | Chuỗi `if-else` lồng (`hc_nested_validation`), parser `while + switch` (`hc_protocol_parser`), `binary_search`, vòng lặp 2 chiều (`hc_matrix_filter`), hàm nhỏ `hc_tiny_gcd` |
| `heldout_hard_clean.cpp` | 3 | **Adversarial Clean (stress-test FP):** vòng lặp XOR buffer hợp pháp (`hc_clean_xor_stream`), thuật toán mã hóa TEA sạch (`hc_clean_tea_rounds`), `switch` 8 nhánh sạch (`hc_clean_big_switch`) |

Từ 4 file nguồn trên biên dịch thành **8 file `.so`** trong `benchmark_lab/output_heldout/`: 3 cặp Clean/Obf riêng lẻ, `libheldout_hard_clean.so`, và `libheldout_all_obf.so` (chồng cả 3 pass O-MVLL cùng lúc từ `config_all.py`).

---

## 2. Kết quả đối chiếu Trước vs Sau nâng cấp (8 files × 3 detectors = 24 lượt)

### 2.1. Bảng kết quả từng file (Trạng thái cuối sau nâng cấp CFF & String XREF)

| File `.so` | String Enc (Trước → Sau XREF) | MBA | CFF (Trước `in-deg>=6` → Sau `Dominator`) | Kết luận cuối |
| :--- | :---: | :---: | :---: | :---: |
| `libheldout_string_clean.so` | `SUSPICIOUS(1)` → `SUSPICIOUS(0)` | `CLEAN(0)` | `CLEAN(0)` → `CLEAN(0)` | ✅ Đúng |
| `libheldout_string_obf.so` | `CONFIRMED(5)` → `CONFIRMED(3)` *(0 FP hàm)* | `CLEAN(0)` | `CLEAN(0)` → `CLEAN(0)` | ✅ Đúng |
| `libheldout_mba_clean.so` | `CLEAN(0)` → `CLEAN(0)` | `CLEAN(0)` | `CLEAN(0)` → `CLEAN(0)` | ✅ Đúng |
| `libheldout_mba_obf.so` | `CLEAN(0)` → `CLEAN(0)` | `CONFIRMED(5)` | `CLEAN(0)` → `CLEAN(0)` | ✅ Đúng |
| `libheldout_cff_clean.so` | `SUSPICIOUS(1)` → `SUSPICIOUS(0)` | `CLEAN(0)` | ❌ `CONFIRMED(1)` → ✅ `CLEAN(0)` | ✅ Sửa xong FP CFF |
| `libheldout_cff_obf.so` | `SUSPICIOUS(1)` → `SUSPICIOUS(0)` | `CLEAN(0)` | `CONFIRMED(4)` → `CONFIRMED(4)` | ✅ Đúng |
| `libheldout_hard_clean.so` | `SUSPICIOUS(1)` → `SUSPICIOUS(0)` | ❌ `CONFIRMED(1)` | `CLEAN(0)` → `CLEAN(0)` | ❌ **FP ở MBA** (`hc_clean_tea_rounds`) |
| `libheldout_all_obf.so` | `CONFIRMED(4)` → `CONFIRMED(3)` | `CONFIRMED(13)` | `CONFIRMED(7)` → `CONFIRMED(7)` | ✅ Đúng |

### 2.2. Chỉ số định lượng mức File & mức Hàm (Trạng thái cuối trên Vòng 1)

| Detector | Accuracy File (Trước → Sau) | Mức File cuối (P / R / F1) | Mức hàm cuối (Single-pass + Clean đối chứng) |
| :--- | :---: | :---: | :--- |
| **String Encryption (+ XREF)** | `100%` → **`100% (8/8)`** | **P=100%, R=100%, F1=100%** | TP=**3/4** (miss `hs_short_token` do `-O2` unroll NEON thẳng, không có vòng lặp), **FP=0** (XREF đã loại bỏ `hs_buffer_checksum`) |
| **MBA** | `87.5%` → **`87.5% (7/8)`** | P=66.7%, R=100%, F1=80.0% | TP=**5/5**, FP=1 (`hc_clean_tea_rounds`: 33/116 = 28.4%) — **P=83.3%, R=100.0%, F1=90.9%** |
| **CFF (Dominator + Back-edge)** | `87.5%` → **`100% (8/8)`** | **P=100%, R=100%, F1=100%** | TP=**4/5** (sót `hc_tiny_gcd`), **FP=0** (đã loại `hc_protocol_parser`) — **P=100.0%, R=80.0%, F1=88.9%** |
| **Tổng hệ thống** | `91.7% (22/24)` → **`95.8% (23/24)`** | — | — |

---

## 3. Phân tích 4 phát hiện quan trọng từ Tập Vòng 1

1. **Tác dụng thực sự của XREF & Entropy ở String Encryption:**
   - Khi sửa luôn lỗi giải mã đích nhảy thuận `tbnz`/`tbz` (vốn đọc nhầm bit-index `0` thành backward jump trên `hs_short_token`) và bổ sung kiểm tra **XREF từ hàm Loop-XOR tới vùng dữ liệu Entropy > 5.5**, toàn bộ các hàm XOR hợp pháp (`hc_clean_xor_stream`, `hs_buffer_checksum` trong chính `libheldout_string_obf.so`, `hc_protocol_parser`) đều bị loại khỏi danh sách `functions` (**0 FP mức hàm**).
   - Giới hạn trung thực được ghi nhận: hàm chuỗi siêu ngắn `< 16B` (`hs_short_token`) sau khi Clang `-O2` tối ưu thành lệnh SIMD thẳng (`ldr q1` + `eor v0.8b`) không tạo vòng lặp, nên detector dựa trên *Loop-XOR* có Recall mức hàm `3/4` trên file này (mức file vẫn `CONFIRMED` vì có 3 hàm chuỗi khác).
2. **False Positive của MBA trên mã hóa TEA sạch (`hc_clean_tea_rounds`):**
   Khi biên dịch `-O2`, vòng lặp 8 vòng TEA được unroll thành 1 basic block 116 lệnh chứa 33 phép dịch bit/XOR (`28.4% >= 25%`). Điều này cho thấy thống kê tỷ lệ lệnh không tách biệt được mã bitwise mật mã hợp pháp với MBA nhân tạo.
3. **Nâng cấp CFF từ `in-degree >= 6` lên Dominator Tree + Back-edge:**
   - Vòng `while` bọc `switch` 5 case (`hc_protocol_parser` sạch) tạo `in-degree = 6`, gây FP với heuristic cũ.
   - Sau nâng cấp **Iterative Dominator Tree + Back-edge (`>= 4`) + Dom Subtree (`>= 80%`)**: bản sạch chỉ có `back_edges = 1, dom = 77.8%` (`CLEAN`), còn bản CFF O-MVLL có `back_edges = 12, dom = 97.8%` (`CONFIRMED`). Độ chính xác mức file của CFF tăng từ `87.5%` → `100%` trên tập này *(tuy nhiên vì quy tắc được sửa dựa trên kết quả tập này, con số thực chứng độc lập phải xem ở Tập Vòng 2)*.
4. **False Negative lặp lại trên hàm quá nhỏ (`hc_tiny_gcd`):**
   Tương tự `cff_collatz_stepper` ở tập gốc, hàm `hc_tiny_gcd` sau CFF chỉ có `6` blocks, `1 back-edge` nên không vượt ngưỡng `>= 10 blocks`.

---

## 4. Giới hạn phương pháp luận & Kiểm chứng tiếp theo

1. **Cỡ mẫu còn nhỏ và cùng cấu hình build (`-O2`):** Việc dùng cùng một người viết mã nguồn test và chỉ dùng `-O2` dễ khiến ngưỡng trông tốt hơn thực tế khi đổi mức tối ưu compiler.
2. **Giải pháp đã triển khai ngay:**
   - Tạo **Tập Độc lập Vòng 2 (`output_v2_blind/`)** với 17 hàm hoàn toàn mới (parser FSM, CRC32, TLV, Feistel, RLE) và **Ma trận đa cấu hình build (`output_matrix/`: `-O0/-O1/-O3`, `ArithmeticOpt(1,2)`)** trong báo cáo `benchmark_lab/reports/v2_blind_and_cross_engine_report.md`.
   - Đối chiếu trực tiếp PyGhidra Headless (`run_all_detectors.py`) vs `scanner.py` (Capstone) qua `compare_ghidra_vs_scanner.py`.
