# Báo cáo Tuần 5 — Runner Tổng Hợp & Đánh Giá Định Lượng Toàn Bộ Benchmark

**Mục tiêu tuần:** Gộp cả 3 detector (String Encryption, MBA, CFF) thành một công cụ chạy tự động (`run_all_detectors.py`), xuất báo cáo Text + JSON và đo độ chính xác định lượng trên toàn bộ 6 file `.so` benchmark.  
**Thời gian thực tế:** ~10 giờ  

---

## 1. Kiến trúc Runner tổng hợp (`benchmark_lab/scripts/run_all_detectors.py`)

Script chạy cả 3 module phân tích trên cùng 1 lần nạp `currentProgram` trong Ghidra:
1. **String Encryption (`detect_string_encryption`):** Quét Max Entropy 64B trên `.rodata`, `.data`, `.data.rel.ro` (`> 5.5`) kết hợp tìm vòng lặp Loop-XOR (`eor`/`xor` + `ldrb`/`strb`).
2. **MBA (`detect_mba`):** Duyệt Basic Block qua `BasicBlockModel`, kiểm tra `total_insns >= 15` và `logic_ratio >= 25%`.
3. **CFF (`detect_cff`):** Duyệt Basic Block qua `BasicBlockModel`, kiểm tra hàm `>= 10` blocks và có block với `in-degree >= 6` qua `getSources()`.
4. **Đầu ra:** In bảng tóm tắt ra console và tự động lưu file JSON chi tiết (`benchmark_lab/reports/scan_<tên_program>.json`).

---

## 2. Bảng kết quả thực nghiệm trên toàn bộ 6 file Benchmark

| File `.so` | Max Entropy (64B) | String Enc | MBA | CFF | Ground Truth | Đánh giá |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `libbench_string_clean.so` | 4.9471 | 🟢 CLEAN (0) | 🟢 CLEAN (0) | 🟢 CLEAN (0) | Clean | ✅ Đúng |
| `libbench_string_obf.so` | **5.9062** | 🚨 **CONFIRMED (3)** | 🟢 CLEAN (0) | 🟢 CLEAN (0) | String Enc | ✅ Đúng |
| `libbench_mba_clean.so` | 0.5436 | 🟢 CLEAN (0) | 🟢 CLEAN (0) | 🟢 CLEAN (0) | Clean | ✅ Đúng |
| `libbench_mba_obf.so` | 1.0613 | 🟢 CLEAN (0) | 🚨 **CONFIRMED (3)** | 🟢 CLEAN (0) | MBA | ✅ Đúng |
| `libbench_cff_clean.so` | 1.0613 | 🟢 CLEAN (0) | 🟢 CLEAN (0) | 🟢 CLEAN (0) | Clean | ✅ Đúng |
| `libbench_cff_obf.so` | 0.5436 | 🟢 CLEAN (0) | 🟢 CLEAN (0) | 🚨 **CONFIRMED (2)** | CFF | ✅ Đúng |

---

## 3. Độ chính xác định lượng (Metrics)

### 3.1. Độ chính xác ở mức File (Binary-level)
- **String Encryption Detector:** **6 / 6 (100%)** — 0 FP, 0 FN.
- **MBA Detector:** **6 / 6 (100%)** — 0 FP, 0 FN.
- **CFF Detector:** **6 / 6 (100%)** — 0 FP, 0 FN.
- **Toàn hệ thống (18 lượt phán quyết):** **18 / 18 (100%)**.

### 3.2. Độ chính xác ở mức Hàm (Function-level trên nhóm Obfuscated)
- **String Encryption:** 3 / 3 hàm (100%).
- **MBA:** 3 / 3 hàm (100%).
- **CFF:** 2 / 3 hàm (66.7%) — phát hiện `cff_state_machine` (`in-degree = 13`) và `cff_array_classifier` (`in-degree = 11`), bỏ sót `cff_collatz_stepper` (`in-degree = 3`).
- **Tổng mức hàm:** **8 / 9 hàm obfuscated (88.9%)**, **0 / 9 False Positive** trên các hàm clean.

---

## 4. Learning Log Tuần 5
- Việc chạy chéo cả 3 detector trên 6 file đối chứng chứng minh các ngưỡng đã chọn (`Entropy > 5.5`, `MBA >= 15 insns & >= 25%`, `CFF >= 10 blocks & in-degree >= 6`) **không gây nhiễu chéo** lẫn nhau (ví dụ: vòng lặp XOR của String Encryption không bị nhận nhầm thành MBA hay CFF).
- Ghi nhận 1 điểm cần lưu ý cho giai đoạn sau: khi gộp cả 3 pass trên cùng 1 file (`config_all.py`), CFF có thể chia nhỏ các block của vòng lặp XOR hoặc khối MBA, cần kiểm chứng thêm khi chạy thực tế trên bản build gộp.
