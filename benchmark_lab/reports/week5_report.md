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

## 3. Độ chính xác định lượng (Tập hiệu chỉnh gốc: 6 file `.so`, 9 hàm)

> **Lưu ý phương pháp luận:** Bộ 6 file trong `benchmark_lab/output/` là **tập hiệu chỉnh (development set)** dùng để quan sát đặc trưng và chọn ngưỡng, do đó chỉ dùng để đánh giá độ khớp ban đầu và cần đối chiếu thêm với tập độc lập (`heldout_report.md`) để kiểm tra overfitting.

### 3.1. Tách riêng Precision / Recall / F1 cho từng Detector

| Detector | Mức File (6 files) | Mức Hàm (trên cặp Clean vs Obf tương ứng) |
| :--- | :---: | :---: |
| **String Encryption** | Acc=100.0% (6/6) \| **P=100.0%, R=100.0%, F1=100.0%** | TP=3/3, FP=0/3 \| **P=100.0%, R=100.0%, F1=100.0%** |
| **MBA** | Acc=100.0% (6/6) \| **P=100.0%, R=100.0%, F1=100.0%** | TP=3/3, FP=0/3 \| **P=100.0%, R=100.0%, F1=100.0%** |
| **CFF** | Acc=100.0% (6/6) \| **P=100.0%, R=100.0%, F1=100.0%** | TP=2/3, FP=0/3 \| **P=100.0%, R=66.7%, F1=80.0%** |

* Chi tiết ca sót ở CFF mức hàm: `cff_collatz_stepper` (do ít nhánh nên không đạt ngưỡng dispatcher), còn lại `cff_state_machine` (`in-degree = 13`) và `cff_array_classifier` (`in-degree = 11`) đều được bắt chính xác. Không có dương tính giả (0/9 FP) trên các hàm sạch.

---

## 4. Learning Log Tuần 5
- Việc chạy chéo cả 3 detector trên 6 file đối chứng cho thấy các ngưỡng đang dùng không gây nhiễu chéo lẫn nhau trên tập thiết kế, nhưng cần tập kiểm thử độc lập (Held-out) với nhiều phong cách code hơn để tránh đánh giá quá lạc quan (overfitting).
- Ghi nhận 1 điểm cần lưu ý cho giai đoạn sau: khi gộp cả 3 pass trên cùng 1 file (`config_all.py`), CFF có thể chia nhỏ các block của vòng lặp XOR hoặc khối MBA, cần kiểm chứng thêm khi chạy thực tế trên bản build gộp.
