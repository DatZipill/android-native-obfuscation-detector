# Báo cáo Tuần 1 — Cài đặt O-MVLL & Xây dựng Bộ Benchmark

**Mục tiêu tuần:** Thiết lập môi trường O-MVLL với Android NDK r29, cấu hình 3 pass obfuscation (String Encryption, MBA, CFF) và biên dịch bộ thư viện `.so` đối chứng (`clean` vs `obf`).  
**Thời gian thực tế:** ~10 giờ  

---

## 1. Công việc đã hoàn thành

### 1.1. Thiết lập môi trường & Script build tự động
- Tích hợp plugin `OMVLL/omvll-ndk.so` cùng `Python-3.10.7` và Android NDK r29 (`29.0.14206865`, target `aarch64-linux-android30`).
- Viết script `benchmark_lab/build.sh` tự động biên dịch đồng thời bản gốc (`-O2 -shared -fPIC`) và bản làm rối (`-fpass-plugin`) cho cả 3 kỹ thuật.

### 1.2. Mã nguồn Benchmark (`benchmark_lab/src/`)
| File nguồn | Số hàm | Các hàm mẫu | Kỹ thuật mục tiêu |
| :--- | :---: | :--- | :--- |
| `benchmark_string.cpp` | 3 | `check_license_key`, `get_database_url`, `format_alert_message` | String Encryption |
| `benchmark_mba.cpp` | 3 | `mba_simple_ops`, `mba_polynomial_ops`, `mba_bitwise_mix` | MBA (Arithmetic) |
| `benchmark_cff.cpp` | 3 | `cff_state_machine`, `cff_collatz_stepper`, `cff_array_classifier` | Control Flow Flattening |

### 1.3. Cấu hình O-MVLL (`benchmark_lab/config/`)
- `config_string.py`: Kích hoạt `obfuscate_string` với `omvll.StringEncOptLocal()`.
- `config_mba.py`: Kích hoạt `obfuscate_arithmetic` với `omvll.ArithmeticOpt(3)` (3 rounds).
- `config_cff.py`: Kích hoạt `flatten_cfg` với `omvll.ControlFlowFlatteningOpt(True)`.
- `config_all.py`: Cấu hình gộp cả 3 pass trên cùng một binary (chuẩn bị cho giai đoạn kiểm thử tổng hợp).

---

## 2. Kết quả biên dịch (`benchmark_lab/output/`)

| Kỹ thuật | Bản Clean | Bản Obfuscated | Ghi chú |
| :--- | :---: | :---: | :--- |
| **String Encryption** | `libbench_string_clean.so` (6.2K) | `libbench_string_obf.so` (8.0K) | Kích thước tăng do thêm logic giải mã chuỗi |
| **MBA (Arithmetic)** | `libbench_mba_clean.so` (5.4K) | `libbench_mba_obf.so` (5.9K) | Biểu thức số học được mở rộng qua 3 rounds |
| **CFF** | `libbench_cff_clean.so` (5.7K) | `libbench_cff_obf.so` (7.6K) | Tăng kích thước do thêm dispatcher và biến trạng thái |

Đã tạo Ghidra Project tại `benchmark_lab/GhidraProject/OMVLLAnalysis.gpr` để phục vụ phân tích trực quan và viết script detector cho các tuần tiếp theo.

---

## 3. Learning Log Tuần 1
- Hiểu cách tích hợp O-MVLL như một LLVM pass plugin vào Clang của Android NDK r29 thông qua `OMVLL_CONFIG` và `PYTHONHOME`/`PYTHONPATH`.
- Nắm được các hook Python chính của O-MVLL (`obfuscate_string`, `obfuscate_arithmetic`, `flatten_cfg`) và cách tách riêng từng pass để tạo ground truth sạch cho việc đánh giá detector.
