# ARM64 Native Code Obfuscation Detector (O-MVLL + PyGhidra + Z3)

Đồ án **Project I** xây dựng hệ thống phát hiện 3 kỹ thuật làm rối mã nguồn phổ biến trên thư viện native Android ARM64 (`.so`): **String Encryption**, **Mixed Boolean-Arithmetic (MBA)** và **Control Flow Flattening (CFF)** — sử dụng **O-MVLL** để tạo dữ liệu benchmark chuẩn, **PyGhidra** và **Capstone** để phân tích tĩnh, cùng **Z3 SMT Solver** để kiểm chứng ngữ nghĩa biểu thức MBA.

---

## 1. Kiến trúc tổng thể

```text
[1. O-MVLL Benchmark Lab]
    C++ Sources (27 hàm: 9 thiết kế + 18 held-out) + O-MVLL LLVM Pass + NDK r29
          │  (build.sh / build_heldout.sh)
          ▼
    14 file ELF64 ARM64 .so (output/ & output_heldout/)
          │
          ├──────────────────────────────────────────┐
          ▼                                          ▼
[2. PyGhidra Detectors]                    [4. Web UI Demo]
  - detect_string.py                         - app.py (aiohttp + Jinja2)
  - detect_mba.py                            - scanner.py (ELF64 + Capstone)
  - detect_cff.py (Dominator + Back-edge)    - index.html (Chart Entropy + Bảng)
  - run_all_detectors.py -> JSON                     │
          │                                          │
          └──────────────────┬───────────────────────┘
                             ▼
                [3. Z3 MBA Verifier (verify_mba_z3.py)]
                  Capstone -> Chuẩn hóa đại số (6 tiên đề) -> Z3 Solver (32-bit)
```

---

## 2. Nguyên lý 3 Detector & Z3 Verifier

| Thành phần | Phương pháp & Ngưỡng phát hiện | Script |
| :--- | :--- | :--- |
| **String Encryption** | Mô hình 2 tín hiệu: (1) Max Shannon Entropy cửa sổ 64B trên `.rodata`/`.data`/`.data.rel.ro` `> 5.5` bit/byte; (2) Phát hiện vòng lặp chứa đồng thời `eor`/`xor` và `ldrb`/`strb`. | `benchmark_lab/scripts/detect_string.py` |
| **MBA (Arithmetic)** | Đếm tỷ lệ lệnh logic/bitwise/shift trên từng Basic Block. Gắn cờ khi `total_insns >= 15` và `logic_ratio >= 25%`. | `benchmark_lab/scripts/detect_mba.py` |
| **CFF (Flattening)** | Dựng đồ thị CFG reachable từ Entry, tính **Dominator Tree** (Iterative Dataflow). Gắn cờ khi `blocks >= 10`, `back_edges >= 4` ($u \to h$ với $h \in \text{Dom}[u]$) và `Dom Subtree >= 80%`. | `benchmark_lab/scripts/detect_cff.py` |
| **Z3 MBA Verifier** | Dùng Z3 chứng minh 6 tiên đề đại số, lift trực tiếp mã máy ARM64 qua Capstone, rút gọn MBA và chứng minh `UNSAT` (tương đương 100% trên 32-bit) chỉ trong `~0.03s–1.05s`. | `benchmark_lab/scripts/verify_mba_z3.py` |

---

## 3. Kết quả thực nghiệm

* **Tập benchmark gốc (`benchmark_lab/output/`, 6 file `.so`, 9 hàm):**
  * Độ chính xác mức file: **18/18 lượt phán quyết (100%)**, không nhiễu chéo giữa 3 detector.
  * Độ chính xác mức hàm: **8/9 hàm làm rối** (bỏ sót hàm nhỏ `cff_collatz_stepper`), **0 False Positive** trên hàm sạch.
* **Tập kiểm thử độc lập Held-out (`benchmark_lab/output_heldout/`, 8 file `.so`, 18 hàm mới đa dạng phong cách + Adversarial Clean):**
  * Độ chính xác mức file: **23/24 (95.8%)** — **String Encryption 100% (8/8)**, **CFF 100% (8/8, 0 FP)**, **MBA 87.5% (7/8)**.
  * Chỉ ra trung thực 2 giới hạn thực tế: False Positive của MBA thuần thống kê trên hàm mã hóa TEA sạch (`hc_clean_tea_rounds`) và False Negative của CFF trên hàm quá nhỏ (`hc_tiny_gcd`, 6 blocks).

---

## 4. Cấu trúc thư mục

```text
.
├── ProjectPlan.md                  # Lộ trình triển khai dự án
├── requirements.txt                # Thư viện Python cho Web UI & Z3 script
└── benchmark_lab/
    ├── build.sh                    # Biên dịch 6 file .so gốc bằng NDK + O-MVLL
    ├── build_heldout.sh            # Biên dịch 8 file .so tập Held-out
    ├── config/                     # Cấu hình O-MVLL (string, mba, cff, all)
    ├── src/                        # Mã nguồn C++ benchmark gốc & held-out
    ├── output/                     # 6 file .so benchmark gốc (clean vs obf)
    ├── output_heldout/             # 8 file .so held-out (có bản chồng 3 pass)
    ├── scripts/                    # Các script PyGhidra, eval_heldout.py, verify_mba_z3.py
    ├── reports/                    # Báo cáo từng tuần (week1..6_report.md, heldout_report.md)
    └── web/                        # Web UI demo (app.py, scanner.py, templates/index.html)
```

---

## 5. Hướng dẫn chạy nhanh

Các file `.so` mẫu đã được biên dịch sẵn trong `benchmark_lab/output/` và `benchmark_lab/output_heldout/`, có thể chạy đánh giá ngay mà không cần cài lại Android NDK hay O-MVLL:

### Cài đặt thư viện Python
```bash
pip install -r requirements.txt
```
*(Nếu chạy trên Ubuntu đã cài `libz3-4` qua `apt`, `verify_mba_z3.py` có sẵn cơ chế fallback qua `libz3.so.4` bằng `ctypes` ngay cả khi không cài `z3-solver`.)*

### 1. Chạy Web UI Demo
```bash
PORT=8888 python3 benchmark_lab/web/app.py
```
Mở trình duyệt tại `http://localhost:8888` để chọn nhanh mẫu `.so` hoặc upload file `.so` ARM64, xem biểu đồ Shannon Entropy, bảng MBA/CFF (Back-edges & Dom Subtree) và chạy kiểm chứng Z3.

### 2. Chạy đánh giá tập Held-out
```bash
python3 benchmark_lab/scripts/eval_heldout.py
```

### 3. Chạy kiểm chứng Z3 độc lập (Tuần 6)
```bash
python3 benchmark_lab/scripts/verify_mba_z3.py
```

### 4. Chạy các script PyGhidra trong Ghidra
Mở file `.so` bằng Ghidra (hỗ trợ PyGhidra / Script Manager) và chạy `benchmark_lab/scripts/run_all_detectors.py` hoặc từng detector riêng (`detect_string.py`, `detect_mba.py`, `detect_cff.py`).

### 5. (Tùy chọn) Tự biên dịch lại `.so` bằng O-MVLL
Tải [O-MVLL v1.11.1](https://obfuscator.re/omvll/) đặt vào thư mục `OMVLL/` (`omvll-ndk.so` và `Python-3.10.7`), thiết lập `ANDROID_NDK_HOME` tới Android NDK r29, sau đó chạy:
```bash
bash benchmark_lab/build.sh
bash benchmark_lab/build_heldout.sh
```
