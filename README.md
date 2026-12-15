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

## 3. Kết quả thực nghiệm (Đối chiếu Tập hiệu chỉnh gốc vs Tập Held-out)

Để tránh đánh giá thiên lệch (*overfitting*) trên cùng tập dữ liệu dùng để chọn ngưỡng, hệ thống được đo tách biệt trên **Tập hiệu chỉnh gốc** (6 file `.so`, 9 hàm) và **Tập Held-out độc lập** (8 file `.so`, 18 hàm mới đa dạng phong cách + code sạch khó):

| Detector | Tập hiệu chỉnh gốc (6 files, 9 hàm) | Tập Held-out độc lập (8 files, 18 hàm mới) |
| :--- | :--- | :--- |
| **String Encryption** | File: **P=100%, R=100%, F1=100%**<br>Hàm: P=100%, R=100%, F1=100% | File: **P=100%, R=100%, F1=100%**<br>Hàm chuỗi: 4/4 (100% Recall; 1 hàm checksum `ldrb+eor` cùng file) |
| **MBA (Arithmetic)** | File: **P=100%, R=100%, F1=100%**<br>Hàm: P=100%, R=100%, F1=100% | File: P=66.7%, R=100%, F1=80.0%<br>Hàm: **P=83.3%, R=100%, F1=90.9%** (1 FP: `hc_clean_tea_rounds`) |
| **CFF (Dominator)** | File: **P=100%, R=100%, F1=100%**<br>Hàm: P=100%, R=66.7%, F1=80.0% (sót `cff_collatz_stepper`) | File: **P=100%, R=100%, F1=100%** *(trước khi nâng cấp: 87.5%, 1 FP)*<br>Hàm: **P=100%, R=80.0%, F1=88.9%** (0 FP, sót `hc_tiny_gcd`) |

### Giới hạn phạm vi & Hướng mở rộng
* **Cỡ mẫu còn nhỏ (27 hàm tổng cộng trên 14 file `.so`):** Các chỉ số `%` mang tính kiểm chứng nguyên mẫu (*proof-of-concept*), chưa mang ý nghĩa thống kê đại diện cho toàn bộ ứng dụng Android ngoài thực tế.
* **Phụ thuộc O-MVLL:** Các ngưỡng hiện tại (`Entropy > 5.5`, `MBA >= 15 insns & >= 25%`, `CFF >= 10 blks, back-edges >= 4, dom >= 80%`) mới được kiểm chứng trên **O-MVLL v1.11.1** (`StringEncOptLocal`, `ArithmeticOpt(3)`, `ControlFlowFlatteningOpt(True)`); chưa đảm bảo tổng quát trực tiếp sang obfuscator khác (Hikari, Tigress, hoặc công cụ thương mại) mà không hiệu chỉnh lại.
* **Hướng mở rộng cho hàm nhỏ & lọc False Positive:** Ngưỡng cố định `blocks >= 10` bỏ sót hàm CFF ít nhánh (`cff_collatz_stepper`, `hc_tiny_gcd`). Hướng cải thiện tiềm năng là dùng ngưỡng thích ứng theo kích thước hàm kết hợp tín hiệu hành vi biến trạng thái, đồng thời tích hợp bước rút gọn + Z3 không cần mã nguồn gốc để tách biệt MBA với thuật toán mã hóa thật (như TEA).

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
