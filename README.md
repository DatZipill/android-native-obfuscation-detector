# ARM64 Native Code Obfuscation Detector (O-MVLL + PyGhidra + Z3)

Đồ án **Project I** xây dựng hệ thống phân tích tĩnh phát hiện 3 kỹ thuật làm rối mã nguồn native Android ARM64 (`.so`): **String Encryption**, **Mixed Boolean-Arithmetic (MBA)** và **Control Flow Flattening (CFF)** — sử dụng **O-MVLL v1.11.1** + Android NDK r29 để tạo dữ liệu benchmark chuẩn hóa, đối chiếu song song **PyGhidra** (`run_all_detectors.py`) với **Capstone Fast Scanner** (`scanner.py`), và **Z3 SMT Solver** (kèm **Unicorn ARM64**) để kiểm chứng tương đương ngữ nghĩa biểu thức MBA.

---

## 1. Kiến trúc tổng thể & Giới hạn thực tế của 2 Engine

```text
[1. O-MVLL Benchmark Lab & Real APK/Libs]
    Gốc (6 .so) | Vòng 1 (8 .so) | V2 mô phỏng lỗi (8 .so) | Ma trận -O0..3 (14 .so)
          │
          ├────────────────────────────────────────────────┐
          ▼                                                ▼
[2A. PyGhidra Engine (Chính xác CFG)]           [2B. Fast Scanner (Web UI / CLI)]
  - detect_string.py (+ XREF)                     - app.py (aiohttp + Jinja2)
  - detect_mba.py                                 - scanner.py (ELF64 + Capstone)
  - detect_cff.py (Dominator + Back-edge)         - apk_extractor.py + scan_orchestrator.py
  (~10.8s/file nhỏ; timeout 300s trên 2MB)        (~18ms/file nhỏ; ~2.6s / 2998 hàm .dynsym)
          │                                                │
          └──────────────────────┬─────────────────────────┘
                                 ▼
                    [3. Z3 MBA Equivalence Verifier (verify_mba_z3.py)]
                      Capstone -> Chuẩn hóa 6 tiên đề -> Z3 BitVec(32) + Unicorn ARM64 CPU
```

> **Giới hạn quan trọng giữa 2 chế độ phân tích:** Toàn bộ số liệu benchmark hàng loạt & Web UI mặc định chạy qua **`scanner.py` (Capstone)**. Do Capstone giải mã tuyến tính và bỏ qua cạnh nhảy gián tiếp `br xN`, chế độ nhanh này **bỏ sót hàm trên mã chồng nhiều pass (`all_obf` vì inline jump-table cắt ngang disassembly)** và chỉ đọc được bảng `.dynsym` khi `.so` sản phẩm bị strip `.symtab` (`libapp.so`: `0` hàm). Trong khi đó **PyGhidra** dựng CFG chuẩn xác hơn nhưng chỉ khả thi trên thư viện nhỏ/vừa (`~10.8s`/file benchmark), chạm mốc **`timeout = 300s`** khi chạy trên thư viện lớn như `libconscrypt_jni.so` (`2.05 MB`).

---

## 2. Nguyên lý 3 Detector & Nguồn gốc Ngưỡng

| Thành phần | Phương pháp & Ngưỡng phát hiện | Nguồn gốc dữ liệu chọn ngưỡng | Script |
| :--- | :--- | :--- | :--- |
| **String Encryption (+ XREF)** | **(1)** Max Shannon Entropy (`64B`, bước `16B`) trên `.rodata`, `.data`, `.data.rel.ro` `> 5.5`;<br>**(2)** Hàm `Loop-XOR` (`eor`/`xor` + `ldrb`/`strb`);<br>**(3) XREF:** Có `adr`/`adrp+add`/`adrp+ldr` (hoặc Ghidra ref) trỏ vào vùng Entropy `> 5.5`. | `libbench_string_clean` (`4.95`) vs `libbench_string_obf` (`5.91`); XREF bổ sung sau FP trên `libconscrypt_jni.so`. | [`detect_string.py`](benchmark_lab/scripts/detect_string.py) |
| **MBA (Arithmetic)** | Trên mỗi Basic Block ARM64: `total_insns >= 15` **VÀ** `logic_insns / total_insns >= 25%` (`and/orr/eor/bic/mvn/lsl...`). | `>= 15` lọc block 2–7 lệnh ở `cff_clean` (50%) / `cff_obf` (28.6%); `>= 25%` tách `mba_clean` (`<= 20%`) với `mba_obf` (`30.6%–46.3%`). | [`detect_mba.py`](benchmark_lab/scripts/detect_mba.py) |
| **CFF (Flattening)** | Iterative **Dominator Tree** từ Entry reachable CFG: `blocks >= 10`, `back_edges >= 4` ($u \to h \mid h \in \text{Dom}[u]$) và `Dom Subtree >= 80%`. | Thay `in-degree >= 6` sau Vòng 1 dựa trên `switch` sạch (`1 back-edge`, `73%–78% dom`) vs O-MVLL CFF (`9–12 back-edges`, `96%–98% dom`). | [`detect_cff.py`](benchmark_lab/scripts/detect_cff.py) |

### Phạm vi đúng của Z3 Verifier (`verify_mba_z3.py`)
* **Vai trò:** Z3 **không phải bộ detector**; đây là bộ **kiểm chứng tương đương (Equivalence Verifier)** đối chiếu mã O-MVLL `ArithmeticOpt(3)` với biểu thức gốc C++ tự viết tay (`specs`) cho 3 hàm single-block không rẽ nhánh trong `libbench_mba_obf.so`.
* **Tại sao phải rút gọn đại số trước khi đưa vào Z3?** Bit-blasting trực tiếp `mba_simple_ops` chạm ngưỡng `TIMEOUT (> 2.5s)` từ `12-bit` (`2.524s`) và `14-bit` (`2.506s`).
* **Kiểm chứng bộ rút gọn độc lập bằng Unicorn ARM64:** 6 tiên đề `A1..A6` được chứng minh `UNSAT`, giải 32-bit trong `0.053s–0.965s`, bắt lỗi 1-bit `0x5A5A5A5A -> 0x5A5A5A5B` (`SAT`), kèm **`1000` test trên CPU ảo Unicorn ARM64** + `5000` fuzz samples/hàm và `1000` AST ngẫu nhiên đạt `100%` khớp `C++ gốc == Unicorn ARM64 == AST rút gọn`.

---

## 3. Kết quả Thực nghiệm Đầy đủ & Khoảng tin cậy Wilson 95%

### 3.1. Benchmark hiệu chỉnh, Vòng 1, Tập V2 (Ngưỡng khóa, Ca khó mô phỏng lỗi đã biết) & Ma trận

| Bộ dữ liệu | String (+ XREF) | MBA (Arithmetic) | CFF (Dominator Tree) | Tổng mức File [95% CI] |
| :--- | :--- | :--- | :--- | :---: |
| **1. Tập gốc (`output/`)**<br>*(6 files, 9 hàm, `-O2` — dùng chọn ngưỡng)* | File: `6/6 (100% [61.0–100%])`<br>Hàm: `3/3 (100% [43.9–100%])` | File: `6/6 (100% [61.0–100%])`<br>Hàm: `3/3 (100% [43.9–100%])` | File: `6/6 (100% [61.0–100%])`<br>Hàm: `2/3` (`R=66.7% [20.8–93.9%]`) | **`18/18` (`100%`)**<br>`[82.4%–100%]` |
| **2. Vòng 1 (`output_heldout/`)**<br>*(8 files, 18 hàm — **đã dùng để chỉnh CFF & XREF**)* | File: `8/8 (100% [67.6–100%])`<br>Hàm: `3/4` (`75% [30.1–95.4%]`), **0 FP** | File: `7/8 (87.5% [52.9–97.8%])`<br>Hàm: `P=83.3%`, `R=100% [56.6–100%]` *(FP: TEA)* | File: `8/8 (100% [67.6–100%])` *(trước: 87.5%)*<br>Hàm: `P=100%`, `R=80.0% [37.6–96.4%]` *(miss `hc_tiny_gcd`)* | **`23/24` (`95.8%`)**<br>`[79.8%–99.3%]` |
| **3. V2 (`output_v2_blind/`)**<br>*(8 files, 17 hàm, `-O2` — **ngưỡng khóa, mô phỏng các lỗi đã biết**)* | File: `8/8 (100% [67.6–100%])`<br>Hàm: `4/4` (`R=100% [51.0–100%]`) | File: `7/8 (87.5% [52.9–97.8%])`<br>Hàm: `4/4` (`P=80%`, `R=100% [51.0–100%]`, FP: `v2_crc32`) | File: `8/8 (100% [67.6–100%])`<br>Hàm: `4/4` (`R=100% [51.0–100%]`) *(chặn FSM 7-state)* | **`23/24` (`95.8%`)**<br>`[79.8%–99.3%]` |
| **4. Ma trận (`output_matrix/`)**<br>*(14 files: `-O0/-O1/-O3`, `Opt 1/2`)* | `-O0`/`-O1`: `4/4` hàm<br>`-O3`: `3/4` (+FP MBA) | `-O3` **báo nhầm Clean & String**<br>`Opt(1)`: **`1/4`** hàm (`25%`) | `-O1`/`-O3`: `4/4`<br>❌ **`-O0 CFF` sót `0/4`** *(cả Ghidra lẫn Capstone)* | **`11/14` (`78.6%`)**<br>`[52.4%–92.4%]` |

### 3.2. Kiểm thử Thực tế Ngoài Benchmark (Đo Specificity — Chưa đo Recall CFF thực)

> Trên **AntennaPod**, thư viện `libconscrypt_jni.so` là dữ liệu gốc đã dẫn tới ý tưởng XREF. Để kiểm chứng XREF **độc lập hoàn toàn**, tôi chạy nguyên trạng detector (không sửa code) lên **`libz_real.so`** (đóng gói từ `libz.a` trong Android NDK r29) và APK **`split_config.arm64_v8a.apk`**:

| Thư viện / APK sạch | Quy mô | String Enc (Trước → Sau XREF) | MBA | CFF (Dominator) | Kết luận mức File *(Truth=CLEAN)* |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **AntennaPod: `libconscrypt_jni.so`** *(dữ liệu dẫn tới XREF; PyGhidra timeout 300s)* | `2.05 MB` (`2998` hàm) | `43 → 2 / 2998` (`99.93%` Spec hàm, giảm 95.3% FP; còn `CTR_DRBG_init`, `ED25519_verify`) | `33 / 2998` (`98.90%`) | `0 / 2998` (`100.00%`) | CFF **CLEAN** đúng;<br>❌ String & MBA **CONFIRMED sai** |
| **Độc lập: `libz_real.so`** *(NDK `zlib` — chưa từng xem code trước khi đo)* | `281.6 KB` (`132` hàm) | `8 → 1 / 132` (`99.24%` Spec hàm; còn `crc32_z` tra bảng `.rodata`) | `6 / 132` (`95.45%`) | ❌ **`3 / 132`** (`deflate_fast`, `deflate_slow`, `inflateBack`) | ❌ **Cả 3 detector đều CONFIRMED sai** *(phát hiện FP CFF trên trình giải nén lớn)* |
| **Độc lập: `split_config.arm64_v8a.apk`** *(`libapp`, `libbarhopper_v3`, `libflutter`, `libimage_processing`)* | `0–44` hàm `.dynsym` *(bị strip `.symtab`)* | `SUSPICIOUS(0)` *(3 file `Max H=6.0`, 0 Loop-XOR)*; `CLEAN(0)` (`libimage_processing`) | `0` (`CLEAN`) | `0` (`CLEAN`) | Minh họa điểm mù `.dynsym` scanner trên binary strip `.symtab` |

### 3.3. Đối chiếu PyGhidra Headless vs `scanner.py` (`compare_ghidra_vs_scanner.py`)
* Trên **23 file `.so`** (`6` Gốc + `8` Vòng 1 + `8` V2 + `-O0 CFF`):
  * **Khớp phán quyết mức file (`detected`):** **`69 / 69` (`100.0%` `[94.7–100%]`)**.
  * **Khớp chính xác tập hàm flagged:** **`63 / 69` (`91.3%` `[82.3–96.0%]`)** — khớp tuyệt đối `20/20` file đơn kỹ thuật, chỉ khác trên 2 file `all_obf` do Capstone dừng sớm ở jump-table inline.

---

## 4. Hướng dẫn chạy & Bộ `pytest` (`tests/`)

```bash
pip install -r requirements.txt
pytest -v   # 15 tests: đồng bộ ngưỡng, ranh giới đơn vị (CFG/MBA/XREF), Unicorn ARM64, benchmark & Web UI
```

```bash
# Đánh giá Vòng 1, V2 + Ma trận cấu hình (kèm khoảng tin cậy Wilson 95%)
python3 benchmark_lab/scripts/eval_heldout.py
python3 benchmark_lab/scripts/eval_v2_and_matrix.py

# Kiểm chứng Z3 32-bit + Unicorn ARM64 CPU (1000 inputs/hàm) + Differential Fuzzing
python3 benchmark_lab/scripts/verify_mba_z3.py

# Quét APK thực tế hoặc chạy Web UI demo
python3 benchmark_lab/scripts/scan_apk.py /duong/dan/toi/app.apk --assume-clean
PORT=8888 python3 benchmark_lab/web/app.py

# Đóng gói bản nộp .zip sạch (loại OMVLL, file tạm, Ghidra DB)
bash benchmark_lab/make_clean_submission_zip.sh
```

> Lưu ý build lại `.so`: `build.sh`, `build_heldout.sh` và `build_v2_and_matrix.sh` đọc biến `ANDROID_NDK_HOME` (có fallback mặc định về đường dẫn cục bộ trên máy phát triển) và yêu cầu `OMVLL/omvll-ndk.so` + `OMVLL/Python-3.10.7`.
