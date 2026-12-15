# Báo cáo Tuần 3 — MBA Detector (Phát hiện làm rối biểu thức số học)

**Mục tiêu tuần:** Hiểu cơ chế Mixed Boolean-Arithmetic (MBA), đối chiếu mã máy trước/sau khi O-MVLL áp dụng `ArithmeticOpt(3)`, và xây dựng công cụ phát hiện MBA dựa trên tỷ lệ lệnh logic trong từng Basic Block.  
**Thời gian thực tế:** ~10 giờ  

---

## 1. Kiến thức nền tảng & So sánh trước/sau O-MVLL

### 1.1. MBA (Mixed Boolean-Arithmetic) là gì?
MBA thay thế các phép toán số học đơn giản (`+`, `-`, `*`) bằng các đẳng thức trộn lẫn giữa phép toán số học và phép toán logic/bitwise (`AND`, `OR`, `XOR`, `NOT`, `shift`). Ví dụ kinh điển:
$$x + y = (x \oplus y) + 2 \cdot (x \land y)$$
Hoặc dạng mở rộng nhiều tầng với hằng số bù trừ, khiến decompiler sinh ra biểu thức dài dòng, khó đọc.

### 1.2. Đối chiếu thực tế trên ARM64 (`libbench_mba_clean.so` vs `libbench_mba_obf.so`)
Phân tích disassembly bằng `llvm-objdump` cho thấy 3 hàm mẫu đều phình to số lượng lệnh và tăng mạnh mật độ lệnh bitwise (`orr`, `eor`, `and`, `bic`, `orn`, `mvn`, `lsl`):

| Hàm benchmark | Bản Clean (lệnh logic / tổng) | Bản Obfuscated (lệnh logic / tổng) | Mức tăng kích thước |
| :--- | :---: | :---: | :---: |
| `mba_simple_ops` | 1 / 7 (**14.3%**) | 11 / 36 (**30.6%**) | 5.1x số lệnh |
| `mba_polynomial_ops` | 1 / 9 (**11.1%**) | 19 / 49 (**38.8%**) | 5.4x số lệnh |
| `mba_bitwise_mix` | 2 / 10 (**20.0%**) | 31 / 67 (**46.3%**) | 6.7x số lệnh |

---

## 2. Thiết kế Detector (`benchmark_lab/scripts/detect_mba.py`)

Sử dụng `BasicBlockModel` của Ghidra API để duyệt từng Basic Block trong mỗi hàm (bỏ qua thunk/external):
1. **Đếm tổng số lệnh** trong block (`total_insns`).
2. **Đếm số lệnh Logic/Bitwise/Shift** (`and`, `ands`, `orr`, `orn`, `eor`, `eon`, `bic`, `bics`, `mvn`, `tst`, `lsl`, `lsr`, `asr`, `ror` và tập tương đương trên x86/x64).
3. **Ngưỡng phân loại (2 điều kiện đồng thời):**
   - `total_insns >= 15` (loại bỏ các block ngắn 2–10 lệnh dễ gây tỷ lệ ảo).
   - `logic_insns / total_insns >= 0.25` (từ 25% trở lên là lệnh logic/bitwise).

---

## 3. Kết quả kiểm thử trên toàn bộ 6 file Benchmark

Kiểm chứng số liệu instruction & basic block qua `llvm-objdump` trên cả 6 file `.so` đối chứng:

| File kiểm thử | Số hàm bị gắn cờ MBA | Tỷ lệ cao nhất ghi nhận | Kết luận | Đánh giá |
| :--- | :---: | :---: | :---: | :---: |
| `libbench_mba_clean.so` | 0 / 3 | 20.0% (10 lệnh) | 🟢 CLEAN | Chuẩn xác |
| `libbench_mba_obf.so` | **3 / 3** | **46.3%** (67 lệnh) | 🚨 **MBA** | Bắt trọn 100% |
| `libbench_string_clean.so` | 0 / 3 | 0.0% (15 lệnh) | 🟢 CLEAN | Không False Positive |
| `libbench_string_obf.so` | 0 / 3 | 10.9% (46 lệnh) | 🟢 CLEAN | Không False Positive |
| `libbench_cff_clean.so` | 0 / 3 | 50.0% (nhưng chỉ 2 lệnh) | 🟢 CLEAN | Nhờ lọc `>= 15` lệnh |
| `libbench_cff_obf.so` | 0 / 3 | 28.6% (nhưng chỉ 7 lệnh) | 🟢 CLEAN | Nhờ lọc `>= 15` lệnh |

**Độ chính xác trên tập benchmark:** **6/6 file (100%)**, không có False Positive hay False Negative.

---

## 4. Giới hạn kỹ thuật (Limitations)
1. **Hàm mã hóa/băm hợp pháp (Crypto/Hash):** Các thuật toán như AES, SHA-256, CRC32 tự nhiên chứa nhiều lệnh XOR/AND/shift trong 1 basic block lớn, có thể gây dương tính giả nếu dùng ngưỡng thuần tỷ lệ.
2. **Biểu thức MBA quá ngắn:** Nếu chỉ làm rối 1 phép tính nhỏ (dưới 15 lệnh trong block) hoặc dùng `ArithmeticOpt(1)` (1 round), block có thể không đạt ngưỡng `MIN_BLOCK_INSNS = 15`.
3. **Chưa chứng minh tương đương ngữ nghĩa:** Detector hiện tại nhận diện dựa trên heuristic thống kê lệnh, chưa dùng SMT solver (như Z3) để kiểm chứng biểu thức có thực sự rút gọn được về phép toán gốc hay không.

---

## 5. Learning Log Tuần 3
- Hiểu bản chất O-MVLL `ArithmeticOpt(3)` biến đổi phép cộng/trừ thành chuỗi lệnh `eor`/`and`/`orr`/`bic`/`orn`/`mvn` xen kẽ `add`/`sub`/`neg`.
- Biết cách dùng `ghidra.program.model.block.BasicBlockModel` trong PyGhidra để lấy từng basic block và đếm instruction.
- Nhận ra tầm quan trọng của điều kiện kích thước block tối thiểu (`>= 15` lệnh): giúp loại bỏ hoàn toàn các ca dương tính giả ở `cff_clean` (`1/2 = 50%`) và `cff_obf` (`2/7 = 28.6%`).
