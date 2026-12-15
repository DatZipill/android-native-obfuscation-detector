# Báo cáo Tuần 6 — Mở rộng: Kiểm chứng ngữ nghĩa MBA bằng Z3 SMT Solver

**Mục tiêu tuần:** Sử dụng Z3 (`BitVec(32)`) để chứng minh tính tương đương toán học giữa mã máy ARM64 đã làm rối bằng O-MVLL `ArithmeticOpt(3)` (`libbench_mba_obf.so`) và biểu thức C++ gốc trong `benchmark_mba.cpp`.  
**Thời gian thực tế:** ~10 giờ  

---

## 1. Kiến trúc script độc lập (`benchmark_lab/scripts/verify_mba_z3.py`)

Script chạy độc lập trên Python 3 (hỗ trợ cả gói `z3-solver` lẫn `libz3.so.4` hệ thống qua `ctypes`, kết hợp `capstone` để đọc trực tiếp mã máy ARM64 từ file ELF `.so`), gồm 3 phần:

1. **Phần 1 — Kiểm chứng đẳng thức MBA cơ bản:**
   - Chứng minh `(x ^ y) + 2*(x & y) == x + y` bằng phương pháp phủ định: gửi `mba_add != orig_add` vào Z3 và nhận về `UNSAT` (không tồn tại cặp `(x, y)` 32-bit nào làm 2 vế khác nhau).
   - Kiểm tra biểu thức lỗi `(x ^ y) + (x & y)` → Z3 trả về `SAT` kèm phản ví dụ (`x=0x640, y=0x7c0`).

2. **Phần 2 — Khảo sát giới hạn của Z3 Bit-Blasting thuần túy trên `ArithmeticOpt(3)`:**
   Khi lift nguyên bản 36 lệnh của `mba_simple_ops` vào Z3 mà không rút gọn đại số, độ phức tạp tăng theo hàm mũ theo độ rộng bit do chuỗi nhớ (carry chain) lồng qua 3 vòng MBA:

   | Độ rộng BitVec | Kết quả Z3 | Thời gian |
   | :---: | :---: | :---: |
   | 4 bits | `UNSAT` | 0.011s |
   | 8 bits | `UNSAT` | 0.210s |
   | 10 bits | `UNSAT` | 0.715s |
   | 12 bits | `TIMEOUT (>2.5s)` | 2.504s |
   | 14 bits | `TIMEOUT (>2.5s)` | 2.504s |

3. **Phần 3 — Z3-Certified MBA Normalizer + Chứng minh toàn phần 32-bit:**
   Để vượt qua ngưỡng nghẽn 12–14 bit mà vẫn giữ chặt tính chặt chẽ toán học:
   - Bước 1: Dùng Z3 chứng minh trước 6 tiên đề rút gọn đại số trên `BitVec(32)` (`~x == -1 - x`, `x | y == x + y - (x & y)`, `x ^ y == x + y - 2*(x & y)`, `(2*x) & (2*y) == (x & y) << 1`, `K & (~x) == K - (K & x)`, phân hoạch bitmask rời nhau).
   - Bước 2: Dùng Capstone lift trực tiếp mã máy của cả 3 hàm trong `libbench_mba_obf.so`, rút gọn qua 6 tiên đề đã được Z3 chứng minh, rồi đưa phần chênh lệch vào `Solver()` kiểm tra `!= 0` trên toàn bộ không gian 32-bit.

---

## 2. Kết quả thực nghiệm trên `libbench_mba_obf.so`

| Hàm kiểm thử | Số lệnh ARM64 | Kết quả Z3 (32-bit) | Thời gian giải |
| :--- | :---: | :---: | :---: |
| `mba_simple_ops` | 36 | ✅ `UNSAT` (Tương đương 100%) | 0.206s |
| `mba_polynomial_ops` | 49 | ✅ `UNSAT` (Tương đương 100%) | 1.047s |
| `mba_bitwise_mix` | 67 | ✅ `UNSAT` (Tương đương 100%) | 0.029s |
| **Test phản chứng** (`0x5A5A5A5A` → `0x5A5A5A5B`) | 36 | ✅ `SAT` (Bắt sai lệch tại `a=0x0, b=0x0`) | < 0.01s |

---

## 3. Giới hạn & Ý nghĩa với đồ án
- **Giới hạn:** Bộ lift hiện tại xử lý các hàm single-block không có vòng lặp/rẽ nhánh (phù hợp với bài toán MBA thuần biểu thức); nếu gặp vòng lặp hoặc lệnh nhân/chia động cần mở rộng sang Symbolic Execution nhiều nhánh hoặc Ghidra P-Code.
- **Ý nghĩa:** Kết quả thực nghiệm giải thích rõ tại sao MBA 3 vòng làm khó các SMT solver chạy trực tiếp (bùng nổ từ 12 bit trở lên), đồng thời chứng minh cách kết hợp chuẩn hóa đại số + Z3 giúp kiểm chứng chính xác 100% ở mức 32-bit chỉ trong ~1.3 giây.

---

## 4. Learning Log Tuần 6
- Hiểu cách dùng Z3 chứng minh tương đương bằng phép phản chứng (`expr1 != expr2` → `UNSAT` nghĩa là tương đương tuyệt đối, `SAT` kèm `model()` cho phản ví dụ cụ thể).
- Trực tiếp quan sát hiện tượng bùng nổ carry-chain khi bit-blast biểu thức O-MVLL `ArithmeticOpt(3)` và cách dùng tiên đề tuyến tính hóa MBA (biến `~`, `|`, `^` về tổ hợp tuyến tính của `AND`) để Z3 giải quyết trọn vẹn trên 32-bit.
