# Báo cáo Tuần 4 — CFF Detector (Phát hiện làm phẳng luồng điều khiển)

**Mục tiêu tuần:** Tự động hóa việc đo `in-degree` của các Basic Block trong Control Flow Graph (CFG) bằng `BasicBlockModel` và `getSources()`, thay thế việc đếm tay để phát hiện Dispatcher của kỹ thuật Control Flow Flattening (CFF).  
**Thời gian thực tế:** ~10 giờ  

---

## 1. Đặc trưng nhận diện CFF & Ngưỡng phân loại

Trong cấu trúc bình thường, các nhánh `if-else` hoặc vòng lặp có `in-degree` tại các điểm hội tụ thấp (thường 2–5). Khi O-MVLL áp dụng `ControlFlowFlatteningOpt(True)`, toàn bộ các khối lệnh bị bẻ phẳng thành nhiều block con và quay ngược về một **Dispatcher block** trung tâm, làm `in-degree` của block này tăng vọt.

Trong `benchmark_lab/scripts/detect_cff.py`:
- Dùng `BasicBlockModel(currentProgram)` lấy toàn bộ block trong hàm.
- Với mỗi block, gọi `bb.getSources(TaskMonitor.DUMMY)` để đếm số block nguồn nội bộ trỏ vào nó (`in-degree`).
- **Ngưỡng quyết định:**
  - `MIN_FUNC_BLOCKS = 10` (hàm có ít nhất 10 basic block).
  - `IN_DEGREE_THRESHOLD = 6` (lớn hơn `max_in = 5` của hàm `switch-case` sạch `cff_state_machine`).

---

## 2. Kết quả kiểm thử trên toàn bộ 6 file Benchmark

| File kiểm thử | Hàm bị gắn cờ CFF | Chi tiết `in-degree` cao nhất | Kết luận | Đánh giá |
| :--- | :---: | :--- | :---: | :--- |
| `libbench_cff_clean.so` | 0 / 3 | `cff_state_machine`: 15 blocks, `max_in = 5` | 🟢 CLEAN | Không False Positive |
| `libbench_cff_obf.so` | **2 / 3** | `cff_state_machine`: 31 blocks, **`max_in = 13`**<br>`cff_array_classifier`: 37 blocks, **`max_in = 11`** | 🚨 **CFF** | Bắt đúng Dispatcher |
| `libbench_mba_clean.so` | 0 / 3 | 1 block, `max_in = 0` | 🟢 CLEAN | Không False Positive |
| `libbench_mba_obf.so` | 0 / 3 | 1 block, `max_in = 0` | 🟢 CLEAN | Không False Positive |
| `libbench_string_clean.so` | 0 / 3 | `format_alert_message`: 4 blocks, `max_in = 2` | 🟢 CLEAN | Không False Positive |
| `libbench_string_obf.so` | 0 / 3 | `format_alert_message`: 19 blocks, `max_in = 3` | 🟢 CLEAN | Không False Positive |

**Độ chính xác mức file:** **6/6 file (100%)**.  
**Độ chính xác mức hàm trên bộ CFF:** **5/6 hàm** (bỏ sót 1 hàm nhỏ: `cff_collatz_stepper` trong `libbench_cff_obf.so`).

---

## 3. Phân tích ca False Negative (`cff_collatz_stepper`) & Giới hạn
- **Nguyên nhân bỏ sót `cff_collatz_stepper`:** Dù số block tăng từ 5 (clean) lên 19 (obf), hàm gốc chỉ có ít nhánh thực thi nên các nhánh sau khi làm phẳng không hội tụ đủ nhiều cạnh trực tiếp về 1 block duy nhất (`max_in = 3`).
- **Giới hạn:** Nếu hạ ngưỡng xuống `in-degree >= 3` thì sẽ bắt được `cff_collatz_stepper`, nhưng đồng thời gây dương tính giả trên `cff_collatz_stepper` bản clean (`max_in = 3`), `cff_array_classifier` bản clean (`max_in = 3`), và `libbench_string_obf.so` (`max_in = 3`). Vì vậy giữ ngưỡng `>= 6` là điểm cân bằng tối ưu để tránh False Positive trên switch-case thông thường.

---

## 4. Learning Log Tuần 4
- Nắm vững cách duyệt đồ thị CFG bằng `BasicBlockModel` và `CodeBlock.getSources()` trong PyGhidra.
- Hiểu rõ đánh đổi giữa Precision và Recall khi chọn ngưỡng `in-degree`: hàm `switch-case` sạch có thể đạt `in-degree = 5`, nên ngưỡng phát hiện CFF phải cao hơn mức này (`>= 6`).

---

## 5. Bản nâng cấp: Dominator Tree + Back-edge Ratio (Siết chặt False Positive)

Sau khi kiểm thử trên tập Held-out phát hiện `in-degree >= 6` vẫn có thể báo nhầm với hàm `while` bọc `switch` sạch (`hc_protocol_parser`), `detect_cff.py` được nâng cấp theo phương pháp chuẩn trình biên dịch (Tim Blazytko):
1. Dựng CFG gồm các block đi tới được từ `Entry` (lọc bỏ dead/trap blocks).
2. Tính **Dominator Set** bằng thuật toán Iterative Dataflow ($\text{Dom}[n] = \{n\} \cup \bigcap_{p \in \text{Pred}(n)} \text{Dom}[p]$).
3. Đếm **Back-edge thật** ($u \to h$ mà $h \in \text{Dom}[u]$) và **Độ bao phủ Dominator Subtree** (`dom_subtree / total_blocks`).
4. **Ngưỡng mới:** `Blocks >= 10`, `Back-edges >= 4`, và `Dom Subtree >= 80%`.

| Hàm mẫu | `in-degree` thô | Back-edges thật | Dom Subtree | Phân loại mới |
| :--- | :---: | :---: | :---: | :---: |
| `cff_state_machine` (Clean) | 5 | **1** | 73.3% (11/15) | 🟢 CLEAN |
| `cff_state_machine` (CFF Obf) | 10 | **9** | **96.4% (27/28)** | 🚨 **CFF** |
| `cff_array_classifier` (CFF Obf) | 10 | **9** | **97.2% (35/36)** | 🚨 **CFF** |
