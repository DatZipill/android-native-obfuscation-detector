# Kế hoạch 7 tuần — Bộ 3 Detector Obfuscation (dùng O-MVLL)

*10h/tuần, \~70h tổng — String Encryption, MBA, CFF*

So với bản 8 tuần trước, tuần này gộp gọn hơn vì dùng O-MVLL cho cả 3 loại obfuscation (không cần tự tay viết XOR encrypt nữa), tiết kiệm được 1 tuần.

## Tuần 1 (10h) — Cài đặt & sử dụng O-MVLL cho cả 3 loại obfuscation

| Giờ | Việc |
| --- | --- |
| 1-2h | Xác nhận lại O-MVLL build chạy ổn với NDK r29 (đã làm trước đó) — build thử lại từ đầu 1 lần để chắc môi trường sạch, không lỗi linh tinh. |
| 2h | Mở docs chính thức `obfuscator.re/omvll`, đọc mục Passes (Arithmetic, StringEncryption, ControlFlowFlattening), xác nhận đúng tên hook Python cho từng pass (đặc biệt là Arithmetic/MBA). |
| 2h | Thêm/rà lại các hàm benchmark cần thiết: 1 hàm phép toán đơn giản (cho MBA), xác nhận hàm nào dùng string literal (cho String Encryption), hàm nào dùng cho CFF (đã có). |
| 2-3h | Viết file `omvll_config.py` bật đủ 3 hook: `flatten_cfg`, `obfuscate_string`, hook Arithmetic — build ra 3 bản .so riêng biệt (hoặc 1 bản gộp cả 3 nếu muốn, nhưng tách riêng dễ test hơn). |
| 1-2h | Mở từng bản bằng Ghidra, decompile nhanh để xác nhận pass đã áp dụng đúng (thấy pattern loop XOR cho string, thấy expression dài cho MBA, thấy dispatcher cho CFF). |

**Done-criteria:** Có 3 (hoặc nhiều) bản .so build từ O-MVLL, xác nhận bằng mắt từng pass đã áp dụng đúng.

## Tuần 2 (10h) — String Encryption Detector

| Giờ | Việc |
| --- | --- |
| 2h | Học Ghidra Flat API: duyệt `Data`/`MemoryBlock` trong file .so. |
| 2h | Viết hàm tính Shannon entropy cho 1 đoạn byte (tự code, \~10 dòng). |
| 1h | Chạy entropy trên bản string-encrypted vs bản normal, ghi số liệu. |
| 3h | Viết script tìm hàm có pattern loop + XOR theo byte (đọc instruction qua Ghidra API). |
| 2h | Kết hợp 2 tín hiệu (entropy cao + pattern loop-XOR) → logic phân loại, test trên benchmark, ghi mini report. |

**Done-criteria:** String Encryption Detector chạy được, có báo cáo mini.

## Tuần 3 (10h) — MBA Detector

| Giờ | Việc |
| --- | --- |
| 2h | Đọc 1-2 bài giải thích MBA cơ bản, tự ghi chú bằng lời mình. |
| 2h | Decompile hàm MBA (bản build từ O-MVLL tuần 1), so sánh pseudo-code trước/sau, note khác biệt. |
| 2h | Học lấy danh sách instruction trong 1 basic block qua Ghidra API. |
| 2h | Viết script đếm tỷ lệ (instruction logic: AND/OR/XOR/NOT/shift) / tổng instruction cho mọi block. |
| 2h | Tự chọn ngưỡng phân loại, test, ghi false positive/negative, viết mini report. |

**Done-criteria:** MBA Detector chạy được + báo cáo, biết rõ giới hạn.

## Tuần 4 (10h) — CFF Detector (hoàn thiện phần đã làm dở)

| Giờ | Việc |
| --- | --- |
| 2h | Review số liệu CFG đã ghi thủ công trước đó, xác định đặc trưng phân biệt rõ nhất (in-degree dispatcher). |
| 3h | Viết script tự động tính in-degree từng block (dùng `getSources()`), thay cho đếm tay. |
| 2h | Viết logic ngưỡng phân loại dispatcher nghi ngờ. |
| 2h | Chạy trên bản CFF (tuần 1) vs bản normal, so sánh với đánh giá tay trước đó. |
| 1h | Ghi chú khác biệt nếu có. |

**Done-criteria:** CFF Detector tự động hóa, khớp với phân tích thủ công trước đó.

## Tuần 5 (10h) — Gộp 3 detector + chạy toàn bộ benchmark

| Giờ | Việc |
| --- | --- |
| 2h | Viết script "runner" gọi cả 3 detector trên 1 file .so, xuất báo cáo tổng hợp (JSON/text). |
| 3h | Chạy "runner" trên toàn bộ hàm benchmark (cả bản gốc lẫn 3 bản obfuscate riêng từ O-MVLL), ghi bảng kết quả chi tiết. |
| 2h | Tính độ chính xác (đúng/tổng) cho từng detector riêng và cả hệ thống. |
| 2h | Tinh chỉnh lại ngưỡng nếu thấy false positive/negative nhiều bất thường. |
| 1h | Ghi learning log, note các trường hợp sai. |

**Done-criteria:** Có 1 tool tổng hợp + bảng kết quả định lượng cho cả 3 loại obfuscation.

## Tuần 6 (10h) — Mở rộng (tùy chọn) hoặc củng cố

**Nếu tiến độ tốt:** thử mở rộng Z3 verify MBA (script độc lập, không bắt buộc tích hợp vào tool chính).

| Giờ | Việc |
| --- | --- |
| 2h | Học Z3 Python API cơ bản (tutorial chính thức). |
| 3h | Viết script dùng Z3 kiểm tra 1 biểu thức MBA cụ thể có tương đương `a+b` không. |
| 2h | Ghi kết quả, giải thích bằng lời. |

**Nếu chưa chắc tiến độ:** dùng cả 10h để củng cố — chạy thêm test case, xử lý edge case (hàm quá nhỏ, build lỗi...), đảm bảo tự giải thích được 100% code đã viết.

## Tuần 7 (10h) — Viết báo cáo + chuẩn bị trình bày

| Giờ | Việc |
| --- | --- |
| 2h | Tự viết outline báo cáo (Mục tiêu, Phương pháp — gồm cả phần dùng O-MVLL, Kết quả, Giới hạn, Hướng mở rộng). |
| 4h | Tự viết nội dung từng phần bằng lời mình — AI chỉ góp ý văn phong sau khi có bản nháp. |
| 2h | Làm slide/demo ngắn (chạy tool live trên benchmark app). |
| 2h | Tự tập trình bày, kiểm tra giải thích trôi chảy không cần nhìn báo cáo. |

## Lưu ý

- **Buffer:** nếu tuần nào vượt 10h, cắt phần ít quan trọng ở tuần sau — ưu tiên: String Encryption > MBA > CFF > mở rộng Z3.
- **Mỗi cuối tuần**, ghi 2-3 dòng learning log.
- Việc dùng O-MVLL cho cả 3 loại obfuscation (thay vì tự viết tay) giúp báo cáo thuyết phục hơn, vì bạn đang test trên obfuscation thật chứ không phải mô phỏng tự chế.
